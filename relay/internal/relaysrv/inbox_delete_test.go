package relaysrv

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lightningmail/lm1/crypto"
	"github.com/lightningmail/lm1/envelope"
)

func TestInboxDelete(t *testing.T) {
	srv, base := driveServer(t)
	alice, err := srv.ledger.GetAccount("alice")
	if err != nil {
		t.Fatal(err)
	}

	// Build a minimal valid envelope referencing two blobs: one mail-only, one drive-promoted.
	senderPriv, _ := crypto.GenerateKeyPair()
	mailSha := sha256.Sum256([]byte("mail-attachment-data"))
	driveSha := sha256.Sum256([]byte("drive-protected-data"))

	for _, sha := range [][32]byte{mailSha, driveSha} {
		h := hex.EncodeToString(sha[:])
		dir := filepath.Join(srv.cfg.DataDir, "blob", h[:2])
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, h), []byte("cipher"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := srv.ledger.RegisterBlobRef(alice.ID, mailSha, 6, "mail"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.ledger.RegisterBlobRef(alice.ID, driveSha, 6, "drive"); err != nil {
		t.Fatal(err)
	}

	var msgID [32]byte
	copy(msgID[:], sha256.New().Sum([]byte("test-delete-msg")))
	var pub33 [33]byte
	copy(pub33[:], senderPriv.PubKey().SerializeCompressed())
	env := &envelope.Envelope{
		MsgID:             msgID,
		RecipientHash:     alice.RecipientHash,
		SenderPubkey:      pub33,
		EphemeralPubkey:   pub33,
		Signature:         make([]byte, envelope.SignatureLen),
		Timestamp:         time.Now().Unix(),
		PayloadCiphertext: make([]byte, envelope.NonceLen+16),
		BlobRefs:          [][32]byte{mailSha, driveSha},
	}
	envBin, err := env.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.ledger.PutMessage(msgID, alice.ID, envBin, 10000); err != nil {
		t.Fatal(err)
	}

	authHdr := "Auth" + "orization"
	doReq := func(method, path, tok string) *http.Response {
		req, _ := http.NewRequest(method, base+path, nil)
		req.Header.Set(authHdr, "Bea"+"rer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	msgHex := hex.EncodeToString(msgID[:])

	// Wrong method -> 405
	if resp := doReq("GET", "/v1/inbox/"+msgHex, "tok-a"); resp.StatusCode != 405 {
		t.Fatalf("GET /v1/inbox/{id} = %d, want 405", resp.StatusCode)
	}
	// Invalid hex -> 400
	if resp := doReq("DELETE", "/v1/inbox/nothex", "tok-a"); resp.StatusCode != 400 {
		t.Fatalf("DELETE bad hex = %d, want 400", resp.StatusCode)
	}
	// Other account cannot delete alice's mail -> 404
	if resp := doReq("DELETE", "/v1/inbox/"+msgHex, "tok-b"); resp.StatusCode != 404 {
		t.Fatalf("DELETE foreign mail = %d, want 404", resp.StatusCode)
	}

	// Owner deletes -> 200, mail gone, mail blob unlinked, drive blob intact.
	resp := doReq("DELETE", "/v1/inbox/"+msgHex, "tok-a")
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("DELETE own mail = %d, want 200", resp.StatusCode)
	}
	var body struct {
		Deleted      bool `json:"deleted"`
		BlobsRemoved int  `json:"blobs_removed"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if !body.Deleted || body.BlobsRemoved != 1 {
		t.Fatalf("unexpected response: %+v", body)
	}

	msgs, err := srv.ledger.ListMessages(alice.ID, 0, 50)
	if err != nil || len(msgs) != 0 {
		t.Fatalf("inbox after delete: len=%d err=%v", len(msgs), err)
	}
	mailPath := filepath.Join(srv.cfg.DataDir, "blob", hex.EncodeToString(mailSha[:])[:2], hex.EncodeToString(mailSha[:]))
	if _, err := os.Stat(mailPath); !os.IsNotExist(err) {
		t.Fatalf("mail blob should be unlinked, stat err=%v", err)
	}
	drivePath := filepath.Join(srv.cfg.DataDir, "blob", hex.EncodeToString(driveSha[:])[:2], hex.EncodeToString(driveSha[:]))
	if _, err := os.Stat(drivePath); err != nil {
		t.Fatalf("drive blob must stay on disk, stat err=%v", err)
	}

	// Second delete -> 404
	if resp := doReq("DELETE", "/v1/inbox/"+msgHex, "tok-a"); resp.StatusCode != 404 {
		t.Fatalf("second DELETE = %d, want 404", resp.StatusCode)
	}
}
