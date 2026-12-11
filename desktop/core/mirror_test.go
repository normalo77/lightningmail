package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// mirrorTestClient wires a Client against the drive_test mockRelay (blob GETs
// by sha256 are all the mirror ever needs).
func mirrorTestClient(t *testing.T, blobs map[string][]byte) *Client {
	m := &mockRelay{blobs: blobs, drive: map[string]bool{}}
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	priv, _ := btcec.NewPrivateKey()
	return &Client{Base: srv.URL, Account: "t", hc: srv.Client(), priv: priv}
}

func mirrorTestMail(msgID, subject string, recvAt int64) *Mail {
	return &Mail{
		MsgID: msgID, Subject: subject, Body: "Hallo Bernd,\nbitte zahlen.",
		Headers:      map[string]string{"From": "bernd@example.de", "To": "ich@example.de", "Cc": "cc@example.de"},
		ReceivedAt:   recvAt,
		ReceivedSats: 21,
		SenderPub:    "02" + strings.Repeat("ab", 32),
		SenderShort:  "02ababababab",
	}
}

func mirrorBaseName(recvAt int64, sender, subject string) string {
	return time.Unix(recvAt, 0).Format("20060102 15-04") + " " + sender + " " + subject
}

func TestMirrorPlainMail(t *testing.T) {
	dir := t.TempDir()
	api := mirrorTestClient(t, map[string][]byte{})
	const recvAt = int64(1763200000)
	m := mirrorTestMail("aa11bb22", "Rechnung 42", recvAt)

	n, err := MirrorBatch(context.Background(), dir, api, []*Mail{m, nil}, nil)
	if err != nil || n != 1 {
		t.Fatalf("batch: n=%d err=%v", n, err)
	}
	want := mirrorBaseName(recvAt, "bernd@example.de", "Rechnung 42") + ".lnm"
	raw, err := os.ReadFile(filepath.Join(dir, want))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{
		"Date: " + FormatDateDE(recvAt),
		"From: bernd@example.de",
		"To: ich@example.de",
		"Cc: cc@example.de",
		"Subject: Rechnung 42",
		"Message-ID: aa11bb22",
		"Sender-Pubkey: 02" + strings.Repeat("ab", 32),
		"Received-Sats: 21",
		"\n\nHallo Bernd,\nbitte zahlen.",
	} {
		if !strings.Contains(string(raw), h) {
			t.Errorf("header/Body fehlt: %q\n---\n%s", h, raw)
		}
	}
	if st, _ := os.Stat(filepath.Join(dir, want)); st.Mode().Perm() != 0600 {
		t.Errorf("perm = %v, want 0600", st.Mode().Perm())
	}
	var idx mirrorIndex
	iraw, err := os.ReadFile(filepath.Join(dir, mirrorIndexName))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(iraw, &idx); err != nil || idx.Exported["aa11bb22"] != want {
		t.Fatalf("index: %v %+v", err, idx)
	}
	// empty dir = feature off
	if n, err := MirrorBatch(context.Background(), "", api, []*Mail{m}, nil); n != 0 || err != nil {
		t.Fatalf("dir leer: n=%d err=%v", n, err)
	}
}

func TestMirrorAttachmentsSubfolder(t *testing.T) {
	dir := t.TempDir()
	plain := []byte("PDF-BYTES-4711")
	chunkA := bytes.Repeat([]byte{0xAA}, 700_000)
	chunkB := bytes.Repeat([]byte{0xBB}, 300_000)
	full := append(append([]byte{}, chunkA...), chunkB...)
	manRaw, err := ManifestBytes(Manifest{V: 1, Size: len(full),
		Chunks: []string{shaHex(chunkA), shaHex(chunkB)}})
	if err != nil {
		t.Fatal(err)
	}
	blobs := map[string][]byte{
		shaHex(plain):  plain,
		shaHex(manRaw): manRaw,
		shaHex(chunkA): chunkA,
		shaHex(chunkB): chunkB,
	}
	api := mirrorTestClient(t, blobs)

	const recvAt = int64(1763200000)
	m := mirrorTestMail("cc33", "Fotos + Rechnung", recvAt)
	m.Attachments = []Attachment{
		{SHA256: shaHex(plain), Name: "rechnung.pdf", Size: int64(len(plain))},
		{SHA256: shaHex(manRaw), Name: "foto.png", Size: int64(len(full)), Chunked: true, Chunks: 2},
	}
	n, err := MirrorBatch(context.Background(), dir, api, []*Mail{m}, nil)
	if err != nil || n != 1 {
		t.Fatalf("batch: n=%d err=%v", n, err)
	}
	sub := filepath.Join(dir, mirrorBaseName(recvAt, "bernd@example.de", "Fotos + Rechnung"))
	if st, err := os.Stat(sub); err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		t.Fatalf("subfolder: %v %v", st, err)
	}
	lnm, err := os.ReadFile(filepath.Join(sub, filepath.Base(sub)+".lnm"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lnm), "Attachments: rechnung.pdf, foto.png") {
		t.Errorf("Attachments-Header fehlt:\n%s", lnm)
	}
	gotPDF, err := os.ReadFile(filepath.Join(sub, "rechnung.pdf"))
	if err != nil || !bytes.Equal(gotPDF, plain) {
		t.Fatalf("rechnung.pdf: %v equal=%v", err, bytes.Equal(gotPDF, plain))
	}
	gotPNG, err := os.ReadFile(filepath.Join(sub, "foto.png"))
	if err != nil || !bytes.Equal(gotPNG, full) {
		t.Fatalf("foto.png (chunked): %v equal=%v", err, bytes.Equal(gotPNG, full))
	}
}

func TestMirrorAttachmentFailureCleansUp(t *testing.T) {
	dir := t.TempDir()
	api := mirrorTestClient(t, map[string][]byte{}) // every blob 404s
	m := mirrorTestMail("dd44", "kaputt", 1763200000)
	m.Attachments = []Attachment{{SHA256: strings.Repeat("ef", 32), Name: "fehlt.bin"}}

	n, err := MirrorBatch(context.Background(), dir, api, []*Mail{m}, nil)
	if err == nil {
		t.Fatal("Fehler erwartet")
	}
	if n != 0 {
		t.Fatalf("exported = %d, want 0", n)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != mirrorIndexName {
			t.Errorf("Rest übrig: %s", e.Name())
		}
	}
	// unindexed -> a later run with working blobs retries the mail
}

func TestMirrorIdempotentAfterUserMove(t *testing.T) {
	dir := t.TempDir()
	api := mirrorTestClient(t, map[string][]byte{})
	const recvAt = int64(1763200000)
	m := mirrorTestMail("ee55", "Steuer 2026", recvAt)
	if _, err := MirrorBatch(context.Background(), dir, api, []*Mail{m}, nil); err != nil {
		t.Fatal(err)
	}
	// user files the export into their own subfolder and renames it
	orig := filepath.Join(dir, mirrorBaseName(recvAt, "bernd@example.de", "Steuer 2026")+".lnm")
	if err := os.MkdirAll(filepath.Join(dir, "Steuer"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(orig, filepath.Join(dir, "Steuer", "finanzamt.lnm")); err != nil {
		t.Fatal(err)
	}
	n, err := MirrorBatch(context.Background(), dir, api, []*Mail{m}, nil)
	if err != nil || n != 0 {
		t.Fatalf("zweiter Lauf: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(orig); !os.IsNotExist(err) {
		t.Fatal("Duplikat re-exportiert")
	}
}

func TestMirrorNameCollision(t *testing.T) {
	dir := t.TempDir()
	api := mirrorTestClient(t, map[string][]byte{})
	const recvAt = int64(1763200000)
	m1 := mirrorTestMail("1111", "Duplikat", recvAt)
	m2 := mirrorTestMail("2222", "Duplikat", recvAt)
	// no From header: sender resolves via the contact book (case-insensitive)
	m1.Headers, m2.Headers = map[string]string{}, map[string]string{}
	contacts := []Contact{{ID: "k1", Name: "Gisela", Pubkey: strings.ToUpper(m1.SenderPub)}}

	n, err := MirrorBatch(context.Background(), dir, api, []*Mail{m1, m2}, contacts)
	if err != nil || n != 2 {
		t.Fatalf("batch: n=%d err=%v", n, err)
	}
	base := mirrorBaseName(recvAt, "Gisela", "Duplikat")
	for _, f := range []string{base + ".lnm", base + " (2).lnm"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("fehlt: %s", f)
		}
	}
}

func TestMirrorSanitizesFilenames(t *testing.T) {
	dir := t.TempDir()
	api := mirrorTestClient(t, map[string][]byte{})
	evil := []string{
		"../../etc/passwd",
		"foo/bar:baz * ? \" | \\ \n\t",
		"..",
		strings.Repeat("lang ", 80), // 400 chars -> capped
	}
	var mails []*Mail
	for i, s := range evil {
		mails = append(mails, mirrorTestMail(hex.EncodeToString([]byte{byte(i), 0, 0}), s, 1763200000))
	}
	n, err := MirrorBatch(context.Background(), dir, api, mails, nil)
	if err != nil || n != len(evil) {
		t.Fatalf("batch: n=%d err=%v", n, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for _, e := range entries {
		if e.Name() == mirrorIndexName {
			continue
		}
		files++
		// one flat component inside dir: no separators, no traversal, capped
		if strings.ContainsAny(e.Name(), "/\\\n") || strings.Contains(e.Name(), "..") {
			t.Errorf("unsicherer Name: %q", e.Name())
		}
		if len(e.Name()) > 175 { // 160 cap + ".lnm" (+ margin)
			t.Errorf("Name zu lang (%d Bytes): %q", len(e.Name()), e.Name())
		}
		if _, err := os.ReadFile(filepath.Join(dir, e.Name())); err != nil {
			t.Errorf("nicht lesbar: %v", err)
		}
	}
	if files != len(evil) {
		t.Fatalf("files = %d, want %d", files, len(evil))
	}
}
