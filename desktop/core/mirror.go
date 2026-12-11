// mirror.go: opt-in local folder mirror. New mails are exported as plain
// UTF-8 .lnm text files; attachments land next to the letter in a dedicated
// subfolder. DOM-free so the batch is unit-testable without GTK.
package core

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

// mirrorIndexName is the bookkeeping file inside the mirror folder. The
// msg_id set (not the file paths) decides what is already exported, so the
// user may freely move or rename .lnm files without triggering re-exports.
const mirrorIndexName = ".lm-mirror-index.json"

type mirrorIndex struct {
	Exported map[string]string `json:"exported"` // msg_id -> path relative to dir
}

// FetchAttachment downloads one mail attachment. Chunked attachments walk
// the manifest (chunks.ts reassemble) and verify the total length.
func FetchAttachment(ctx context.Context, api *Client, at Attachment) ([]byte, error) {
	if !at.Chunked {
		return api.Blob(ctx, at.SHA256)
	}
	manRaw, err := api.Blob(ctx, at.SHA256)
	if err != nil {
		return nil, err
	}
	man, err := ParseManifest(manRaw)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, man.Size)
	for _, csha := range man.Chunks {
		part, err := api.Blob(ctx, csha)
		if err != nil {
			return nil, fmt.Errorf("chunk %s…: %w", csha, err)
		}
		out = append(out, part...)
	}
	if len(out) != man.Size {
		return nil, fmt.Errorf("reassemble: %d von %d Bytes", len(out), man.Size)
	}
	return out, nil
}

// MirrorBatch exports every not-yet-mirrored mail into dir and returns the
// number of newly exported letters. dir == "" switches the feature off.
// A failing mail is logged into the returned error but does not stop the
// rest of the batch; its msg_id stays unindexed so a later run retries it.
func MirrorBatch(ctx context.Context, dir string, api *Client, mails []*Mail, contacts []Contact) (exported int, err error) {
	if dir == "" {
		return 0, nil
	}
	if mkErr := os.MkdirAll(dir, 0700); mkErr != nil {
		return 0, mkErr
	}
	idx := loadMirrorIndex(dir)
	for _, m := range mails {
		if m == nil || m.MsgID == "" {
			continue
		}
		if _, done := idx.Exported[m.MsgID]; done {
			continue
		}
		rel, mErr := MirrorMail(ctx, dir, api, m, contacts)
		if mErr != nil {
			if err == nil {
				err = fmt.Errorf("msg %s…: %w", m.MsgID, mErr)
			}
			continue
		}
		idx.Exported[m.MsgID] = rel
		exported++
		// persist after every mail: a crash mid-batch must not re-export
		if sErr := saveMirrorIndex(dir, idx); sErr != nil {
			return exported, sErr
		}
	}
	return exported, err
}

// MirrorMail writes one mail into dir and returns the path relative to dir.
// Letters without attachments become a single file "base.lnm"; letters with
// attachments get a subfolder holding the .lnm plus every attachment.
func MirrorMail(ctx context.Context, dir string, api *Client, m *Mail, contacts []Contact) (string, error) {
	// hyphen instead of colon: filenames stay valid on SMB/NAS/FAT shares
	ts := time.Unix(m.ReceivedAt, 0).Format("20060102 15-04")
	sender := mirrorSender(m, contacts)
	base := sanitizeName(ts + " " + sender + " " + mirrorSubject(m))
	content := []byte(mirrorLNM(m, sender))

	if len(m.Attachments) == 0 {
		name := uniqueName(dir, base)
		path := filepath.Join(dir, name+".lnm")
		if err := os.WriteFile(path, content, 0600); err != nil {
			return "", err
		}
		return name + ".lnm", nil
	}

	name := uniqueName(dir, base)
	sub := filepath.Join(dir, name)
	if err := os.Mkdir(sub, 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(sub, name+".lnm"), content, 0600); err != nil {
		os.RemoveAll(sub)
		return "", err
	}
	for i, at := range m.Attachments {
		data, err := FetchAttachment(ctx, api, at)
		if err != nil {
			os.RemoveAll(sub) // no partial folders: next run starts clean
			return "", fmt.Errorf("Anhang %q: %w", at.Name, err)
		}
		aname := sanitizeName(at.Name)
		if strings.TrimSpace(at.Name) == "" || aname == "mail" && !strings.EqualFold(strings.TrimSpace(at.Name), "mail") {
			aname = fmt.Sprintf("anhang-%d", i+1)
		}
		ext := filepath.Ext(aname)
		stem := strings.TrimSuffix(aname, ext)
		cand := aname
		for n := 2; pathExists(filepath.Join(sub, cand)); n++ {
			cand = fmt.Sprintf("%s (%d)%s", stem, n, ext)
		}
		if err := os.WriteFile(filepath.Join(sub, cand), data, 0600); err != nil {
			os.RemoveAll(sub)
			return "", err
		}
	}
	return name, nil
}

// mirrorSender resolves the display name: From header, then address book
// (case-insensitive pubkey match), then the short hex fallback.
func mirrorSender(m *Mail, contacts []Contact) string {
	if f := m.From(); f != "" {
		return f
	}
	for _, c := range contacts {
		if c.Pubkey != "" && strings.EqualFold(c.Pubkey, m.SenderPub) {
			if c.Name != "" {
				return c.Name
			}
			if c.Lnaddr != "" {
				return c.Lnaddr
			}
		}
	}
	return m.SenderShort
}

func mirrorSubject(m *Mail) string {
	if s := strings.TrimSpace(m.Subject); s != "" {
		return s
	}
	return "(kein Betreff)"
}

// mirrorLNM renders the .lnm export: RFC-822-ish header block, blank line,
// raw body. Plain UTF-8 so any text editor can open the archive.
func mirrorLNM(m *Mail, sender string) string {
	var b strings.Builder
	b.WriteString("Date: " + FormatDateDE(m.ReceivedAt) + "\n")
	b.WriteString("From: " + sender + "\n")
	b.WriteString("To: " + m.To() + "\n")
	if cc := m.Cc(); cc != "" {
		b.WriteString("Cc: " + cc + "\n")
	}
	b.WriteString("Subject: " + mirrorSubject(m) + "\n")
	b.WriteString("Message-ID: " + m.MsgID + "\n")
	b.WriteString("Sender-Pubkey: " + m.SenderPub + "\n")
	b.WriteString(fmt.Sprintf("Received-Sats: %d\n", m.ReceivedSats))
	if len(m.Attachments) > 0 {
		names := make([]string, len(m.Attachments))
		for i, at := range m.Attachments {
			names[i] = at.Name
		}
		b.WriteString("Attachments: " + strings.Join(names, ", ") + "\n")
	}
	b.WriteString("\n" + m.Body)
	return b.String()
}

// sanitizeName makes untrusted mail text safe as ONE filename component:
// separators/control chars become spaces, runs collapse, ".." is stripped
// and the result is capped at 160 bytes (room for " (n)" + ".lnm" under the
// 255-byte limit).
func sanitizeName(s string) string {
	bad := strings.NewReplacer(
		"/", " ", "\\", " ", ":", " ", "*", " ", "?", " ", `"`, " ", "|", " ",
		"<", " ", ">", " ", "\n", " ", "\r", " ", "\t", " ",
	)
	var b strings.Builder
	for _, r := range bad.Replace(s) {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	out = strings.TrimSpace(strings.ReplaceAll(out, "..", ""))
	if len(out) > 160 {
		out = out[:160]
		for len(out) > 0 && !utf8.ValidString(out) {
			out = out[:len(out)-1] // drop a cut multi-byte rune
		}
		out = strings.TrimSpace(out)
	}
	if out == "" {
		out = "mail"
	}
	return out
}

// uniqueName returns base or "base (n)" so nothing existing in dir is
// overwritten — the user's own files in the mirror folder stay untouched.
func uniqueName(dir, base string) string {
	cand := base
	for n := 2; pathExists(filepath.Join(dir, cand+".lnm")) || pathExists(filepath.Join(dir, cand)); n++ {
		cand = fmt.Sprintf("%s (%d)", base, n)
	}
	return cand
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// loadMirrorIndex tolerates a missing or corrupt index by starting empty —
// re-exporting with " (n)" suffixes beats losing the archive mapping.
func loadMirrorIndex(dir string) mirrorIndex {
	var idx mirrorIndex
	if raw, err := os.ReadFile(filepath.Join(dir, mirrorIndexName)); err == nil {
		json.Unmarshal(raw, &idx)
	}
	if idx.Exported == nil {
		idx.Exported = map[string]string{}
	}
	return idx
}

// saveMirrorIndex writes atomically (.tmp + rename): a crash never leaves a
// half-written index behind.
func saveMirrorIndex(dir string, idx mirrorIndex) error {
	raw, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	p := filepath.Join(dir, mirrorIndexName)
	if err := os.WriteFile(p+".tmp", raw, 0600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}
