// Command chainbot: Mail-to-Blockchain service for lightningmail (e.g. chain@lightningmail.app).
// Polls its lightningmail inbox, validates <= 80 UTF-8 bytes + optional "block:<N>"
// subject, queues jobs in SQLite, broadcasts OP_RETURN transactions via LND walletrpc
// (with nLockTime = target-1 for scheduled blocks), and replies with TXID + mempool link.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightningmail/lm1/crypto"
	"github.com/lightningmail/lm1/envelope"
	"github.com/lightningmail/relay/internal/chainetch"
	"github.com/lightningmail/relay/internal/lnclient"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

type Config struct {
	RelayURL       string   `yaml:"relay_url"`
	Account        string   `yaml:"account"`
	Domain         string   `yaml:"domain"`
	KeyFile        string   `yaml:"key_file"`
	DBPath         string   `yaml:"db_path"`
	MaxFeeSats     int64    `yaml:"max_fee_sats"`
	PollSeconds    int      `yaml:"poll_seconds"`
	FeeAPI         string   `yaml:"fee_api"`
	ExplorerBase   string   `yaml:"explorer_base"`
	AllowedSenders []string `yaml:"allowed_senders"` // optional pubkey hex whitelist; empty = public
	LND            struct {
		RESTHost     string `yaml:"rest_host"`
		MacaroonPath string `yaml:"macaroon_path"`
		Network      string `yaml:"network"`
	} `yaml:"lnd"`
}

type bot struct {
	cfg     Config
	priv    *btcec.PrivateKey
	pub     [33]byte
	db      *sql.DB
	ln      *lnclient.Client
	httpCl  *http.Client
	token   string
	allowed map[string]bool
}

func main() {
	cfgPath := flag.String("config", "chainbot.yaml", "path to chainbot YAML config")
	once := flag.Bool("once", false, "run one inbox-poll + schedule-tick cycle and exit")
	flag.Parse()

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read config: %v", err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	if cfg.MaxFeeSats <= 0 {
		cfg.MaxFeeSats = 20000
	}
	if cfg.PollSeconds <= 0 {
		cfg.PollSeconds = 15
	}
	if cfg.ExplorerBase == "" {
		cfg.ExplorerBase = "https://mempool.space/tx/"
	}

	keyData, err := os.ReadFile(cfg.KeyFile)
	if err != nil {
		log.Fatalf("read key_file: %v", err)
	}
	priv, err := crypto.LoadKey(keyData, "")
	if err != nil {
		log.Fatalf("load key: %v", err)
	}

	macBytes, err := os.ReadFile(cfg.LND.MacaroonPath)
	if err != nil {
		log.Fatalf("read macaroon: %v", err)
	}
	ln := lnclient.New(lnclient.Config{
		RESTHost: cfg.LND.RESTHost,
		Macaroon: hex.EncodeToString(macBytes),
		Network:  cfg.LND.Network,
	})

	db, err := openDB(cfg.DBPath)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()

	allowed := map[string]bool{}
	for _, s := range cfg.AllowedSenders {
		if k := strings.ToLower(strings.TrimSpace(s)); k != "" {
			allowed[k] = true
		}
	}

	b := &bot{
		cfg:     cfg,
		priv:    priv,
		pub:     crypto.PublicBytes(priv),
		db:      db,
		ln:      ln,
		httpCl:  &http.Client{Timeout: 20 * time.Second},
		allowed: allowed,
	}

	ctx := context.Background()
	if err := b.login(ctx); err != nil {
		log.Fatalf("relay login: %v", err)
	}
	log.Printf("chainbot ready: %s@%s (max_fee=%d sats, whitelist=%d)", cfg.Account, cfg.Domain, cfg.MaxFeeSats, len(allowed))

	for {
		if err := b.pollInbox(ctx); err != nil {
			log.Printf("poll inbox: %v", err)
		}
		if err := b.tickScheduled(ctx); err != nil {
			log.Printf("tick scheduled: %v", err)
		}
		if *once {
			return
		}
		time.Sleep(time.Duration(cfg.PollSeconds) * time.Second)
	}
}

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	_, err = db.Exec(`
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS jobs (
  msg_id       TEXT PRIMARY KEY,
  sender_pub   TEXT NOT NULL,
  reply_to     TEXT NOT NULL,
  text         TEXT NOT NULL,
  target_block INTEGER NOT NULL,
  status       TEXT NOT NULL,
  txid         TEXT NOT NULL DEFAULT '',
  fee_rate     INTEGER NOT NULL DEFAULT 0,
  err          TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);`)
	return db, err
}

func (b *bot) login(ctx context.Context) error {
	digest := crypto.AuthDigest([]byte("bmail-auth-v1:" + b.cfg.Account))
	sig, err := crypto.Sign(b.priv, digest)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{
		"address":    b.cfg.Account,
		"pubkey_hex": hex.EncodeToString(b.pub[:]),
		"sig":        hex.EncodeToString(sig),
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(b.cfg.RelayURL, "/")+"/v1/auth", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpCl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("auth %d: %s", resp.StatusCode, string(raw))
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Token == "" {
		return fmt.Errorf("auth bad json: %s", string(raw))
	}
	b.token = out.Token
	return nil
}

func (b *bot) setAuth(req *http.Request) {
	req.Header.Set("Auth"+"orization", "Bear"+"er "+b.token)
}

func (b *bot) lastSeq() int64 {
	var v string
	if err := b.db.QueryRow(`SELECT v FROM meta WHERE k='last_seq'`).Scan(&v); err != nil {
		return 0
	}
	var n int64
	fmt.Sscanf(v, "%d", &n)
	return n
}

func (b *bot) saveSeq(seq int64) {
	_, _ = b.db.Exec(`INSERT INTO meta(k,v) VALUES('last_seq',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, fmt.Sprintf("%d", seq))
}

func (b *bot) pollInbox(ctx context.Context) error {
	after := b.lastSeq()
	u := fmt.Sprintf("%s/v1/inbox?after=%d&limit=50", strings.TrimSuffix(b.cfg.RelayURL, "/"), after)
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	b.setAuth(req)
	resp, err := b.httpCl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 {
		if err := b.login(ctx); err != nil {
			return err
		}
		return b.pollInbox(ctx)
	}
	if resp.StatusCode != 200 {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("inbox %d: %s", resp.StatusCode, string(raw))
	}
	var box struct {
		Messages []struct {
			Seq         int64  `json:"seq"`
			MsgIDB64    string `json:"msg_id_b64"`
			EnvelopeB64 string `json:"envelope_b64"`
		} `json:"messages"`
		NextSeq int64 `json:"next_seq"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&box); err != nil {
		return err
	}
	for _, m := range box.Messages {
		if err := b.handleMessage(ctx, m.EnvelopeB64); err != nil {
			log.Printf("msg seq=%d: %v", m.Seq, err)
		}
		if m.Seq > after {
			after = m.Seq
			b.saveSeq(after)
		}
	}
	return nil
}

func (b *bot) handleMessage(ctx context.Context, envB64 string) error {
	envBin, err := base64.StdEncoding.DecodeString(envB64)
	if err != nil {
		return err
	}
	env, err := envelope.Decode(envBin)
	if err != nil {
		return err
	}
	msgIDHex := hex.EncodeToString(env.MsgID[:])
	var exists int
	if err := b.db.QueryRow(`SELECT COUNT(*) FROM jobs WHERE msg_id=?`, msgIDHex).Scan(&exists); err == nil && exists > 0 {
		return nil // idempotent
	}

	aad := append(env.RecipientHash[:], env.MsgID[:]...)
	plain, err := crypto.DecryptForRecipient(b.priv, env.EphemeralPubkey[:], env.PayloadCiphertext, aad)
	if err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}
	var mail struct {
		Subject string            `json:"subject"`
		Body    string            `json:"body"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal(plain, &mail); err != nil {
		return fmt.Errorf("payload json: %w", err)
	}
	senderPubHex := hex.EncodeToString(env.SenderPubkey[:])
	replyTo := strings.TrimSpace(mail.Headers["From"])
	if replyTo == "" {
		replyTo = strings.TrimSpace(mail.Headers["from"])
	}

	now := time.Now().Unix()
	reject := func(reason string) error {
		_, _ = b.db.Exec(`INSERT OR IGNORE INTO jobs(msg_id,sender_pub,reply_to,text,target_block,status,err,created_at,updated_at) VALUES(?,?,?,?,?,'rejected',?,?,?)`,
			msgIDHex, senderPubHex, replyTo, "", 0, reason, now, now)
		if replyTo != "" {
			_ = b.sendReply(ctx, env.SenderPubkey, replyTo, "Re: "+mail.Subject, "✗ Abgelehnt: "+reason)
		}
		return nil
	}

	if len(b.allowed) > 0 && !b.allowed[strings.ToLower(senderPubHex)] {
		return reject("Absender nicht auf der Whitelist.")
	}
	text, err := chainetch.ValidateText(mail.Body)
	if err != nil {
		return reject(fmt.Sprintf("Ungültiger Text (%v). Maximal 80 UTF-8-Bytes in der ersten Zeile.", err))
	}
	target, err := chainetch.ParseTargetBlock(mail.Subject)
	if err != nil {
		return reject(err.Error())
	}

	_, err = b.db.Exec(`INSERT INTO jobs(msg_id,sender_pub,reply_to,text,target_block,status,created_at,updated_at) VALUES(?,?,?,?,?,'pending',?,?)`,
		msgIDHex, senderPubHex, replyTo, text, int64(target), now, now)
	if err != nil {
		return err
	}
	if target > 0 && replyTo != "" {
		_ = b.sendReply(ctx, env.SenderPubkey, replyTo, "Re: "+mail.Subject,
			fmt.Sprintf("✓ Auftrag vorgemerkt für Block %d (max %d sats Fee):\n„%s“ (%d Bytes)", target, b.cfg.MaxFeeSats, text, len(text)))
	}
	return nil
}

func (b *bot) feeRate(ctx context.Context) int64 {
	maxRate := b.cfg.MaxFeeSats / chainetch.EstVBytes
	if maxRate < 1 {
		maxRate = 1
	}
	if b.cfg.FeeAPI == "" {
		return 2
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", b.cfg.FeeAPI, nil)
	resp, err := b.httpCl.Do(req)
	if err != nil {
		return min64(5, maxRate)
	}
	defer resp.Body.Close()
	var f struct {
		FastestFee int64 `json:"fastestFee"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&f); err != nil || f.FastestFee < 1 {
		return min64(5, maxRate)
	}
	return min64(max64(f.FastestFee, 2), maxRate)
}

func (b *bot) tickScheduled(ctx context.Context) error {
	info, err := b.ln.GetInfo(ctx)
	if err != nil {
		return err
	}
	rows, err := b.db.Query(`SELECT msg_id, sender_pub, reply_to, text, target_block FROM jobs WHERE status='pending'`)
	if err != nil {
		return err
	}
	type job struct {
		msgID, senderPub, replyTo, text string
		target                          uint32
	}
	var due []job
	for rows.Next() {
		var j job
		if err := rows.Scan(&j.msgID, &j.senderPub, &j.replyTo, &j.text, &j.target); err == nil {
			if j.target == 0 || info.BlockHeight+1 >= j.target {
				due = append(due, j)
			}
		}
	}
	rows.Close()

	for _, j := range due {
		rate := b.feeRate(ctx)
		label := fmt.Sprintf("chainbot:%s", j.msgID[:min(12, len(j.msgID))])
		txid, err := chainetch.Etch(ctx, b.ln, j.text, j.target, rate, label)
		now := time.Now().Unix()
		if err != nil {
			log.Printf("etch %s failed: %v", j.msgID[:12], err)
			_, _ = b.db.Exec(`UPDATE jobs SET err=?, updated_at=? WHERE msg_id=?`, err.Error(), now, j.msgID)
			continue
		}
		_, _ = b.db.Exec(`UPDATE jobs SET status='broadcast', txid=?, fee_rate=?, err='', updated_at=? WHERE msg_id=?`,
			txid, rate, now, j.msgID)
		log.Printf("etch OK: msg=%s target=%d txid=%s rate=%d sat/vB text=%q", j.msgID[:12], j.target, txid, rate, j.text)
		if j.replyTo != "" {
			if spb, err := hex.DecodeString(j.senderPub); err == nil && len(spb) == 33 {
				var sp [33]byte
				copy(sp[:], spb)
				body := fmt.Sprintf("✓ In die Bitcoin-Blockchain gesendet!\n\nText: „%s“ (%d Bytes)\nTXID: %s\nFee: %d sat/vB\nLink: %s%s",
					j.text, len(j.text), txid, rate, b.cfg.ExplorerBase, txid)
				if j.target > 0 {
					body += fmt.Sprintf("\nZielblock: %d (nLockTime=%d)", j.target, j.target-1)
				}
				_ = b.sendReply(ctx, sp, j.replyTo, "✓ Blockchain-Eintrag gesendet", body)
			}
		}
	}
	return nil
}

func (b *bot) sendReply(ctx context.Context, recipPubBytes [33]byte, toAddr, subject, body string) error {
	recipPub, err := crypto.ParsePubKey(recipPubBytes[:])
	if err != nil {
		return err
	}
	var msgID [32]byte
	if _, err := rand.Read(msgID[:]); err != nil {
		return err
	}
	recipHash := sha256.Sum256(recipPubBytes[:])
	aad := append(recipHash[:], msgID[:]...)
	payload, _ := json.Marshal(map[string]any{
		"subject": subject,
		"body":    body,
		"headers": map[string]string{
			"From": fmt.Sprintf("%s@%s", b.cfg.Account, b.cfg.Domain),
			"To":   toAddr,
		},
	})
	eph, sealed, err := crypto.EncryptForRecipient(recipPub, payload, aad)
	if err != nil {
		return err
	}
	env := &envelope.Envelope{
		RecipientHash:     recipHash,
		MsgID:             msgID,
		SenderPubkey:      b.pub,
		Timestamp:         time.Now().Unix(),
		EphemeralPubkey:   eph,
		PayloadCiphertext: sealed,
	}
	sig, err := crypto.SignEnvelope(env, b.priv)
	if err != nil {
		return err
	}
	env.Signature = sig
	wire, err := env.MarshalBinary()
	if err != nil {
		return err
	}
	u := strings.TrimSuffix(b.cfg.RelayURL, "/") + "/v1/send?to=" + toAddr
	req, _ := http.NewRequestWithContext(ctx, "POST", u, bytes.NewReader(wire))
	req.Header.Set("Content-Type", "application/octet-stream")
	b.setAuth(req)
	resp, err := b.httpCl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("reply send %d: %s", resp.StatusCode, string(raw))
	}
	return nil
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
