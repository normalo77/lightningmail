package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/lightningmail/lm1/crypto"
	"github.com/lightningmail/lm1/envelope"
	"github.com/lightningmail/relay/internal/config"
	"github.com/lightningmail/relay/internal/ledger"
	"github.com/lightningmail/relay/internal/lnclient"
	"github.com/lightningmail/relay/internal/postage"
	"github.com/lightningmail/relay/internal/rates"
	"github.com/lightningmail/relay/internal/relaysrv"
)

func main() {
	var cleanupOnce bool
	flag.BoolVar(&cleanupOnce, "cleanup-once", false, "Retention-Sweep einmal ausfuehren und beenden")
	cfgPath := flag.String("config", "relay.yaml", "path to relay.yaml")
	listenAddr := flag.String("addr", "", "override listen address")
	flag.Parse()

	cfg, err := config.LoadConfigFile(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if *listenAddr != "" {
		cfg.ListenAddr = *listenAddr
	}

	os.MkdirAll(cfg.DataDir, 0700)
	dbPath := cfg.DataDir + "/ledger.db"
	l, err := ledger.Open(dbPath)
	if err != nil {
		log.Fatalf("ledger: %v", err)
	}
	defer l.Close()

	macBytes, err := os.ReadFile(cfg.LND.MacaroonPath)
	if err != nil {
		log.Fatalf("macaroon: %v", err)
	}
	macHex := ""
	for _, b := range macBytes {
		macHex += string("0123456789abcdef"[b>>4]) + string("0123456789abcdef"[b&0xf])
	}

	// Connect to LND REST + lncli
	// Derive gRPC port from REST port: REST 8080→gRPC 10009 (mainnet default),
	// REST 8081→gRPC 10001, REST 8082→gRPC 10002 (regtest-Compose)
	rpcAddr := strings.Replace(cfg.LND.RPCHost, ":8081", ":10001", 1)
	rpcAddr = strings.Replace(rpcAddr, ":8082", ":10002", 1)
	rpcAddr = strings.Replace(rpcAddr, ":8080", ":10009", 1)
	ln := lnclient.New(lnclient.Config{
		RESTHost:     cfg.LND.RPCHost,
		Macaroon:     macHex,
		TLSCert:      cfg.LND.TLSCertPath,
		MacaroonPath: cfg.LND.MacaroonPath,
		RPCAddr:      rpcAddr,
		Network:      cfg.LND.Network,
	})

	// ONE rate feed for both HTTP server AND LN ingest (§25: every
	// inflow is stamped with the daily rate; without one it stays unrated).
	feed := rates.NewFeed(cfg.Rates.RateURL, cfg.Rates.ManualEurPerBtc)
	go feed.Start()
	// P1 (Porto-Reziprozität): the postage service shares the feed so the
	// ingest enforcement quotes EUR-dynamic exactly like the HTTP server.
	p := postage.New(cfg, feed)
	srv := relaysrv.New(cfg, l, ln, p, feed)

	// M3 retention: sweep 60s after start, then daily; -cleanup-once for tests.
	sweep := func() {
		shas, err := l.RetentionSweep(time.Now().Unix(), int64(cfg.Retention.GraceDays)*86400, int64(cfg.Retention.MaxDays)*86400)
		if err != nil {
			log.Printf("retention sweep: %v", err)
			return
		}
		for _, sha := range shas {
			hexs := hex.EncodeToString(sha)
			path := cfg.DataDir + "/blob/" + hexs[:2] + "/" + hexs
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				log.Printf("retention remove %s: %v", hexs[:12], err)
				continue
			}
			if err := l.DeleteBlobRefs(sha); err != nil {
				log.Printf("retention refs %s: %v", hexs[:12], err)
			}
			log.Printf("retention: blob %s… getilgt", hexs[:12])
		}
	}
	if cleanupOnce {
		sweep()
		return
	}
	go func() {
		time.AfterFunc(60*time.Second, sweep)
		for range time.Tick(24 * time.Hour) {
			sweep()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Invoice subscriber: catches incoming keysend, stores in mailbox
	go func() {
		ch, err := ln.SubscribeInvoices(ctx)
		if err != nil {
			log.Printf("invoice sub: %v", err)
			return
		}
		for update := range ch {
			if update.Error != nil {
				log.Printf("invoice sub error: %v", update.Error)
				continue
			}
			if !update.Settled {
				continue
			}
			envRaw, ok := update.CustomRecords[34349334]
			if !ok || len(envRaw) == 0 {
				// No bmail TLV: possibly a Lightning top-up (Bolt11 invoice with
				// memo "bmail-topup:ACCOUNT", created via /v1/topup or LUD-16).
				if strings.HasPrefix(update.Memo, "bmail-topup:") {
					acctName := strings.TrimPrefix(update.Memo, "bmail-topup:")
					if _, err2 := l.GetAccount(acctName); err2 != nil {
						log.Printf("topup: unknown account %q", acctName)
						continue
					}
					ref := "topup:" + update.RHashHex
					hist, err2 := l.History(acctName, 200)
					if err2 != nil {
						log.Printf("topup: history %s: %v", acctName, err2)
						continue
					}
					dup := false
					for _, tx := range hist {
						if tx.Ref == ref {
							dup = true
							break
						}
					}
					if dup {
						continue // same invoice already credited (replay after restart)
					}
					// §25 G1: stamp inflow with the daily rate when the feed has one
					if snap, ok := feed.Current(); ok {
						err2 = l.ApplyDeltaMeta(acctName, update.AmtPaid*1000, ledger.KindTopup, ref, "btc", &snap)
					} else {
						err2 = l.ApplyDelta(acctName, update.AmtPaid*1000, ledger.KindTopup, ref)
					}
					if err2 != nil {
						log.Printf("topup: credit %s: %v", acctName, err2)
						continue
					}
					log.Printf("topup: %s +%d sats (r_hash=%s)", acctName, update.AmtPaid, update.RHashHex)
				}
				continue
			}
			env, err2 := envelope.Decode(envRaw)
			if err2 != nil {
				log.Printf("incoming: bad envelope: %v", err2)
				continue
			}
			if err2 := crypto.VerifyEnvelope(env, env.SenderPubkey[:], env.Signature); err2 != nil {
				log.Printf("incoming: invalid envelope signature: %v", err2)
				continue
			}
			if tSig, ok1 := update.CustomRecords[34349337]; ok1 && len(tSig) == 64 {
				if tPubRaw, ok2 := update.CustomRecords[34349339]; ok2 && len(tPubRaw) == 33 {
					// only verify when tSig is not 64 zero bytes (legacy compatibility)
					nonZero := false
					for _, b := range tSig {
						if b != 0 {
							nonZero = true
							break
						}
					}
					if nonZero {
						if tPub, err3 := crypto.ParsePubKey(tPubRaw); err3 != nil || crypto.Verify(tPub, envRaw, tSig) != nil {
							log.Printf("incoming: invalid transport signature 34349337")
							continue
						}
					}
				}
			}
			acct, err2 := l.LookupByRecipientHash(env.RecipientHash)
			if err2 != nil {
				log.Printf("incoming: unknown recipient_hash: %v", err2)
				continue
			}
			// P2: Invoice-Replay nach Restart (LND streamt settled Invoices
			// erneut) darf das Enforcement NICHT nochmal laufen lassen — der
			// Brief wurde unter dem Preisregime seiner Zeit bereits beurteilt
			// und zugestellt; Re-Rejection würde fälschlich unclaimed-Einträge
			// und 'rejected-underpaid'-Outbox-Meldungen erzeugen (Regtest-Proof
			// 11.12.). Dedup über mailbox UND txlog (P2-I01: gelöschte Mails
			// hinterlassen keine mailbox-Zeile, aber ihre postage_in-Buchung).
			if replayAlreadySettled(l, env.MsgID) {
				log.Printf("incoming: replay von %s (bereits zugestellt oder gutgeschrieben) — übersprungen", hex.EncodeToString(env.MsgID[:])[:12])
				continue
			}
			// Porto-Reziprozität: receiver-side minimum via the central
			// RequiredSats formula. P2 SCHARFSCHALTUNG (§3.2, F-01): with the
			// sender-side quote flow live, underpaid letters are REJECTED —
			// no delivery, no credit; the sats stay unclaimed in our LND
			// (auto-refund is P5). postage.enforce=log keeps the P1
			// transition mode (deliver + warn + journal) for T19.
			required := checkIngestPostage(l, p, acct, env, update.AmtPaid, update.RHashHex)
			if enforceReject(cfg, update.AmtPaid, required) {
				log.Printf("incoming: REJECTED underpaid letter for %s: paid=%d < required=%d sats — verworfen, Sats unverbucht (unclaimed), Peers informiert",
					acct.Name, update.AmtPaid, required)
				notifyRejected(cfg, hex.EncodeToString(env.MsgID[:]), update.AmtPaid, required)
				continue
			}
			seq, inserted, err2 := l.PutMessage(env.MsgID, acct.ID, envRaw, update.AmtPaid*1000)
			if err2 != nil {
				log.Printf("incoming: mailbox put error: %v", err2)
				continue
			}
			if !inserted {
				continue // duplicate event: do NOT credit the postage pot twice
			}
			creditRef := hex.EncodeToString(env.MsgID[:])
			// §25 G1: stamp inflow with the daily rate when the feed has one
			if snap, ok := feed.Current(); ok {
				err2 = l.ApplyDeltaMeta(acct.Name, update.AmtPaid*1000, ledger.KindPostageIn, creditRef, "btc", &snap)
			} else {
				err2 = l.CreditRecipient(acct.Name, update.AmtPaid*1000, creditRef)
			}
			if err2 != nil {
				log.Printf("incoming: credit error for %s: %v", acct.Name, err2)
			}
			log.Printf("incoming: msg stored for %s seq=%d amt=%d", acct.Name, seq, update.AmtPaid)
			// Blob mirror (spec 6.4): receiving relay fetches referenced blobs from the peer and grants ACL
			if cfg.RelaySecret != "" && len(env.BlobRefs) > 0 {
				mirrorBlobs(cfg, l, env.BlobRefs, acct.ID, acct.Name)
			}
		}
	}()

	// On-chain top-up ingest (§30.1 BIP-21): credit confirmed receives on
	// addresses handed out by POST /v1/topup; ledger dedupes by txid.
	go func() {
		ch, err := ln.SubscribeTransactions(ctx)
		if err != nil {
			log.Printf("onchain sub: %v", err)
			return
		}
		for tx := range ch {
			if tx.Error != nil {
				log.Printf("onchain sub error: %v", tx.Error)
				continue
			}
			if tx.NumConfirmations < 1 || tx.AmountSats <= 0 {
				continue
			}
			// §25 G1: stamp inflow with the daily rate when the feed has one
			var snap *ledger.RateStamp
			if rs, ok := feed.Current(); ok {
				snap = &rs
			}
			credited, err2 := l.CreditOnchainTopup(tx.TxHash, tx.DestAddresses, tx.AmountSats, snap)
			if err2 != nil {
				log.Printf("onchain topup: %v", err2)
				continue
			}
			if credited {
				log.Printf("onchain topup: +%d sats (tx=%s)", tx.AmountSats, tx.TxHash)
			}
		}
	}()

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Println("shutting down...")
		cancel()
		os.Exit(0)
	}()

	log.Printf("relayd %s starting (lnd=%s)", cfg.Name, cfg.LND.RPCHost)
	if cfg.Admin.Listen != "" {
		go func() {
			log.Printf("relayd %s: admin panel on %s (LAN)", cfg.Name, cfg.Admin.Listen)
			if err := srv.AdminListenAndServe(); err != nil {
				log.Printf("admin server: %v", err)
			}
		}()
	}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("server: %v", err)
	}
}

// replayAlreadySettled guards the ingest loop against replayed settled
// invoices (P2-I01). After the recipient deletes a delivered mail the mailbox
// row is gone, but the invoice can still arrive in the post-restart replay
// window: HasMessage alone would then reprocess the paid letter — a false
// re-reject at raised postage, or a SECOND postage_in credit. txlog rows
// survive mail deletion, so MsgWasCredited(hex(msgID)) closes the gap for
// both the regular and the welcome/signup credit.
func replayAlreadySettled(l *ledger.Ledger, msgID [32]byte) bool {
	if exists, herr := l.HasMessage(msgID); herr == nil && exists {
		return true
	}
	credited, herr := l.MsgWasCredited(hex.EncodeToString(msgID[:]))
	return herr == nil && credited
}

// checkIngestPostage: receiver-side enforcement check (plan v3.1 §3.2) —
// an underpaid keysend is warned + journaled in unclaimed_postage. The
// delivery decision lives in the caller: enforceReject (P2 Scharfschaltung)
// discards the letter unless postage.enforce=log keeps the P1 transition mode.
// Trustless: measures update.AmtPaid, never client claims. required =
// max(basis, overrideEff, lastPaid[recipient][sha256(sender pubkey)]).
func checkIngestPostage(l *ledger.Ledger, p *postage.Service, acct *ledger.Account, env *envelope.Envelope, amtPaidSats int64, rHashHex string) int64 {
	senderHash := sha256.Sum256(env.SenderPubkey[:])
	var lastPaidMsat int64
	if ms, ok, err := l.GetPeerPostage(acct.ID, senderHash); err != nil {
		log.Printf("incoming: postage memory lookup: %v", err)
	} else if ok {
		lastPaidMsat = ms
	}
	required, basis := p.RequiredSats(acct.PostageMEur, lastPaidMsat, env.Signup)
	if amtPaidSats < required {
		log.Printf("incoming: UNDERPAID for %s: paid=%d < required=%d sats (basis=%s signup=%v r_hash=%s)",
			acct.Name, amtPaidSats, required, basis, env.Signup, rHashHex)
		if err := l.LogUnclaimed(rHashHex, amtPaidSats*1000, required*1000, senderHash[:], hex.EncodeToString(env.MsgID[:])); err != nil {
			log.Printf("incoming: unclaimed postage journal: %v", err)
		}
	}
	return required
}

// enforceReject: P2 Scharfschaltung (§3.2) — underpaid keysends are discarded
// (no delivery/credit) unless postage.enforce=log keeps the P1 log-only
// transition mode. Default (empty) = reject.
func enforceReject(cfg *config.Config, paidSats, requiredSats int64) bool {
	return cfg.Postage.Enforce != "log" && paidSats < requiredSats
}

// notifyRejected: best-effort peer broadcast so the SENDER's relay marks the
// outbox entry 'rejected-underpaid' (user sees why the letter vanished).
// Same fan-out pattern as the receipt mirror; a failing peer only loses the
// notification, never the audit trail (unclaimed_postage is already written).
func notifyRejected(cfg *config.Config, msgIDHex string, paidSats, requiredSats int64) {
	body, err := json.Marshal(map[string]any{
		"msg_id": msgIDHex, "paid_sats": paidSats, "required_sats": requiredSats,
	})
	if err != nil {
		return
	}
	for i := range cfg.Peers {
		p := cfg.Peers[i]
		if p.URL == "" {
			continue
		}
		req, _ := http.NewRequest("POST", p.URL+"/v1/relay/reject", bytes.NewReader(body))
		req.Header.Set("X-Relay-Secret", p.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := cfg.PeerHTTP(10 * time.Second).Do(req)
		if err != nil {
			log.Printf("relay-reject notify %s: %v", p.Name, err)
			continue
		}
		resp.Body.Close()
	}
}

func mirrorBlobs(cfg *config.Config, l *ledger.Ledger, refs [][32]byte, acctID int64, acctName string) {
	for _, ref := range refs {
		hexSha := hex.EncodeToString(ref[:])
		raw, ok := mirrorOneBlob(cfg, l, ref, acctID, acctName)
		if !ok || raw == nil {
			continue
		}
		// Manifest walk (spec 6.5): mirrored envelope refs that are chunk
		// manifests pull their slices too — one level only, best effort.
		man, err := relaysrv.ParseChunkManifest(raw)
		if err != nil {
			if !errors.Is(err, relaysrv.ErrNotManifest) {
				log.Printf("mirror: blob %s… als Manifest verworfen: %v (Brief trotzdem zugestellt)", hexSha[:12], err)
			}
			continue
		}
		got := 0
		for _, p := range man.Chunks {
			if _, ok := mirrorOneBlob(cfg, l, p, acctID, acctName); ok {
				got++ // per-slice failure is logged in mirrorOneBlob; a missing
			} // slice must not sink the rest (recipient UI shows it as unloadable)
		}
		log.Printf("mirror: manifest %s…: %d/%d Scheiben gespiegelt (%d bytes deklariert)", hexSha[:12], got, len(man.Chunks), man.Size)
	}
}

// mirrorOneBlob fetches one blob from the peers, stores it locally and grants
// the recipient ACL. Returns the bytes (for manifest sniffing) and whether the
// blob is available.
func mirrorOneBlob(cfg *config.Config, l *ledger.Ledger, ref [32]byte, acctID int64, acctName string) ([]byte, bool) {
	hexSha := hex.EncodeToString(ref[:])
	loc := cfg.DataDir + "/blob/" + hexSha[:2] + "/" + hexSha
	if st, err := os.Stat(loc); err == nil {
		l.RegisterBlobRef(acctID, ref, st.Size(), "mail")
		raw, _ := os.ReadFile(loc) // shortcut: read whole blob to sniff for a manifest; manifests are tiny
		return raw, true
	}
	var raw []byte
	for i := range cfg.Peers {
		p := cfg.Peers[i]
		if p.URL == "" {
			continue
		}
		req, _ := http.NewRequest("GET", p.URL+"/v1/relay/blob/"+hexSha, nil)
		req.Header.Set("X-Relay-Secret", p.Token)
		// Etappe T: shared client — routes through tor.socks5 when set,
		// which is what makes *.onion peer URLs dialable at all.
		resp, err := cfg.PeerHTTP(30 * time.Second).Do(req)
		if err != nil || resp.StatusCode != 200 {
			if resp != nil {
				resp.Body.Close()
			}
			continue
		}
		raw, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		if err == nil {
			break
		}
	}
	if raw == nil {
		log.Printf("mirror: blob %s nicht abrufbar (nachricht trotzdem zugestellt)", hexSha[:12])
		return nil, false
	}
	if h := sha256.Sum256(raw); h != ref {
		log.Printf("mirror: sha mismatch fuer %s", hexSha[:12])
		return nil, false
	}
	os.MkdirAll(cfg.DataDir+"/blob/"+hexSha[:2], 0700)
	if err := os.WriteFile(loc, raw, 0600); err != nil {
		log.Printf("mirror: write %s: %v", hexSha[:12], err)
		return nil, false
	}
	l.RegisterBlobRef(acctID, ref, int64(len(raw)), "mail")
	log.Printf("mirror: blob %s gespiegelt fuer %s (%d bytes)", hexSha[:12], acctName, len(raw))
	return raw, true
}
