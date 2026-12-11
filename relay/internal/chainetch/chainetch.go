// Package chainetch builds and broadcasts Bitcoin OP_RETURN transactions
// (max 80 UTF-8 bytes, optional nLockTime for block targeting) using LND walletrpc
// PSBTs without requiring bitcoind or extra dependencies.
package chainetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/lightningmail/relay/internal/lnclient"
)

const (
	MaxBytes  = 80
	EstVBytes = 160 // 1 Taproot input + OP_RETURN + 1 Taproot change output
)

var blockRe = regexp.MustCompile(`(?i)\bblock\s*[:=#]?\s*(\d{1,9})\b`)

// ValidateText extracts the first non-empty line from body and enforces
// 1..80 printable UTF-8 bytes (standard OP_RETURN relay limit).
func ValidateText(body string) (string, error) {
	line := ""
	for _, l := range strings.Split(body, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			line = t
			break
		}
	}
	if line == "" {
		return "", errors.New("text is empty")
	}
	if !utf8.ValidString(line) {
		return "", errors.New("text must be valid UTF-8")
	}
	for _, r := range line {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("control characters are not allowed")
		}
	}
	if len(line) > MaxBytes {
		return "", fmt.Errorf("text is %d bytes (max %d bytes)", len(line), MaxBytes)
	}
	return line, nil
}

// ParseTargetBlock extracts an optional "block:<N>" directive from a mail subject.
// Returns 0 for immediate inclusion (next block).
func ParseTargetBlock(subject string) (uint32, error) {
	m := blockRe.FindStringSubmatch(subject)
	if m == nil {
		return 0, nil
	}
	n, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil || n == 0 || n >= 500_000_000 { // nLockTime >= 500M is unix timestamp, not block height
		return 0, fmt.Errorf("invalid target block: %s", m[1])
	}
	return uint32(n), nil
}

func appendVarint(b []byte, n uint64) []byte {
	switch {
	case n < 0xfd:
		return append(b, byte(n))
	case n <= 0xffff:
		b = append(b, 0xfd)
		return binary.LittleEndian.AppendUint16(b, uint16(n))
	default:
		b = append(b, 0xfe)
		return binary.LittleEndian.AppendUint32(b, uint32(n))
	}
}

// BuildOpReturnPSBT constructs a minimal BIP-174 template PSBT (0 inputs,
// 1 zero-sat OP_RETURN output, nLockTime) ready for LND FundPsbt.
func BuildOpReturnPSBT(text string, locktime uint32) ([]byte, error) {
	clean, err := ValidateText(text)
	if err != nil {
		return nil, err
	}
	payload := []byte(clean)
	var script []byte
	if len(payload) <= 75 {
		script = append([]byte{0x6a, byte(len(payload))}, payload...)
	} else {
		script = append([]byte{0x6a, 0x4c, byte(len(payload))}, payload...)
	}

	var tx []byte
	tx = binary.LittleEndian.AppendUint32(tx, 2) // version 2
	tx = append(tx, 0x00)                        // 0 inputs (LND selects UTXOs)
	tx = append(tx, 0x01)                        // 1 output
	tx = binary.LittleEndian.AppendUint64(tx, 0) // 0 sats
	tx = appendVarint(tx, uint64(len(script)))
	tx = append(tx, script...)
	tx = binary.LittleEndian.AppendUint32(tx, locktime)

	var psbt []byte
	psbt = append(psbt, 'p', 's', 'b', 't', 0xff)
	psbt = append(psbt, 0x01, 0x00) // global key 0x00 = unsigned tx
	psbt = appendVarint(psbt, uint64(len(tx)))
	psbt = append(psbt, tx...)
	psbt = append(psbt, 0x00) // end global map
	psbt = append(psbt, 0x00) // empty output 0 map
	return psbt, nil
}

func readVarint(r *bytes.Reader) (uint64, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	switch b {
	case 0xfd:
		var v uint16
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		return uint64(v), nil
	case 0xfe:
		var v uint32
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		return uint64(v), nil
	case 0xff:
		var v uint64
		if err := binary.Read(r, binary.LittleEndian, &v); err != nil {
			return 0, err
		}
		return v, nil
	default:
		return uint64(b), nil
	}
}

// TxIDFromRaw computes the canonical Bitcoin TXID (reversed double-SHA256 of
// the non-witness serialization) from a raw serialized transaction.
func TxIDFromRaw(raw []byte) (string, error) {
	if len(raw) < 10 {
		return "", errors.New("raw tx too short")
	}
	r := bytes.NewReader(raw)
	var version [4]byte
	if _, err := r.Read(version[:]); err != nil {
		return "", err
	}
	var stripped []byte
	stripped = append(stripped, version[:]...)

	// Detect BIP-144 segwit marker (0x00) + flag (0x01)
	b0, err := r.ReadByte()
	if err != nil {
		return "", err
	}
	segwit := false
	if b0 == 0x00 {
		flag, err := r.ReadByte()
		if err != nil || flag == 0 {
			return "", errors.New("invalid segwit flag")
		}
		segwit = true
	} else {
		_ = r.UnreadByte()
	}

	vinStart := len(raw) - r.Len()
	vinCount, err := readVarint(r)
	if err != nil {
		return "", err
	}
	for i := uint64(0); i < vinCount; i++ {
		if _, err := r.Seek(36, 1); err != nil { // txid(32) + vout(4)
			return "", err
		}
		slen, err := readVarint(r)
		if err != nil {
			return "", err
		}
		if _, err := r.Seek(int64(slen)+4, 1); err != nil { // scriptSig + sequence(4)
			return "", err
		}
	}
	voutCount, err := readVarint(r)
	if err != nil {
		return "", err
	}
	for i := uint64(0); i < voutCount; i++ {
		if _, err := r.Seek(8, 1); err != nil { // value(8)
			return "", err
		}
		slen, err := readVarint(r)
		if err != nil {
			return "", err
		}
		if _, err := r.Seek(int64(slen), 1); err != nil {
			return "", err
		}
	}
	voutEnd := len(raw) - r.Len()
	stripped = append(stripped, raw[vinStart:voutEnd]...)
	if segwit {
		// Skip witness stacks; last 4 bytes of raw are nLockTime.
		if len(raw)-voutEnd < 4 {
			return "", errors.New("truncated segwit tx")
		}
		stripped = append(stripped, raw[len(raw)-4:]...)
	} else {
		if len(raw)-voutEnd != 4 {
			return "", errors.New("unexpected trailing bytes in legacy tx")
		}
		stripped = append(stripped, raw[voutEnd:]...)
	}
	h1 := sha256.Sum256(stripped)
	h2 := sha256.Sum256(h1[:])
	for i, j := 0, len(h2)-1; i < j; i, j = i+1, j-1 {
		h2[i], h2[j] = h2[j], h2[i]
	}
	return hex.EncodeToString(h2[:]), nil
}

// Etch builds, signs, and broadcasts an OP_RETURN transaction via LND walletrpc.
// When targetBlock > 0, nLockTime is set to targetBlock-1 so it cannot be mined early.
func Etch(ctx context.Context, ln *lnclient.Client, text string, targetBlock uint32, satPerVByte int64, label string) (string, error) {
	var locktime uint32
	if targetBlock > 0 {
		locktime = targetBlock - 1
	}
	psbtBytes, err := BuildOpReturnPSBT(text, locktime)
	if err != nil {
		return "", err
	}
	funded, err := ln.FundPsbt(ctx, base64.StdEncoding.EncodeToString(psbtBytes), satPerVByte)
	if err != nil {
		return "", err
	}
	rawB64, err := ln.FinalizePsbt(ctx, funded)
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(rawB64)
	if err != nil {
		return "", fmt.Errorf("decode raw tx: %w", err)
	}
	txid, err := TxIDFromRaw(raw)
	if err != nil {
		return "", fmt.Errorf("txid: %w", err)
	}
	if err := ln.PublishTransaction(ctx, rawB64, label); err != nil {
		return "", err
	}
	return txid, nil
}
