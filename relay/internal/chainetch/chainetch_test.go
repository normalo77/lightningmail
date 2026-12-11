package chainetch

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestValidateText(t *testing.T) {
	got, err := ValidateText("\n  bernd war hier  \nsecond line ignored")
	if err != nil || got != "bernd war hier" {
		t.Fatalf("got=%q err=%v", got, err)
	}
	if _, err := ValidateText("   \n\t "); err == nil {
		t.Fatal("expected error on empty text")
	}
	if _, err := ValidateText(strings.Repeat("a", 80)); err != nil {
		t.Fatalf("80 bytes should pass: %v", err)
	}
	if _, err := ValidateText(strings.Repeat("a", 81)); err == nil {
		t.Fatal("81 bytes must fail")
	}
	if _, err := ValidateText("ok\x07bell"); err == nil {
		t.Fatal("control char must fail")
	}
}

func TestParseTargetBlock(t *testing.T) {
	cases := map[string]uint32{
		"":              0,
		"hello":         0,
		"block:1000000": 1000000,
		"Block 1000000": 1000000,
		"BLOCK#999999":  999999,
	}
	for in, want := range cases {
		got, err := ParseTargetBlock(in)
		if err != nil || got != want {
			t.Fatalf("ParseTargetBlock(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := ParseTargetBlock("block:500000000"); err == nil {
		t.Fatal("timestamp-range locktime must fail")
	}
}

func TestBuildOpReturnPSBT(t *testing.T) {
	// Short payload (<= 75 bytes): OP_RETURN <len> <payload>
	psbt, err := BuildOpReturnPSBT("bernd war hier", 999999)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(psbt, []byte{'p', 's', 'b', 't', 0xff}) {
		t.Fatal("missing psbt magic")
	}
	if !bytes.Contains(psbt, append([]byte{0x6a, 14}, []byte("bernd war hier")...)) {
		t.Fatal("missing OP_RETURN script")
	}
	var lt [4]byte
	binary.LittleEndian.PutUint32(lt[:], 999999)
	if !bytes.Contains(psbt, lt[:]) {
		t.Fatal("missing locktime 999999")
	}

	// 80-byte payload: OP_RETURN OP_PUSHDATA1 80 <payload>
	longTxt := strings.Repeat("x", 80)
	psbt80, err := BuildOpReturnPSBT(longTxt, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(psbt80, []byte{0x6a, 0x4c, 80}) {
		t.Fatal("missing OP_PUSHDATA1 for 80-byte payload")
	}
}

func TestTxIDFromRawSegwitAndLegacy(t *testing.T) {
	// Minimal legacy tx (1 input, 1 output) vs same tx with segwit marker/flag + witness:
	// both MUST produce the exact same TXID.
	var core []byte
	core = append(core, 0x01)                                 // 1 input
	core = append(core, make([]byte, 32)...)                  // prev txid
	core = binary.LittleEndian.AppendUint32(core, 0)          // prev vout
	core = append(core, 0x00)                                 // empty scriptSig
	core = binary.LittleEndian.AppendUint32(core, 0xfffffffd) // sequence
	core = append(core, 0x01)                                 // 1 output
	core = binary.LittleEndian.AppendUint64(core, 0)          // 0 sats
	core = append(core, 0x06, 0x6a, 0x04, 't', 'e', 's', 't') // OP_RETURN "test"
	lt := binary.LittleEndian.AppendUint32(nil, 999999)
	ver := binary.LittleEndian.AppendUint32(nil, 2)

	legacy := append(append(append([]byte{}, ver...), core...), lt...)
	segwit := append(append([]byte{}, ver...), 0x00, 0x01)
	segwit = append(segwit, core...)
	segwit = append(segwit, 0x01, 0x02, 0xaa, 0xbb) // 1 witness item of 2 bytes
	segwit = append(segwit, lt...)

	id1, err := TxIDFromRaw(legacy)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := TxIDFromRaw(segwit)
	if err != nil {
		t.Fatal(err)
	}
	if len(id1) != 64 || id1 != id2 {
		t.Fatalf("txid mismatch: legacy=%s segwit=%s", id1, id2)
	}
}
