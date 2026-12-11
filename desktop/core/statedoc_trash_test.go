package core

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Trash + read-LWW behaviour (state.ts parity): lifecycle, merge LWW rules
// and the golden-stability guarantee (nil maps stay omitted).

func TestTrashLifecycle(t *testing.T) {
	d := EmptyDoc()
	if d.IsTrashed("m1") {
		t.Fatal("fresh doc: nothing trashed")
	}
	d.MarkDeleted("legacy")
	if !d.IsTrashed("legacy") {
		t.Fatal("legacy deleted must count as trashed")
	}

	d.TrashMail("m1")
	if !d.IsTrashed("m1") {
		t.Fatal("TrashMail -> IsTrashed")
	}
	if e := d.Trash["m1"]; e.Gone != 0 || e.Ts == 0 {
		t.Fatalf("trash entry = %+v, want live entry with ts", e)
	}
	prev := d.Trash["m1"].Ts
	d.TrashMail("m1")
	if d.Trash["m1"].Ts <= prev {
		t.Fatal("re-trash must strictly restamp ts")
	}

	d.RestoreMail("m1")
	if d.IsTrashed("m1") {
		t.Fatal("RestoreMail -> not trashed")
	}
	if d.Trash["m1"].Gone != 1 {
		t.Fatal("restore leaves a gone:1 tombstone")
	}

	d.RestoreMail("legacy")
	if _, ok := d.Deleted["legacy"]; ok {
		t.Fatal("restore must drop the legacy deleted key")
	}

	d.MarkRead("m1")
	d.PurgeMail("m1")
	if d.IsTrashed("m1") || d.IsRead("m1") {
		t.Fatal("purge clears trash and read state")
	}
	if _, ok := d.Read["m1"]; ok {
		t.Fatal("purge must drop the legacy read key")
	}
}

func TestReadLWW(t *testing.T) {
	d := EmptyDoc()
	if d.IsRead("m") {
		t.Fatal("fresh doc: unread")
	}
	d.Read["old"] = 1
	if !d.IsRead("old") {
		t.Fatal("legacy read map must still decide without read_lww")
	}

	d.MarkRead("m")
	if !d.IsRead("m") || d.Read["m"] != 1 {
		t.Fatal("MarkRead sets the legacy flag")
	}
	if _, ok := d.ReadLWW["m"]; ok {
		t.Fatal("MarkRead must not create a read_lww entry from nothing")
	}

	d.MarkUnread("m")
	if d.IsRead("m") {
		t.Fatal("MarkUnread -> unread")
	}
	if _, ok := d.Read["m"]; ok {
		t.Fatal("MarkUnread must drop the legacy read key")
	}
	e := d.ReadLWW["m"]
	if e.Gone != 1 {
		t.Fatalf("read_lww entry = %+v, want gone:1", e)
	}

	d.MarkRead("m")
	if !d.IsRead("m") || d.Read["m"] != 1 {
		t.Fatal("re-read after unread")
	}
	if e2 := d.ReadLWW["m"]; e2.Gone != 0 || e2.Ts <= e.Ts {
		t.Fatalf("read_lww entry = %+v, want live with ts > %d", e2, e.Ts)
	}
}

func TestMergeTrashReadLWW(t *testing.T) {
	a, b := EmptyDoc(), EmptyDoc()

	// nil in -> nil out: golden snapshots stay byte-identical
	out := MergeDocs(a, b)
	if out.Trash != nil || out.ReadLWW != nil {
		t.Fatal("empty merge must keep trash/read_lww nil")
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "trash") || strings.Contains(string(raw), "read_lww") {
		t.Fatalf("marshal leaked empty maps: %s", raw)
	}

	// LWW per msg_id: higher ts wins; on equal ts gone wins (state.ts:94)
	a.Trash = map[string]TrashEntry{"m1": {Ts: 5}, "m2": {Ts: 7, Gone: 1}, "m3": {Ts: 9}, "only-a": {Ts: 1}}
	b.Trash = map[string]TrashEntry{"m1": {Ts: 6, Gone: 1}, "m2": {Ts: 7}, "m3": {Ts: 9, Gone: 1}, "only-b": {Ts: 2}}
	out = MergeDocs(a, b)
	want := map[string]TrashEntry{
		"m1":     {Ts: 6, Gone: 1}, // higher ts wins even as tombstone
		"m2":     {Ts: 7, Gone: 1}, // tie -> gone wins
		"m3":     {Ts: 9, Gone: 1}, // tie -> gone wins
		"only-a": {Ts: 1},
		"only-b": {Ts: 2},
	}
	if !reflect.DeepEqual(out.Trash, want) {
		t.Fatalf("trash merge = %v, want %v", out.Trash, want)
	}

	// a-side wins ties when both are live or both gone (x stays on !newer)
	a.Trash = map[string]TrashEntry{"t": {Ts: 4}}
	b.Trash = map[string]TrashEntry{"t": {Ts: 4}}
	if got := MergeDocs(a, b).Trash["t"]; got.Ts != 4 || got.Gone != 0 {
		t.Fatalf("tie live/live = %+v, want a-side entry", got)
	}

	// read_lww merges the same way and an unread tombstone beats the
	// OR-merged legacy read flag
	a2, b2 := EmptyDoc(), EmptyDoc()
	a2.Read["m9"] = 1
	a2.Read["m8"] = 1
	b2.ReadLWW = map[string]TrashEntry{"m9": {Ts: 3, Gone: 1}, "m8": {Ts: 3}}
	out = MergeDocs(a2, b2)
	if _, ok := out.Read["m9"]; ok {
		t.Fatal("gone read_lww entry must delete the OR-merged read key")
	}
	if out.IsRead("m9") {
		t.Fatal("m9 must be unread after merge")
	}
	if _, ok := out.Read["m8"]; !ok {
		t.Fatal("live read_lww entry keeps the legacy read key")
	}
	if !out.IsRead("m8") {
		t.Fatal("m8 stays read")
	}
	if !reflect.DeepEqual(out.ReadLWW, b2.ReadLWW) {
		t.Fatalf("read_lww merge = %v, want %v", out.ReadLWW, b2.ReadLWW)
	}

	// merging a doc WITHOUT trash into one WITH trash keeps the entries
	c := EmptyDoc()
	c.Trash = map[string]TrashEntry{"x": {Ts: 8, Gone: 1}}
	if got := MergeDocs(c, EmptyDoc()).Trash; !reflect.DeepEqual(got, c.Trash) {
		t.Fatalf("one-sided trash = %v, want %v", got, c.Trash)
	}
}

// round trip: sealed docs with trash/read_lww survive open unchanged.
func TestTrashJSONRoundTrip(t *testing.T) {
	d := EmptyDoc()
	d.TrashMail("m1")
	d.MarkUnread("m2")
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var back StateDoc
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	back.normalize()
	if !reflect.DeepEqual(d, back) {
		t.Fatalf("round trip mismatch:\n got %s\nwant %s", raw, mustJSON(d))
	}
	if !back.IsTrashed("m1") || back.IsRead("m2") {
		t.Fatal("flags lost in round trip")
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
