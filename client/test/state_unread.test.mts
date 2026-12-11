// Unit tests for LWW read/unread state (read_lww) and legacy `read` compatibility.
import { StateSync, mergeDocs, emptyDoc } from "../src/state";

function ok(cond: boolean, msg: string) {
  if (!cond) { console.error("FAIL:", msg); process.exit(1); }
}

// 1. Golden parity: read_lww stays omitted until used (legacy snapshots stable)
ok(!("read_lww" in emptyDoc()), "emptyDoc omits read_lww key");
ok(!("read_lww" in mergeDocs(emptyDoc(), emptyDoc())), "mergeDocs omits read_lww when both empty");
const legacy = mergeDocs({ ...emptyDoc(), read: { a: 1 } }, emptyDoc());
ok(legacy.read["a"] === 1 && !("read_lww" in legacy), "legacy read-only merge keeps read map, no read_lww");

// 2. LWW merge: newer ts wins, tie favors gone (unread) — same rules as trash
const m1 = mergeDocs(
  { ...emptyDoc(), read_lww: { a: { ts: 10 }, b: { ts: 5 }, c: { ts: 7 } } },
  { ...emptyDoc(), read_lww: { a: { ts: 11, gone: 1 }, b: { ts: 5, gone: 1 }, c: { ts: 4, gone: 1 } } },
);
ok(m1.read_lww?.a.gone === 1 && m1.read_lww.a.ts === 11, "newer unread wins over older read");
ok(m1.read_lww?.b.gone === 1, "tie favors gone (unread)");
ok(!m1.read_lww?.c.gone && m1.read_lww?.c.ts === 7, "newer read wins over older unread");

// 3. A gone tombstone removes the msg_id from the merged legacy read map
const m2 = mergeDocs(
  { ...emptyDoc(), read: { x: 1, y: 1 } },
  { ...emptyDoc(), read_lww: { x: { ts: 3, gone: 1 } } },
);
ok(!m2.read["x"] && m2.read["y"] === 1, "unread tombstone deletes key from merged read");

// 4. StateSync lifecycle: legacy read -> markUnread -> markRead with strict ts growth
const s = new StateSync("http://unused", new Uint8Array(32).fill(1), () => "", "test-unread-key");
s.doc.read["legacy1"] = 1;
ok(s.isRead("legacy1"), "legacy read map counts as read");
ok(!s.isRead("unknown"), "unknown msg is unread");
ok(!("read_lww" in s.doc), "isRead does not create read_lww");

s.markRead("plain1");
ok(s.isRead("plain1") && !s.doc.read_lww?.["plain1"], "markRead without tombstone leaves read_lww untouched");

s.markUnread("legacy1");
ok(!s.isRead("legacy1"), "markUnread flips legacy read mail to unread");
ok(!s.doc.read["legacy1"], "markUnread deletes the legacy read key");
const tombTs = s.doc.read_lww?.["legacy1"]?.ts || 0;
ok(s.doc.read_lww?.["legacy1"]?.gone === 1 && tombTs > 0, "markUnread writes gone tombstone with ts");

s.markRead("legacy1");
ok(s.isRead("legacy1"), "markRead flips the tombstone back to read");
ok(s.doc.read["legacy1"] === 1, "markRead restores the legacy read key");
ok(!s.doc.read_lww?.["legacy1"]?.gone, "markRead clears gone on an existing entry");
ok((s.doc.read_lww?.["legacy1"]?.ts || 0) > tombTs, "markRead stamps a strictly newer ts than the tombstone");

// 5. Cross-device: device B has a legacy read, device A marks unread -> merge wins for A
const devA = new StateSync("http://unused", new Uint8Array(32).fill(1), () => "", "test-unread-a");
devA.markUnread("m9");
const merged = mergeDocs({ ...emptyDoc(), read: { m9: 1 } }, devA.doc);
ok(!merged.read["m9"], "merged doc drops the legacy read key for an unread tombstone");
const s2 = new StateSync("http://unused", new Uint8Array(32).fill(1), () => "", "test-unread-b");
s2.doc = merged;
ok(!s2.isRead("m9"), "device B sees the mail as unread after merging device A's tombstone");
s2.markRead("m9");
ok(s2.isRead("m9"), "device B can re-read the mail (tombstone flips with newer ts)");

console.log("OK state_unread: all checks passed");
