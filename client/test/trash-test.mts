// Unit tests for LWW trash/restore state sync and legacy deleted compatibility.
import { StateSync, mergeDocs, emptyDoc } from "../src/state";

function ok(cond: boolean, msg: string) {
  if (!cond) { console.error("FAIL:", msg); process.exit(1); }
}

// 1. emptyDoc stays unchanged (no trash key unless used -> golden parity)
ok(!("trash" in emptyDoc()), "emptyDoc omits trash key");
ok(!("trash" in mergeDocs(emptyDoc(), emptyDoc())), "mergeDocs omits trash when both empty");

// 2. LWW merge: newer ts wins, tie favors gone (restored/purged)
const m1 = mergeDocs(
  { ...emptyDoc(), trash: { a: { ts: 10 }, b: { ts: 5 }, c: { ts: 7 } } },
  { ...emptyDoc(), trash: { a: { ts: 11, gone: 1 }, b: { ts: 5, gone: 1 }, c: { ts: 4, gone: 1 } } },
);
ok(m1.trash?.a.gone === 1 && m1.trash.a.ts === 11, "newer restore wins over older trash");
ok(m1.trash?.b.gone === 1, "tie favors gone");
ok(!m1.trash?.c.gone && m1.trash?.c.ts === 7, "newer trash wins over older restore");

// 3. StateSync lifecycle: legacy deleted -> trash -> restore -> re-trash -> purge
const s = new StateSync("http://unused", new Uint8Array(32).fill(1), () => "", "test-trash-key");
s.doc.deleted["legacy1"] = 1;
ok(s.isTrashed("legacy1"), "legacy deleted counts as trashed");
s.restoreMail("legacy1");
ok(!s.isTrashed("legacy1"), "restored legacy mail is no longer trashed");
ok(!s.doc.deleted["legacy1"], "restore clears legacy deleted flag");

s.trashMail("m1");
ok(s.isTrashed("m1"), "trashMail marks trashed");
s.restoreMail("m1");
ok(!s.isTrashed("m1"), "restoreMail un-trashes");
s.trashMail("m1");
ok(s.isTrashed("m1"), "re-trash resurrects trash entry");
s.doc.read["m1"] = 1;
s.purgeMail("m1");
ok(!s.isTrashed("m1") && !s.doc.read["m1"], "purgeMail clears trash and read");

console.log("OK trash-test: all checks passed");
