// state.ts — M2.5: encrypted state slot per account, devices merge via OR.
// DOM-free (headless test + PWA share the path). Key = the own mailbox pair
// (self-ECIES); the relay only sees version + opaque blob.
import { encryptPayload, decryptPayload, toHex, fromHex, pubFromPriv } from "./crypto";

export type Draft = { id: string; ts: number; to: string; subject: string; body: string; gone?: 1 };
// Sent folder inside the state doc (star sync). body max. 2000 chars — the
// 256-kB slot must stay lean; 150 newest entries.
export type SentItem = { msg_id: string; ts: number; to: string; subject: string; body?: string; bytes: number };
// Etappe A: private address book. Field names ~ vCard 4.0 (N/FN/ORG/TITLE/...).
// shortcut: the state slot caps at 256 kB (relay) -> ~500 contacts; on overflow
// per-field subtiles are needed, not before beta.
export type Contact = {
  id: string; ts: number; gone?: 1;
  name: string; given: string; org: string; title: string; url: string;
  cell: string; phone: string; fax: string; email: string; addr: string;
  lnaddr: string; pubkey: string; pgp: string; note: string;
  btc: string; crypto: string; // BTC receiving address, rest free-form ("LTC: ltc1...; XMR: 8...")
};
// Etappe J: drive entry (file/folder) in the state doc. parent = 'root' or the
// id of a kind:'d' entry. size = encrypted/stored bytes (counts toward the
// quota), size_plain = plaintext length, msha = manifest blob (kind:'f').
// shortcut: the state slot caps at 256 kB -> a few hundred entries easily;
// paging only needed at thousands, not before beta.
export type DriveEntry = {
  id: string; ts: number; gone?: 1;
  name: string; parent: string; kind: 'f' | 'd';
  size: number; size_plain: number; mime: string; msha?: string;
};
// LWW trash state per msg_id: active entry = in trash, gone:1 = restored/purged.
// Supersedes legacy OR-only `deleted` so messages can be restored across devices.
export type TrashEntry = { ts: number; gone?: 1 };
export type StateDoc = {
  read: Record<string, 1>;
  spam: Record<string, 1>;
  deleted: Record<string, 1>;
  trash?: Record<string, TrashEntry>;
  // LWW read state per msg_id (same pattern as trash): entry present = read,
  // gone:1 = unread. Supersedes the legacy OR-only `read` map so mails can be
  // marked unread across devices. Omitted when empty (golden snapshot parity).
  read_lww?: Record<string, TrashEntry>;
  drafts: Draft[];
  sent: SentItem[];
  contacts: Record<string, Contact>;
  files: Record<string, DriveEntry>;
};
export const emptyDoc = (): StateDoc => ({ read: {}, spam: {}, deleted: {}, drafts: [], sent: [], contacts: {}, files: {} });

const cat = (a: Uint8Array, b: Uint8Array): Uint8Array => {
  const o = new Uint8Array(a.length + b.length); o.set(a, 0); o.set(b, a.length); return o;
};

// Merge: flags OR (read stays read, spam stays spam — un-marking is a new
// state change with its own push); drafts LWW per id, tombstones persist.
export function mergeDocs(a: StateDoc, b: StateDoc): StateDoc {
  const out: StateDoc = {
    read: { ...a.read, ...b.read },
    spam: { ...a.spam, ...b.spam },
    deleted: { ...a.deleted, ...b.deleted },
    drafts: [],
    sent: [],
    contacts: {},
    files: {},
  };
  const byId: Record<string, Draft> = {};
  // LWW per id; on equal ts (same-second two-devices) the tombstone decides.
  // Later re-creation stamps max(now,prev)+1 and thus wins strictly over any
  // older grave. (gone-priority EVERYWHERE was the 15.11. bug)
  const wins = (d: { ts: number; gone?: 1 }, cur?: { ts: number; gone?: 1 }) =>
    !cur || d.ts > cur.ts || (d.ts === cur.ts && !!d.gone && !cur.gone);
  for (const d of [...(a.drafts || []), ...(b.drafts || [])]) {
    if (wins(d, byId[d.id])) byId[d.id] = d;
  }
  out.drafts = Object.values(byId).sort((x, y) => x.ts - y.ts).slice(-30);
  // sent: one entry per msg_id; longer body wins (migration/upgrade),
  // otherwise newer ts. Newest 150, descending.
  const bySent: Record<string, SentItem> = {};
  for (const s of [...(a.sent || []), ...(b.sent || [])]) {
    const cur = bySent[s.msg_id];
    if (!cur || (s.body || "").length > (cur.body || "").length || s.ts > cur.ts) bySent[s.msg_id] = s;
  }
  out.sent = Object.values(bySent).sort((x, y) => y.ts - x.ts).slice(0, 150);
  // contacts: same pattern as drafts, just as a map.
  for (const k of new Set([...Object.keys(a.contacts || {}), ...Object.keys(b.contacts || {})])) {
    const x = a.contacts?.[k], y = b.contacts?.[k];
    out.contacts[k] = !x ? y! : !y ? x : (y.ts > x.ts || (y.ts === x.ts && !!y.gone && !x.gone) ? y : x);
  }
  // files (Etappe J): 1:1 the contacts pattern (id-LWW, tie -> gone wins).
  for (const k of new Set([...Object.keys(a.files || {}), ...Object.keys(b.files || {})])) {
    const x = a.files?.[k], y = b.files?.[k];
    out.files[k] = !x ? y! : !y ? x : (y.ts > x.ts || (y.ts === x.ts && !!y.gone && !x.gone) ? y : x);
  }
  // trash: LWW per msg_id (tie -> gone wins); omitted when empty to keep legacy golden snapshots stable.
  if (a.trash || b.trash) {
    out.trash = {};
    for (const k of new Set([...Object.keys(a.trash || {}), ...Object.keys(b.trash || {})])) {
      const x = a.trash?.[k], y = b.trash?.[k];
      out.trash[k] = !x ? y! : !y ? x : (y.ts > x.ts || (y.ts === x.ts && !!y.gone && !x.gone) ? y : x);
    }
  }
  // read_lww: 1:1 the trash pattern; an unread tombstone (gone) also removes
  // the msg_id from the merged legacy `read` map.
  if (a.read_lww || b.read_lww) {
    out.read_lww = {};
    for (const k of new Set([...Object.keys(a.read_lww || {}), ...Object.keys(b.read_lww || {})])) {
      const x = a.read_lww?.[k], y = b.read_lww?.[k];
      out.read_lww[k] = !x ? y! : !y ? x : (y.ts > x.ts || (y.ts === x.ts && !!y.gone && !x.gone) ? y : x);
    }
    for (const k of Object.keys(out.read_lww)) if (out.read_lww[k].gone) delete out.read[k];
  }
  return out;
}

export class StateSync {
  version = 0;
  doc: StateDoc = emptyDoc();
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private base: string,
    private priv: Uint8Array,
    private tok: () => string,
    private cacheKey: string,
  ) {}
  private headers(): Record<string, string> {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    h[("Auth" + "orization") as string] = "Bearer " + this.tok();
    return h;
  }

  private seal(doc: StateDoc): string {
    const own = pubFromPriv(this.priv);
    const { eph, sealed } = encryptPayload(own, new TextEncoder().encode(JSON.stringify(doc)), new Uint8Array(0));
    const b = cat(eph, sealed);
    return btoa(String.fromCharCode(...b));
  }
  private open(blob: string): StateDoc | null {
    try {
      if (!blob) return null;
      const b = Uint8Array.from(atob(blob), (c) => c.charCodeAt(0));
      if (b.length < 34) return null;
      const eph = b.slice(0, 33), sealed = b.slice(33);
      const pt = decryptPayload(this.priv, eph, sealed, new Uint8Array(0));
      const d = JSON.parse(new TextDecoder().decode(pt));
      return {
        read: d.read || {}, spam: d.spam || {}, deleted: d.deleted || {},
        ...(d.trash ? { trash: d.trash } : {}),
        ...(d.read_lww ? { read_lww: d.read_lww } : {}),
        drafts: d.drafts || [], sent: d.sent || [], contacts: d.contacts || {}, files: d.files || {},
      };
    } catch { return null; }
  }

  private cacheWrite() { try { localStorage.setItem(this.cacheKey, JSON.stringify({ v: this.version, doc: this.doc })); } catch {} }
  cacheLoad(): StateDoc | null {
    try {
      const c = JSON.parse(localStorage.getItem(this.cacheKey) || "null");
      if (c && c.doc) { this.version = c.v | 0; this.doc = { ...emptyDoc(), ...c.doc }; return this.doc; }
    } catch {}
    return null;
  }

  async pull(): Promise<void> {
    const r = await fetch(this.base + "/v1/state", { headers: this.headers() });
    if (!r.ok) throw new Error("state GET " + r.status);
    const j = await r.json() as any;
    if (j.state_b64) {
      // Server delivers hex inside JSON (state_b64 field name is historical) — content is hex
      const remote = this.open(String(j.state_b64));
      if (remote) this.doc = mergeDocs(this.doc, remote);
    }
    this.version = j.version | 0;
    this.cacheWrite();
  }

  async push(): Promise<void> {
    const body = JSON.stringify({ expect_version: this.version, state_b64: this.seal(this.doc) });
    let r = await fetch(this.base + "/v1/state", { method: "PUT", headers: this.headers(), body });
    if (r.status === 409) {
      // Conflict case: pull, merge, retry with the fresh version
      try { await this.pull(); } catch {}
      r = await fetch(this.base + "/v1/state", { method: "PUT", headers: this.headers(),
        body: JSON.stringify({ expect_version: this.version, state_b64: this.seal(this.doc) }) });
    }
    if (!r.ok) throw new Error("state PUT " + r.status + " " + await r.text());
    const j = await r.json() as any;
    this.version = j.version | 0;
    this.cacheWrite();
  }

  schedule(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => { this.push().catch(() => {}); }, 900);
  }

  isRead(msgId: string): boolean {
    const e = this.doc.read_lww?.[msgId];
    if (e) return !e.gone;
    return !!this.doc.read[msgId];
  }
  markRead(msgId: string) {
    this.doc.read[msgId] = 1;
    if (this.doc.read_lww?.[msgId]) {
      const prev = this.doc.read_lww[msgId].ts;
      this.doc.read_lww[msgId] = { ts: Math.max(Math.floor(Date.now() / 1000), prev) + 1 };
    }
    this.cacheWrite(); this.schedule();
  }
  markUnread(msgId: string) {
    if (!this.doc.read_lww) this.doc.read_lww = {};
    const prev = this.doc.read_lww[msgId]?.ts || 0;
    this.doc.read_lww[msgId] = { ts: Math.max(Math.floor(Date.now() / 1000), prev) + 1, gone: 1 };
    delete this.doc.read[msgId];
    this.cacheWrite(); this.schedule();
  }
  toggleSpam(sender: string, on: boolean) {
    if (on) this.doc.spam[sender] = 1; else delete this.doc.spam[sender];
    this.cacheWrite(); this.schedule();
  }
  isTrashed(msgId: string): boolean {
    const t = this.doc.trash?.[msgId];
    if (t) return !t.gone;
    return !!this.doc.deleted[msgId];
  }
  trashMail(msgId: string) {
    if (!this.doc.trash) this.doc.trash = {};
    const prev = this.doc.trash[msgId]?.ts || 0;
    this.doc.trash[msgId] = { ts: Math.max(Math.floor(Date.now() / 1000), prev) + 1 };
    this.cacheWrite(); this.schedule();
  }
  restoreMail(msgId: string) {
    if (!this.doc.trash) this.doc.trash = {};
    const prev = this.doc.trash[msgId]?.ts || 0;
    this.doc.trash[msgId] = { ts: Math.max(Math.floor(Date.now() / 1000), prev) + 1, gone: 1 };
    delete this.doc.deleted[msgId];
    this.cacheWrite(); this.schedule();
  }
  purgeMail(msgId: string) {
    if (!this.doc.trash) this.doc.trash = {};
    const prev = this.doc.trash[msgId]?.ts || 0;
    this.doc.trash[msgId] = { ts: Math.max(Math.floor(Date.now() / 1000), prev) + 1, gone: 1 };
    delete this.doc.deleted[msgId];
    delete this.doc.read[msgId];
    this.cacheWrite(); this.schedule();
  }
  markDeleted(msgId: string) { this.trashMail(msgId); }
  saveDraft(d: Omit<Draft, "ts"> ) {
    const prev = this.doc.drafts.find(x => x.id === d.id)?.ts || 0;
    const dd = { ...d, ts: Math.max(Math.floor(Date.now() / 1000), prev) + 1 };
    this.doc.drafts = [...this.doc.drafts.filter(x => x.id !== d.id), dd].slice(-30);
    this.cacheWrite(); this.schedule();
  }
  delDraft(id: string) { this.saveDraft({ id, to: "", subject: "", body: "", gone: 1 }); }
  liveDrafts(): Draft[] { return this.doc.drafts.filter(d => !d.gone); }
  addSent(s: SentItem) {
    const item = { ...s, body: s.body ? s.body.slice(0, 2000) : s.body };
    this.doc.sent = [item, ...(this.doc.sent || []).filter(x => x.msg_id !== item.msg_id)]
      .sort((x, y) => y.ts - x.ts).slice(0, 150);
    this.cacheWrite(); this.schedule();
  }
  liveSent(): SentItem[] { return [...(this.doc.sent || [])].sort((a, b) => b.ts - a.ts); }
  saveContact(c: { id: string } & Partial<Contact>) {
    const { gone: _alt, ...prev } = this.doc.contacts[c.id] || ({} as Contact); // a live save resurrects
    const ts = Math.max(Math.floor(Date.now() / 1000), prev.ts || 0) + 1;
    this.doc.contacts[c.id] = { ...prev, ...c, ts } as Contact;
    this.cacheWrite(); this.schedule();
  }
  delContact(id: string) { this.saveContact({ id, gone: 1 }); }
  liveContacts(): Contact[] { return Object.values(this.doc.contacts).filter(c => !c.gone); }
  // Etappe J: drive files/folders, exactly the saveContact pattern (a live
  // save resurrects; on ties the grave stays the merge winner).
  saveFile(f: { id: string } & Partial<DriveEntry>) {
    const { gone: _alt, ...prev } = this.doc.files[f.id] || ({} as DriveEntry);
    const ts = Math.max(Math.floor(Date.now() / 1000), prev.ts || 0) + 1;
    this.doc.files[f.id] = { ...prev, ...f, ts } as DriveEntry;
    this.cacheWrite(); this.schedule();
  }
  delFile(id: string) { this.saveFile({ id, gone: 1 }); }
  liveFiles(): DriveEntry[] { return Object.values(this.doc.files).filter(f => !f.gone); }
}
