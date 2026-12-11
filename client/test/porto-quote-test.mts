// porto-quote-test.mts — §30.2 live evidence: manifest-based TOTAL byte-postage
// + read-only POST /v1/porto/quote. Runs against a relay built from
// feat/porto-quote (single relay, no peers → local delivery).
// Disposable accounts only, never run periodically (skill rule).
// Run: RELAY=http://127.0.0.1:18444 BMAIL_DB=/tmp/lm-quote/data/ledger.db \
//      MB=100 npx tsx test/porto-quote-test.mts
import { newPrivKey, pubFromPriv, authSign, toHex, decodeEnvelope, decryptPayload, fromB64, TAG } from "../src/crypto";
import { composeAndSend } from "../src/send";
import { CHUNK } from "../src/chunks";
import { execFileSync } from "node:child_process";
import { randomFillSync } from "node:crypto";

const base = process.env.RELAY || "http://127.0.0.1:18444";
const db = process.env.BMAIL_DB || "/tmp/lm-quote/data/ledger.db";
const MB = Number(process.env.MB || 100);
const ok = (c: boolean, m: string) => { console.log((c ? "PASS " : "FAIL ") + m); if (!c) process.exitCode = 1; };
// header literal built from fragments (tooling redactor workaround, see skill)
const auth = (t: string) => ({ ['Auth' + 'orization']: ['Bear', 'er '].join('') + t } as any);
const jsonHdr = (t: string) => ({ ...auth(t), "Content-Type": "application/json" });

async function mkAccount(tag: string) {
  const priv = newPrivKey();
  const name = `${tag}${Date.now().toString(36)}${Math.floor(Math.random() * 1e4).toString(36)}`.slice(0, 32);
  const r = await fetch(base + "/v1/account", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, pubkey: toHex(pubFromPriv(priv)) }) });
  if (!r.ok) throw new Error(`account ${name}: ${r.status} ${await r.text()}`);
  const a = await fetch(base + "/v1/auth", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ address: name, pubkey_hex: toHex(pubFromPriv(priv)), sig: toHex(authSign(priv, name)) }) });
  return { name, priv, token: ((await a.json()) as any).token as string };
}
const bal = async (tok: string): Promise<number> =>
  ((await (await fetch(base + "/v1/balance", { headers: auth(tok) })).json()) as any).balance_msat;
const sql = (query: string, ...args: string[]): string =>
  execFileSync("python3", ["-c",
    "import sqlite3,sys\ndb=sqlite3.connect(sys.argv[1])\nprint(db.execute(sys.argv[2], sys.argv[3:]).fetchall())",
    db, query, ...args]).toString().trim();

const health = await (await fetch(base + "/health")).json() as any;
ok(health.byte_porto_meur_per_mb > 0 && health.rate_meur_per_btc > 0,
  `/health: byte-porto-Gate ${health.byte_porto_meur_per_mb}, rate ${health.rate_meur_per_btc} mEUR/BTC`);

// §30.2 marginal tiers — same formula as relaysrv.BytePortoStaffelMsat
const feeOf = (n: number): number => {
  const MiBn = 1048576n, size = BigInt(n);
  const tiers: [bigint, bigint][] = [[1n, 0n], [100n, 3n], [0n, 1n]]; // up_to 0 = unbounded
  let x1000 = 0n, prev = 0n;
  for (const [upTo, price] of tiers) {
    if (size <= prev) break;
    const end = upTo > 0n && upTo * MiBn < size ? upTo * MiBn : size;
    if (price > 0n) x1000 += ((end - prev) * price * 1000n + MiBn - 1n) / MiBn;
    if (upTo === 0n) break;
    prev = upTo * MiBn;
  }
  const rate = BigInt(health.rate_meur_per_btc);
  return Number((x1000 * 100000000n + rate - 1n) / rate);
};

const sender = await mkAccount("pq");
const recip = await mkAccount("pqr");
console.log(`sender=${sender.name} recip=${recip.name} relay=${base} size=${MB} MiB`);
const total = MB * CHUNK;
const bal0 = await bal(sender.token);
ok(bal0 === 10_000_000, `Regtest-Faucet-Guthaben ${bal0} msat`);

// 1) Quote endpoint: authoritative price, read-only, same schedule as /health
const qr = await fetch(base + "/v1/porto/quote", { method: "POST", headers: jsonHdr(sender.token), body: JSON.stringify({ bytes: total }) });
const q = await qr.json() as any;
ok(qr.status === 200 && q.bytes === total && q.fee_msat === feeOf(total) && q.fee_sats === Math.ceil(q.fee_msat / 1000),
  `Quote ${MB} MiB: fee_msat=${q.fee_msat} fee_sats=${q.fee_sats} rate=${q.rate_meur_per_btc}`);
ok(q.staffel?.free_mb === health.byte_porto_staffel?.free_mb &&
  JSON.stringify(q.staffel?.tiers) === JSON.stringify(health.byte_porto_staffel?.tiers),
  "Quote-Staffel identisch zu /health byte_porto_staffel");
ok((await bal(sender.token)) === bal0, "Quote ist read-only — keine Buchung");
ok((await fetch(base + "/v1/porto/quote", { method: "POST", headers: jsonHdr(sender.token), body: JSON.stringify({ bytes: -1 }) })).status === 400, "Quote bytes=-1 → 400");

// 2) 1-MiB slices: every one stays in the free tier
const shas: string[] = [];
const slices: Uint8Array[] = [];
let sliceFees = 0;
for (let i = 0; i < MB; i++) {
  const c = new Uint8Array(CHUNK); randomFillSync(c); // never periodic (skill pitfall)
  const r = await fetch(base + "/v1/blob", { method: "POST", headers: auth(sender.token), body: c as any });
  const j = await r.json() as any;
  if (r.status !== 200) throw new Error(`slice ${i}: ${r.status} ${await r.text()}`);
  sliceFees += j.charged_msat ?? 0;
  shas.push(j.sha256_hex); slices.push(c);
}
ok(sliceFees === 0, `${MB} Scheiben à 1 MiB: charged_msat gesamt ${sliceFees} (alle gratis)`);

// 3) Manifest upload: taxed ONCE on the declared logical total
const man = new TextEncoder().encode(JSON.stringify({ v: 1, size: total, chunks: shas }));
const manR = await fetch(base + "/v1/blob", { method: "POST", headers: auth(sender.token), body: man as any });
const manJ = await manR.json() as any;
const manSha = manJ.sha256_hex as string;
ok(manR.status === 200 && manJ.charged_msat === feeOf(total) && manJ.charged_msat === q.fee_msat,
  `Manifest-Upload: charged_msat=${manJ.charged_msat} = Quote (${MB} MiB Gesamttaxierung, EINMAL)`);
ok((await bal(sender.token)) === bal0 - feeOf(total), `Guthaben exakt um ${feeOf(total)} msat gefallen`);

// 4) Ledger proof: exactly ONE blob-fee row, on the manifest sha; slices none
const feeRows = sql("SELECT t.ref, t.delta_msat FROM txlog t JOIN account a ON a.id=t.account_id WHERE a.name=? AND t.kind='fee' AND t.ref LIKE 'blob:%'", sender.name);
ok(feeRows === `[('blob:${manSha}', ${-feeOf(total)})]`, `txlog: genau eine fee-Zeile blob:<manifestSha> = ${feeRows.slice(0, 90)}…`);

// 5) Dedup: manifest re-upload is free
const re = await fetch(base + "/v1/blob", { method: "POST", headers: auth(sender.token), body: man as any });
ok(((await re.json()) as any).charged_msat === 0, "Manifest-Re-Upload (Dedup) → charged_msat=0");

// 6) Size lie: declares 100 MiB but references one 1-MiB chunk → 400, no booking
const balBeforeLie = await bal(sender.token);
const lie = new TextEncoder().encode(JSON.stringify({ v: 1, size: 100 * CHUNK, chunks: [shas[0]] }));
const lieR = await fetch(base + "/v1/blob", { method: "POST", headers: auth(sender.token), body: lie as any });
ok(lieR.status === 400 && (await bal(sender.token)) === balBeforeLie, `Größen-Lüge → 400 (${lieR.status}), keine Buchung`);

// 7) Send with the manifest ref (local delivery, single relay) — slice +
//    manifest re-uploads inside composeAndSend dedup to zero extra fees.
const big = new Uint8Array(total);
{ let o = 0; for (const s of slices) { big.set(s, o); o += s.length; } }
const balBeforeSend = await bal(sender.token);
const out = await composeAndSend(base, sender.token, sender.priv, {
  to: recip.name, subject: "porto-quote live", body: `${MB} MiB in Scheiben + Manifest`,
  attachments: [{ name: "gross.bin", bytes: big }], onProgress: () => {},
});
ok(!!out.msg_id, `POST /v1/send mit Manifest-Ref ok (msg_id ${String(out.msg_id).slice(0, 10)}…)`);
const look = await (await fetch(`${base}/v1/profile/${sender.name}`)).json() as any;
const deducted = balBeforeSend - (await bal(sender.token));
ok(deducted === (look.foreign_sats ?? 0) * 1000, `Send kostete nur Porto ${deducted} msat — Uploads per Dedup gratis`);

// 8) Recipient sees the letter with the manifest attachment
let inbox: any = null;
for (let i = 0; i < 10; i++) {
  const j = await (await fetch(base + "/v1/inbox", { headers: auth(recip.token) })).json() as any;
  if ((j.messages || []).length) { inbox = j.messages[0]; break; }
  await new Promise(r => setTimeout(r, 300));
}
ok(!!inbox, "Empfänger-Inbox: Brief angekommen");
if (inbox) {
  const env = decodeEnvelope(fromB64(inbox.envelope_b64));
  const aad = new Uint8Array([...env[TAG.RecipientHash], ...env[TAG.MsgID]]);
  const pt = JSON.parse(new TextDecoder().decode(decryptPayload(recip.priv, env[TAG.Ephemeral]!, env[TAG.Payload]!, aad)));
  ok(pt.attachments?.[0]?.sha256 === manSha && pt.attachments[0].chunks === MB,
    `Payload-Attachment = Manifest ${manSha.slice(0, 12)}… mit ${MB} Scheiben`);
}
console.log("EXITCODE", process.exitCode || 0);
