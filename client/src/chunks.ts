// chunks.ts — Etappe 7 (§22): huge attachments as 1-MiB slices + manifest.
// DOM-free: PWA and headless tests share the path.
//
// Model: each slice is its own blob (sha256-addressed = dedup across
// mails/accounts); the manifest {v,size,chunks[hex…]} is itself a blob.
// Since 21.11. the envelope carries ONLY the manifest ref — the recipient
// relay mirrors the slices by walking the manifest (spec 6.4/6.5). The
// 255-ref cap (count = 1 byte in the envelope) therefore limits ATTACHMENTS
// per letter, not megabytes: each attachment may have any number of slices,
// so the real limits are the account quota and blob_max_bytes per slice.
// Since §30.2 the relay taxes the manifest ONCE on the declared logical
// total size (verified against the chunk sum); slices stay in the free tier.
export const CHUNK = 1024 * 1024;
export const MAX_REFS = 255;

export type Manifest = { v: 1; size: number; chunks: string[] }; // chunks = sha256-hex, order = file order

// §30.2 marginal-tier estimate from a /health or /v1/porto/quote doc: each slice
// of the size is priced at its own tier, integer-ceil per tier — mirrors relay
// BytePortoStaffelMsat bit-for-bit. Returns -1 when staffel fields are missing.
export const staffelMsat = (h: any, bytes: number): number => {
  const st = h?.byte_porto_staffel ?? h?.staffel;
  if (!(h?.rate_meur_per_btc > 0) || !Array.isArray(st?.tiers)) return -1;
  const MiB = 1048576n, size = BigInt(Math.max(0, Math.floor(bytes)));
  let x1000 = 0n, prev = BigInt(st.free_mb ?? 0) * MiB;
  for (let i = 0; i < st.tiers.length && size > prev; i++) {
    const top = i === st.tiers.length - 1 ? size : BigInt(st.tiers[i].up_to_mb) * MiB;
    const end = size < top ? size : top;
    const price = BigInt(st.tiers[i].meur_per_mb);
    if (price > 0n) x1000 += ((end - prev) * price * 1000n + MiB - 1n) / MiB;
    prev = top;
  }
  if (x1000 === 0n) return 0;
  const rate = BigInt(h.rate_meur_per_btc);
  return Number((x1000 * 100000000n + rate - 1n) / rate);
};

// Sum byte-postage per attachment so each attachment gets its own free tier and
// tier boundaries, matching the server's per-manifest taxation (F3).
export const staffelSumMsat = (h: any, sizes: number[]): number => {
  let sum = 0;
  for (const b of sizes) {
    const f = staffelMsat(h, b);
    if (f < 0) return -1;
    sum += f;
  }
  return sum;
};

export const needsChunking = (size: number): boolean => size > CHUNK;

export function* splitChunks(b: Uint8Array): Generator<Uint8Array> {
  for (let o = 0; o < b.length; o += CHUNK) yield b.slice(o, o + CHUNK);
}

export const manifestBytes = (m: Manifest): Uint8Array => new TextEncoder().encode(JSON.stringify(m));

export function parseManifest(b: Uint8Array): Manifest {
  const m = JSON.parse(new TextDecoder().decode(b)) as Manifest;
  if (!m || m.v !== 1 || !Array.isArray(m.chunks) || typeof m.size !== 'number') throw new Error('ungültiges Manifest');
  return m;
}

// reassemble: fetch slices in order and concatenate; length check against
// the manifest (partial downloads surface instead of silently corrupting).
export async function reassemble(fetchBlob: (sha: string) => Promise<Uint8Array>, m: Manifest): Promise<Uint8Array> {
  const out = new Uint8Array(m.size);
  let o = 0;
  for (const sha of m.chunks) {
    const c = await fetchBlob(sha);
    if (o + c.length > m.size) throw new Error('reassemble: Scheibe größer als Rest');
    out.set(c, o);
    o += c.length;
  }
  if (o !== m.size) throw new Error(`reassemble: ${o} von ${m.size} Bytes`);
  return out;
}
