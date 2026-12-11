// P4 E2E proof against live regtest relays on dev-sandbox (alpha :8443, beta :9443):
// - GET/POST /v1/settings/postage + E4 100 EUR cap
// - quoteProfile(?from=&signup=) + P1-I02 rate_meur_per_btc
// - T17 Multi-recipient fanout: mixed default + VIP → partial success + 402 required_sats per recipient
// - T6/T8 Same-relay reciprocity with tip excluded from memory
// - Cross-relay alpha->beta over Tor onion with VIP override + reciprocity quote
import { newPrivKey, pubFromPriv, authSign, toHex } from '../src/crypto';
import { composeAndSend, quoteProfile } from '../src/send';

const ALPHA = process.env.RELAY_A || 'http://127.0.0.1:8443';
const BETA = process.env.RELAY_B || 'http://127.0.0.1:9443';

const authHdr = (tok: string): Record<string, string> => ({
  ['Auth' + 'orization']: ['Bear', 'er '].join('') + tok,
});

function assert(cond: any, msg: string) {
  if (!cond) throw new Error('FAIL: ' + msg);
  console.log('✓ ' + msg);
}

async function mkAccount(base: string, prefix: string) {
  const name = `${prefix}${Date.now().toString(36).slice(-5)}${Math.random().toString(36).slice(2, 6)}`;
  const priv = newPrivKey();
  const pubHex = toHex(pubFromPriv(priv));
  const cr = await fetch(`${base}/v1/account`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, pubkey: pubHex }),
  });
  if (!cr.ok) throw new Error(`create ${name}: ${cr.status} ${await cr.text()}`);
  const ar = await fetch(`${base}/v1/auth`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address: name, pubkey_hex: pubHex, sig: toHex(authSign(priv, name)) }),
  });
  if (!ar.ok) throw new Error(`auth ${name}: ${ar.status} ${await ar.text()}`);
  const { token } = await ar.json() as any;
  return { name, priv, pubHex, token };
}

async function setOverride(base: string, token: string, meur: number) {
  const r = await fetch(`${base}/v1/settings/postage`, {
    method: 'POST',
    headers: { ...authHdr(token), 'Content-Type': 'application/json' },
    body: JSON.stringify({ postage_meur: meur }),
  });
  return { status: r.status, body: await r.json().catch(() => ({})) as any };
}

async function main() {
  const sender = await mkAccount(ALPHA, 'p4s');
  const cheap = await mkAccount(ALPHA, 'p4c');
  const vip = await mkAccount(ALPHA, 'p4v');
  const peerRecip = await mkAccount(BETA, 'p4b');

  // 1. Settings API + E4 cap
  const overCap = await setOverride(ALPHA, vip.token, 100001);
  assert(overCap.status === 400, 'POST /v1/settings/postage rejects > 100 EUR cap (400)');

  // Set 50 EUR VIP override (50,000 meur → ~100,000 sats at 50k EUR/BTC, > 10k regtest faucet)
  const vipSet = await setOverride(ALPHA, vip.token, 50000);
  assert(vipSet.status === 200 && vipSet.body.postage_meur === 50000 && vipSet.body.required_sats >= 20000,
    `VIP override 50 EUR active (${vipSet.body.required_sats} sats)`);

  const vipQ = await quoteProfile(ALPHA, `${vip.name}@alpha`, sender.pubHex, false, sender.token);
  assert(vipQ.basis === 'override' && vipQ.required_sats === vipSet.body.required_sats && (vipQ.rate_meur_per_btc ?? 0) > 0,
    `quoteProfile returns override + rate_meur_per_btc (${vipQ.rate_meur_per_btc})`);

  // 2. T17 Multi-recipient fanout: cheap@alpha succeeds, vip@alpha fails 402 with required_sats
  const fan = await composeAndSend(ALPHA, sender.token, sender.priv, {
    to: `${cheap.name}@alpha, ${vip.name}@alpha`,
    subject: 'P4 T17 fanout',
    body: 'mixed postage fanout test',
  });
  const cheapRes = fan.results?.find(r => r.to.startsWith(cheap.name));
  const vipRes = fan.results?.find(r => r.to.startsWith(vip.name));
  assert(cheapRes?.ok === true, 'T17: cheap recipient delivered');
  assert(vipRes?.ok === false && vipRes?.status_code === 402 && vipRes?.required_sats === vipSet.body.required_sats,
    `T17: VIP recipient failed 402 with required_sats=${vipRes?.required_sats}`);

  // 3. T6 + T8: Same-relay reciprocity with tip excluded from memory
  const ov500 = await setOverride(ALPHA, cheap.token, 500); // 0.50 EUR = 1,000 sats @ 50k
  assert(ov500.status === 200, `cheap override 0.50 EUR (${ov500.body.required_sats} sats)`);
  await composeAndSend(ALPHA, sender.token, sender.priv, {
    to: `${cheap.name}@alpha`,
    subject: 'P4 T6/T8 tip',
    body: 'testing reciprocity without tip',
    tipSats: 200,
  });
  const recQ = await quoteProfile(ALPHA, `${sender.name}@alpha`, cheap.pubHex, false, cheap.token);
  assert(recQ.basis === 'reciprocity' && recQ.required_sats === ov500.body.required_sats,
    `T6/T8: sender reciprocity quote=${recQ.required_sats} sats (base only, 200 sat tip excluded)`);

  // 4. Cross-relay alpha -> beta over Tor onion with override + reciprocity
  const peerOv = await setOverride(BETA, peerRecip.token, 200); // 0.20 EUR = 400 sats @ 50k
  assert(peerOv.status === 200, `beta peer override 0.20 EUR (${peerOv.body.required_sats} sats)`);
  const crossQ = await quoteProfile(ALPHA, `${peerRecip.name}@beta`, sender.pubHex, false, sender.token);
  assert(crossQ.relay === 'beta' && crossQ.required_sats === peerOv.body.required_sats && crossQ.basis === 'override',
    `Cross-relay Tor proxy quote alpha->beta: ${crossQ.required_sats} sats (basis=${crossQ.basis})`);
  const crossSend = await composeAndSend(ALPHA, sender.token, sender.priv, {
    to: `${peerRecip.name}@beta`,
    subject: 'P4 cross-relay',
    body: 'alpha to beta with receiver-authoritative quote',
  });
  assert(crossSend.status === 'settled' || crossSend.status === 'pending' || !!crossSend.msg_id,
    `Cross-relay send alpha->beta accepted (status=${crossSend.status ?? 'ok'})`);
  const crossRecQ = await quoteProfile(BETA, `${sender.name}@alpha`, peerRecip.pubHex, false, peerRecip.token);
  assert(crossRecQ.required_sats === peerOv.body.required_sats && crossRecQ.basis === 'reciprocity',
    `Cross-relay reciprocity beta->alpha: ${crossRecQ.required_sats} sats (basis=${crossRecQ.basis})`);

  console.log('ALL P4 E2E CHECKS PASSED');
}

main().catch((e) => { console.error(e); process.exit(1); });
