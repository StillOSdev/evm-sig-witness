#!/usr/bin/env node
'use strict';
/**
 * nested_sig_scan_v2 — multi-chain, compact-aware embedded ECDSA signature scan.
 *
 * v1 (core/nested_sig_scan.cjs) found 227 raw reuse hits on mainnet that verified to 0
 * (all same-sig copies or false anchors). Two gaps it had, both real:
 *   1. It only anchored on the 65-byte standard sig (`bytes` length 0x41). It was BLIND
 *      to EIP-2098 COMPACT signatures (64 bytes, length 0x40), which pack v into the top
 *      bit of s. Seaport, newer Permit2 flows, and most ERC-4337 smart accounts use them.
 *   2. It only ran on Ethereum mainnet — the most-audited, most-scanned chain. Base,
 *      Arbitrum, BSC have newer contracts, sloppier deployers, and almost nobody runs
 *      this scan there.
 * This version closes both.
 *
 * VERIFICATION IS BUILT IN. A raw duplicate-r means nothing:
 *   - same r + same s  = the identical signature copied (leaks nothing)
 *   - a false anchor    = a non-signature 65/64-byte blob (structured r/s)
 * A key is recoverable ONLY on same r + DIFFERENT s, with both signatures full-entropy
 * and standard-v. The tool reports CONFIRMED (post-verification), never the raw count.
 * A confirmed hit is a DISCLOSURE decision; this tool never derives a key or moves funds.
 *
 * EIP-2098 compact decode: sig = r(32) || yParityAndS(32).
 *   s = yParityAndS & (2^255 - 1);  yParity = yParityAndS >> 255;  v = 27 + yParity.
 * Canonical s is always < N/2 < 2^255, which is exactly why the top bit is free to carry
 * parity — so a real compact sig always has the low-s property by construction.
 */
const fs = require('fs');
const path = require('path');

const N = 115792089237316195423570985008687907852837564279074904382605163141518161494337n;
const HALF_N = N / 2n;
const TOP_BIT = 1n << 255n;
const LOW_MASK = TOP_BIT - 1n;
const MARK65 = '00'.repeat(31) + '41';   // bytes length 65 (standard r||s||v)
const MARK64 = '00'.repeat(31) + '40';   // bytes length 64 (EIP-2098 compact)

const CHAINS = {
  mainnet: 'https://mainnet.gateway.tenderly.co',
  base: 'https://mainnet.base.org',
  arbitrum: 'https://arb1.arbitrum.io/rpc',
  bsc: 'https://bsc-dataseed1.binance.org',
};

const OUT_ROOT = process.env.OUT_ROOT || path.join(__dirname, 'results');

async function rpc(url, method, params) {
  const r = await fetch(url, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(20000),
  });
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${JSON.stringify(j.error)}`);
  return j.result;
}

const fullEntropy = (bi) => bi >= (1n << 248n) && bi < N;   // reject structured/left-padded

/** Extract standard (65B) and compact (64B) embedded sigs from hex calldata. */
function extractSigs(input) {
  if (!input) return [];
  const data = input.startsWith('0x') ? input.slice(2).toLowerCase() : input.toLowerCase();
  const out = [];

  const scan = (mark, len, decode) => {
    let from = 0;
    for (;;) {
      const idx = data.indexOf(mark, from);
      if (idx < 0) break;
      from = idx + 2;
      if (idx % 2 !== 0) continue;
      const hex = data.slice(idx + 64, idx + 64 + len * 2);
      if (hex.length < len * 2) continue;
      const g = decode(hex);
      if (g) out.push(g);
    }
  };

  // standard 65-byte: r || s || v
  scan(MARK65, 65, (hex) => {
    let r, s; try { r = BigInt('0x' + hex.slice(0, 64)); s = BigInt('0x' + hex.slice(64, 128)); } catch { return null; }
    if (r <= 0n || s <= 0n || r >= N || s >= N) return null;
    const v = parseInt(hex.slice(128, 130), 16);
    return { form: 'standard', r: '0x' + r.toString(16), s: '0x' + s.toString(16), v,
      high_s: s > HALF_N, bad_v: !(v === 27 || v === 28 || v === 0 || v === 1) };
  });

  // EIP-2098 compact 64-byte: r || yParityAndS
  scan(MARK64, 64, (hex) => {
    let r, ys; try { r = BigInt('0x' + hex.slice(0, 64)); ys = BigInt('0x' + hex.slice(64, 128)); } catch { return null; }
    const s = ys & LOW_MASK;
    const v = 27 + Number(ys >> 255n);
    if (r <= 0n || s <= 0n || r >= N || s >= N) return null;
    return { form: 'compact', r: '0x' + r.toString(16), s: '0x' + s.toString(16), v,
      high_s: false, bad_v: false };   // compact is low-s and valid-v by construction
  });

  return out;
}

const realSig = (o) => (o.v === 27 || o.v === 28) && fullEntropy(BigInt(o.r)) && fullEntropy(BigInt(o.s));

/** From an r->occurrences map, return only CONFIRMED key-leak candidates. */
function confirmReuse(rmap) {
  const confirmed = [];
  for (const [r, occ] of rmap) {
    const real = occ.filter(realSig);
    const distinctS = new Set(real.map((o) => o.s));
    if (real.length >= 2 && distinctS.size >= 2) {
      confirmed.push({ r, real_sigs: real.length, distinct_s: distinctS.size,
        distinct_senders: new Set(real.map((o) => o.from)).size,
        distinct_targets: new Set(real.map((o) => o.to)).size, occurrences: real.slice(0, 8) });
    }
  }
  return confirmed;
}

/* -------------------------------- self-test -------------------------------- */

function w(n) { return BigInt(n).toString(16).padStart(64, '0'); }
function embed65(rBig, sBig, vHex) { return '0x' + w(1) + MARK65 + w(rBig) + w(sBig) + vHex + w(0); }
function embed64(rBig, ysBig) { return '0x' + w(1) + MARK64 + w(rBig) + w(ysBig) + w(0); }

function selfTest() {
  let pass = 0; const total = 7;
  const R1 = (1n << 250n) + 12345n, R2 = (1n << 251n) + 999n;
  const S1 = (1n << 249n) + 7n, S2 = (1n << 249n) + 8n;

  const std = extractSigs(embed65(R1, S1, '1b'));
  console.log(`  ${std.length === 1 && std[0].form === 'standard' ? 'PASS' : 'FAIL'}  extracts a standard 65-byte sig`);
  if (std.length === 1 && std[0].form === 'standard') pass++;

  // compact: yParityAndS with parity bit set
  const ys = (1n << 255n) | S1;
  const cmp = extractSigs(embed64(R1, ys));
  const okc = cmp.length === 1 && cmp[0].form === 'compact' && cmp[0].v === 28 && BigInt(cmp[0].s) === S1;
  console.log(`  ${okc ? 'PASS' : 'FAIL'}  extracts + decodes an EIP-2098 compact sig (parity->v, s unpacked)`);
  if (okc) pass++;

  const none = extractSigs('0x' + w(64) + w(R1));   // length word 64 but no real sig region shape
  // (length-64 marker present but r/s here are structured -> realSig filter handles at verify stage)
  console.log(`  ${Array.isArray(none) ? 'PASS' : 'FAIL'}  returns an array on odd input (no throw)`);
  if (Array.isArray(none)) pass++;

  // confirmed reuse: same r, DIFFERENT full-entropy s, valid v
  const m = new Map();
  m.set('0x' + R1.toString(16), [
    { r: '0x' + R1.toString(16), s: '0x' + S1.toString(16), v: 27, from: '0xa', to: '0xX' },
    { r: '0x' + R1.toString(16), s: '0x' + S2.toString(16), v: 28, from: '0xa', to: '0xX' },
  ]);
  console.log(`  ${confirmReuse(m).length === 1 ? 'PASS' : 'FAIL'}  CONFIRMS same-r/diff-s/full-entropy/valid-v as a real leak candidate`);
  if (confirmReuse(m).length === 1) pass++;

  // same r, SAME s -> NOT confirmed (identical sig copied)
  const m2 = new Map();
  m2.set('0x' + R1.toString(16), [
    { r: '0x' + R1.toString(16), s: '0x' + S1.toString(16), v: 27, from: '0xa', to: '0xX' },
    { r: '0x' + R1.toString(16), s: '0x' + S1.toString(16), v: 27, from: '0xb', to: '0xX' },
  ]);
  console.log(`  ${confirmReuse(m2).length === 0 ? 'PASS' : 'FAIL'}  same-r SAME-s is NOT confirmed (benign copy)`);
  if (confirmReuse(m2).length === 0) pass++;

  // structured false anchor (r left-padded small) -> NOT confirmed
  const m3 = new Map();
  m3.set('0x7c', [
    { r: '0x7c', s: '0x' + S1.toString(16), v: 27, from: '0xa', to: '0xX' },
    { r: '0x7c', s: '0x' + S2.toString(16), v: 27, from: '0xa', to: '0xX' },
  ]);
  console.log(`  ${confirmReuse(m3).length === 0 ? 'PASS' : 'FAIL'}  structured low-entropy r is rejected (false anchor)`);
  if (confirmReuse(m3).length === 0) pass++;

  // bad-v -> NOT confirmed
  const m4 = new Map();
  m4.set('0x' + R1.toString(16), [
    { r: '0x' + R1.toString(16), s: '0x' + S1.toString(16), v: 0, from: '0xa', to: '0xX' },
    { r: '0x' + R1.toString(16), s: '0x' + S2.toString(16), v: 0, from: '0xa', to: '0xX' },
  ]);
  console.log(`  ${confirmReuse(m4).length === 0 ? 'PASS' : 'FAIL'}  nonstandard v is rejected`);
  if (confirmReuse(m4).length === 0) pass++;

  console.log(`\nself-test ${pass}/${total}`);
  if (pass !== total) process.exit(1);
  console.log('v2 proven: standard + compact extraction, and verification kills copies/anchors/bad-v.');
}

/* ---------------------------------- main ---------------------------------- */

async function main() {
  const argv = process.argv.slice(2);
  if (argv.includes('--self-test')) return selfTest();

  const chain = (argv.find((a) => a.startsWith('--chain=')) || '--chain=mainnet').split('=')[1];
  const url = CHAINS[chain];
  if (!url) { console.error(`unknown chain ${chain}; known: ${Object.keys(CHAINS).join(', ')}`); process.exit(1); }
  const nBlocks = parseInt((argv.find((a) => a.startsWith('--blocks=')) || '--blocks=400').split('=')[1], 10);

  const outDir = path.join(OUT_ROOT, chain);
  fs.mkdirSync(outDir, { recursive: true });
  const tip = parseInt(await rpc(url, 'eth_blockNumber', []), 16);
  console.log(`[${chain}] tip ${tip}, scanning ${nBlocks} blocks (standard + compact) via ${url}`);

  const rmap = new Map();
  let sigs = 0, compact = 0, txScanned = 0, blocksDone = 0, errs = 0;
  for (let b = tip; b > tip - nBlocks; b--) {
    try {
      const blk = await rpc(url, 'eth_getBlockByNumber', ['0x' + b.toString(16), true]);
      for (const t of (blk.transactions || [])) {
        txScanned++;
        for (const g of extractSigs(t.input || '')) {
          sigs++; if (g.form === 'compact') compact++;
          const rec = { ...g, block: b, hash: t.hash, to: (t.to || '').toLowerCase(), from: (t.from || '').toLowerCase() };
          if (!rmap.has(g.r)) rmap.set(g.r, []);
          rmap.get(g.r).push(rec);
        }
      }
      blocksDone++;
      if (blocksDone % 100 === 0) console.log(`  [${chain}] ${blocksDone}/${nBlocks} · ${sigs} sigs (${compact} compact) · ${rmap.size} distinct r`);
    } catch (e) { errs++; if (errs <= 3) console.error(`  [${chain}] block ${b}: ${e.message}`); }
  }

  const confirmed = confirmReuse(rmap);
  const summary = {
    chain, rpc: url, scanned_at: new Date().toISOString(),
    tip_block: tip, blocks_scanned: blocksDone, block_errors: errs, tx_scanned: txScanned,
    embedded_sigs: sigs, compact_sigs: compact, distinct_r: rmap.size,
    CONFIRMED_key_leak_candidates: confirmed.length,
    note: 'CONFIRMED = same r, different full-entropy s, standard v, after killing copies/anchors. Disclosure decision, never a sweep.',
  };
  fs.writeFileSync(path.join(outDir, 'summary.json'), JSON.stringify(summary, null, 2));
  if (confirmed.length) fs.writeFileSync(path.join(outDir, 'confirmed.jsonl'), confirmed.map((c) => JSON.stringify(c)).join('\n') + '\n');

  console.log(`\n=== [${chain}] SUMMARY ===`);
  console.log(JSON.stringify(summary, null, 2));
  if (confirmed.length) {
    console.log(`\n[!!] ${confirmed.length} CONFIRMED key-leak candidate(s) on ${chain} — DISCLOSURE, not a sweep:`);
    for (const c of confirmed.slice(0, 20)) {
      console.log(`   r=${c.r.slice(0, 26)}… ${c.real_sigs} sigs, ${c.distinct_s} distinct s, ${c.distinct_senders} sender(s), ${c.distinct_targets} target(s)`);
    }
  } else {
    console.log(`\n[${chain}] 0 confirmed after verification (${sigs} sigs, ${compact} compact examined).`);
  }
}

main().catch((e) => { console.error(e); process.exit(1); });
