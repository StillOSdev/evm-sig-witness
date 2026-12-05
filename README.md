# evm-sig-witness

[![test](https://github.com/StillOSdev/evm-sig-witness/actions/workflows/test.yml/badge.svg)](https://github.com/StillOSdev/evm-sig-witness/actions/workflows/test.yml)

An honest scanner for **ECDSA signature hygiene in EVM calldata** — the signatures
forwarded *inside* router / Permit2 / multicall calls, where application and relayer
code signs, not the wallet.

The point of this tool is **not** that it finds leaked keys. It's that it **refuses to
report ones that aren't real.** A naive duplicate-`r` scanner produces a flood of false
alarms; this one runs the verification that kills them, and reports the number that
survives — which, across ~172,000 live signatures on four chains, was **zero**.

## What it does

Every secp256k1 signature exposes `r`. Two signatures that reuse a nonce share `r` and
leak the signer's private key. That failure is real and famous — but the on-chain data
is drowning in look-alikes. This tool:

1. **Extracts** embedded signatures from raw calldata, encoding-agnostically, anchoring
   on the ABI length word for both **standard 65-byte** (`r‖s‖v`) and **EIP-2098 compact
   64-byte** (`r‖yParityAndS`) signatures — so it sees the compact sigs that most naive
   scanners miss entirely.
2. **Verifies** every duplicate-`r` candidate before reporting it, killing the three
   false-positive classes that make raw scans worthless:
   - **same `r`, same `s`** — the identical signature copied through two txs (a relayer
     pattern). Leaks nothing. This is the overwhelming majority of raw "hits."
   - **structured / address-shaped `r` or `s`** — a token address or ABI offset word
     (`0x…0040`, the single most common offset constant) caught by the anchor. Not a
     signature.
   - **cross-chain `r` collision** — a random nonce cannot recur across independent
     chains; if the same `r` appears on two chains, it's a constant, not a nonce.

A finding that survives all three is a **disclosure** decision. This tool never derives
a key and never touches funds.

## Measured results (2026-09-25)

| chain | blocks | txs | embedded sigs | compact sigs | raw dup-`r` | **confirmed after verification** |
|---|---|---|---|---|---|---|
| Ethereum (tx-level control) | 300 | ~90k | 88,192 | — | 0 | **0** |
| Ethereum (nested) | 500 | 152,665 | 11,794 | — | 227 | **0** |
| Base | 600 | 138,663 | 51,752 | 30,236 | 20 | **0** |
| Arbitrum | 600 | 3,162 | 880 | 606 | 1 | **0** |
| BSC | 400 | 24,497 | 19,669 | 17,081 | 4 | **0** |
| **total** | | **~410k** | **~172,000** | **~48k** | **252** | **0** |

**252 raw candidates → 0 confirmed.** RFC-6979 deterministic nonces and audited signing
libraries have closed this class on the surfaces reachable here. The value of running it
is the *continuous* case: pointed at the live block tip, it flags the block a signer
*does* reuse a nonce, with the verification already applied so the alert is real.

Raw per-chain output is in [`results/`](./results).

## Usage

```bash
node scan.cjs --self-test                      # prove the extractor + verifier (7/7)
node scan.cjs --chain=base --blocks=600        # scan a chain
node scan.cjs --chain=arbitrum --blocks=600
node scan.cjs --chain=bsc --blocks=400
```

Chains: `mainnet`, `base`, `arbitrum`, `bsc`. Override the RPC with `SCAN_RPC=…`.
No API key required against the public RPCs listed in `scan.cjs`.

## Why the verification matters

Run without it and this scan reports 252 "leaked keys." Every one is wrong. The gap
between 252 and 0 is the entire product: an instrument only measures the world if it
could have returned something else, and only tells the truth if it kills its own false
positives before it speaks.

## License

MIT — see [LICENSE](./LICENSE).

## Author

StillOS Digital Holdings — continuous measurement of the agent and on-chain economy.
