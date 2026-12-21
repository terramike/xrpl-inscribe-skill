# Xahau notes

Xahau (network IDs 21337 mainnet / 21338 testnet) is an XRPL-protocol
fork with Hooks. Spot-checked 2026-12-21, Xahau **testnet only** for
writes; mainnet figures below are read-only `server_info` observations.

## What ports directly

- Transaction model, AccountSet, Memos: identical.
- **Memo ceiling: identical.** MemoType `M1`, no format — 1,015 raw
  bytes validated `tesSUCCESS` (hash
  `1C414A4239A7F3CE0126DC14A74367F4D8E2F1EC22594C9F3C0FB5BF3FE5DE20`),
  1,016 bytes rejected with the same
  `The memo exceeds the maximum allowed size` message.
- Every transaction must carry `NetworkID` (21338 on testnet) — xrpl-py
  models it; forgetting it is the first porting bug everyone hits.

## What differs

- **Fees need discovery, not assumption.** The public testnet node
  reported base fee 10 drops but a **median fee of 5,000 drops**; a
  10-drop autofill submission was rejected `telINSUF_FEE_P`, while
  5,000 drops validated immediately. At that median: ~1,100 txs/MiB ×
  5,000 drops ≈ **5.5 XAH per MiB**. Whether a patient low-fee
  submission eventually clears the queue is untested — flagged, not
  guessed.
- **History depth (read-only observation):** the public Xahau mainnet
  node reports `complete_ledgers 1–27985847` — full history from
  genesis, which would soften the XRPL history caveat. The testnet
  node reported `13293254–15117680`. Node properties, not protocol
  guarantees; verify before relying on either.

## The native alternative: PWALoader

Xahau's PWALoader amendment (enabled on testnet) is a different shape
entirely: an account stores a document as a **ledger object in state**
via an `AppLoader` field, priced at base fee + 1 drop per byte
(a ~4 KB page ≈ 0.0041 XAH at a 10-drop base), and nodes with the PWA
port serve it over HTTPS. One document per account; designed for web
pages.

Why it matters here: state-based storage removes the full-history
dependency that memo inscription lives with. For small artifacts on
Xahau, PWALoader may be the better transport; for multi-chunk files
and XRPL proper, XMDL/1 memos are the portable format. A head-to-head
PWALoader spike (max document size, per-byte fee at scale, retrieval
behavior) is the top Xahau roadmap item.

Sources: Xahau public-node `server_info`/`fee` responses (live,
2026-12-21); PWALoader fee/shape per the amendment write-up at
dev.to ("Learning Xahau: On-Ledger Web Apps with PWALoader") — treat
the PWALoader numbers as reported, not yet measured by us.
