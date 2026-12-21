# Process — how the inscription works, end to end

Documented from the 2026-12-21 feasibility spike (testnet, measured, with
receipts). This is the process the skill automates.

## The idea

A file is too big for one transaction, so it doesn't go in one. It is
sliced into ~1 KB pieces; each piece rides in the **Memo** of an ordinary
transaction (AccountSet — the tx type is the truck, the memo is the
cargo), all from one account, in sequence. Anyone can later scan that
account's transaction history, pick out the pieces, sort them, verify
their hashes, and concatenate the original file back — byte for byte.

## Step by step

1. **Hash the file.** SHA-256 of the whole file is its identity. The
   first 16 bytes of that hash become the `model_id` stamped in every
   chunk, so one account can carry many files without confusion.
2. **Build the manifest (chunk 0).** A small JSON: filename, size,
   full-file SHA-256, chunk size, data-chunk count. It is inscribed
   first, so a reassembler learns everything it needs from the ledger
   itself — no off-ledger index required.
3. **Slice and stamp.** The file is cut into 954-byte slices. Each slice
   gets a 61-byte header: magic `XMDL`, format version, chunk index,
   total chunks, `model_id`, and the SHA-256 of that slice alone.
   Header + slice = at most 1,015 bytes — the measured memo ceiling.
4. **Submit in sequence.** Transactions are pre-signed with contiguous
   sequence numbers and submitted back-to-back. The ledger accepts
   out-of-order submissions into a queue (`terPRE_SEQ`) and applies
   them in sequence order, so a single account can pipeline.
5. **Reassemble from history.** Page through the account's `account_tx`
   history, keep memos with the right MemoType and magic, verify each
   chunk's own SHA-256, sort by index, concatenate chunks 1..N, and
   verify the rebuilt file against the manifest's full-file SHA-256.
   A single flipped byte or missing chunk fails loudly, never silently.

## What the spike measured (XRPL testnet, 2026-12-21)

- **Memo ceiling:** rippled rejects a memo over ~1,024 bytes total
  (`The memo exceeds the maximum allowed size`). Every byte of MemoType /
  MemoFormat is a byte taken from MemoData: a verbose type+format left
  998 usable bytes; the production config (MemoType `M1`, no format)
  leaves **1,015**.
- **Throughput:** 1.59 tx/s one blocking submission at a time;
  **4.79 tx/s** pre-signed in parallel (300-tx burst). The limiter was
  RPC round-trip latency, not ledger close time. Fees stayed at the
  10-drop base for all 557 spike transactions.
- **Cost:** 1,100 txs per MiB → **0.011 XRP per MiB** at base fee
  (0.11 XRP at a 10× fee cushion).
- **Round-trip:** a 219,522-byte model file, 232 transactions,
  reassembled from a fresh history scan **byte-identical**, then loaded
  and run. Re-scan after 300 more unrelated txs landed on the account:
  still exact (557 txs scanned in ~3 s).

## The caveat that shapes everything

**Inscriptions live in transaction history, not in ledger state.** The
inscribing account's AccountRoot shows no trace of the file. That means:

- Reassembly needs a **full-history node** (or an indexer). Measured:
  one public testnet node served history back to ledger 16,110; another
  held only ~1,200 ledgers and answered older queries `lgrNotFound`.
  The data is on the ledger forever — but only history-keeping nodes
  will hand it back to you.
- Publish the manifest hash somewhere off-ledger as a trust anchor for
  any file that matters.

## Xahau (second network, spot-checked 2026-12-21)

Xahau is an XRPL-protocol fork, and the same trick ports:

- Same AccountSet + Memo shape, same memo ceiling: **1,015 B validated
  `tesSUCCESS`, 1,016 B rejected** with the identical message
  (Xahau testnet, NetworkID 21338 — the field is mandatory there).
- Fee wrinkle (corrected same day): the node's *median* fee (5,000)
  is a polluted statistic — never price from it. The real clearing fee
  on that node **scales with memo size**: 12 drops for a plain tx,
  366 drops at a 100 B memo, 3,511 drops at 1,015 B (bisected live).
  At the full-size threshold, cost is ~3.9 XAH per MiB — fee strategy
  must be size-aware per network, with a hard per-tx cap.
- Xahau public mainnet node reports `complete_ledgers 1–27985847`
  (full history from genesis) — the history caveat looks friendlier
  there, though that's a node property, not a protocol guarantee.
- **A native alternative exists on Xahau:** the PWALoader amendment
  (live on Xahau testnet) stores a document as a ledger object in
  *state*, priced at base fee + 1 drop per byte, and nodes can serve it
  over HTTPS. One document per account and built for web pages, but for
  small artifacts it may beat memo-chunking on Xahau: state, not
  history, so no full-history dependency. Evaluating PWALoader as an
  alternate transport is on the roadmap (docs/XAHAU.md).

## Safety shape

- **Testnets only in v0.1.** Mainnet network names are accepted by the
  CLI parser only so they can be *refused* with an explanation.
- **Dedicated inscription wallets only** — never a wallet that holds
  anything else. Wallet files must be mode 0600; seeds are never
  printed, logged, or passed in chat.
- This skill is a **companion** to the XRPL Muse skill, not a change
  to it: the core skill's signer deliberately refuses memo-bearing
  transactions (its policy is a trading policy), so inscription signing
  can never go through it. The two skills share the ledger, the chunk
  format, and nothing else — see SKILL.md.
