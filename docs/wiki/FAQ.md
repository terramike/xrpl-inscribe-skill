# FAQ

## What does it cost?

On XRPL: 954 usable bytes per transaction, so ~1,100
transactions per MiB, at 12 drops per transaction in the release
runs — **0.011 XRP per MiB** at base fee. The tool's own
self-inscription is the worked example: 124 chunks (SKILL.md +
the full release bundle) cost 1,488 drops total. A typical 2 KB
blog post is ~3 chunks ≈ 36 drops.

On Xahau testnet, fees scale with memo size (~3.4 drops per memo
byte; a full-size chunk cleared at 3,511 drops), working out to
~3.9 XAH per MiB. See Xahau status below.

## How fast is it?

Measured on XRPL testnet: 1.59 tx/s sequential, 4.79 tx/s
submit rate with pre-signed parallel batches — roughly 3.8
minutes per MiB end-to-end. This is an archival medium, not a
transfer protocol; a 7B-parameter model at fp16 would take ~14.7
million transactions and weeks. Inscribe things that are small
and meant to be permanent.

## Why memos in transaction history? Why not ledger state?

Because history is the part of the ledger that is append-only,
public, and portable across every XRPL-family network — and
because an AccountSet memo moves no value and needs no trustline,
no issued asset, and no counterparty. The honest trade: state is
cheaper to read back, but inscriptions in history depend on
**full-history nodes** (or indexers) to serve old transactions.
That dependency is disclosed everywhere in this project, not
buried.

On Xahau specifically, the PWALoader amendment is the state-based
alternative: one document per account stored as a ledger object,
priced per byte. For small single documents on Xahau it may be
the better transport; a head-to-head evaluation is on the
roadmap. For multi-chunk files and XRPL proper, XMDL memos are
the portable format.

## Doesn't this spam the ledger / weigh down history?

It writes into history, and history is permanent — so the
question is fair. Validators don't store history: a normal
server keeps ~512 recent ledgers and validates from current
state. The weight lands on **full-history operators**, whose
XRPL store is ~44 TB and grows roughly 400–500 GB a month
(xrpl.org's full-history documentation, 2026 production
figures). Every inscribed byte is kept forever, replicated
across every one of them.

This tool's own footprint is 124 transactions and ~115 KB —
about a second's worth of a day's new history. Small, not
free. XRPL's fee is flat (10 drops regardless of memo size),
so those bytes are *not* priced in proportion to what they
weigh; that is a fair criticism, and the protocol's bounds
are the ~1 KB memo cap and load-based fee escalation. At
~1,100 transactions per MiB, bulk inscription at mass scale
*would* be a real load — so this tool is for artifacts worth
permanence, submitted in small paced batches, and anything
large belongs behind a hash on-ledger with the content on
IPFS or ordinary storage. The full statement is the README's
**Ledger citizenship** section. (This entry was added
2026-12-22, after a veteran XRP developer raised the concern
directly — a fair point, taken seriously.)

## Which networks work?

- **XRPL testnet** — fully proven (hundreds of transactions,
  drills, the original model round-trip).
- **XRPL mainnet** — live under the Simple Edition model; the
  tool's self-inscriptions are the receipts.
- **Xahau testnet** — proven, including its size-aware fees.
- **Xahau mainnet** — not this tool: the separate
  [xahau-inscribe](https://github.com/terramike/xahau-inscribe-skill)
  edition covers it. Its executor refused mainnet work until a
  live fee probe measured the schedule; the probe ran
  2026-12-21 (3,684 drops at the max memo size — the testnet
  schedule held) and that edition is self-inscribed on
  xahau-mainnet.

## Is it private? Can I inscribe secrets?

No, and don't. Memos are public and permanent. `--encrypt`
(scrypt → AES-256-GCM) hides content, but the manifest still
reveals the filename, the approximate size, and the plaintext
SHA-256 — enough to identify known files. Ciphertext on a public
ledger is also a permanent bet on that encryption.

## Who checked this? Is it audited?

An external auditor (SOL) reviewed v0.2.0 and v0.2.1 and returned
HOLD both times for the hardened claims; the audits are filed
verbatim in the repo (`docs/audits/`) and the HOLDs stand on the
record. The maintainer shipped the Simple Edition under a
cooperative security model instead — see
[Security Model](Security-Model) for exactly what that means and
what it does not claim.

## Can someone forge chunks and corrupt a file?

They can publish memos; they can't make a reader accept them.
Rebuilds accept chunks only from the origin account's own
validated, successful AccountSet transactions, verify every
chunk's SHA-256, and require the rebuilt file to match the
manifest's whole-file hash and exact size. A forged chunk fails
verification and the file simply doesn't rebuild — loudly, never
silently. This was proven live with a poisoning drill.

## What if a run is interrupted?

Run the same command again. Progress lives on the ledger:
resume-by-scan counts what's already validated under the original
plan and submits only the missing chunks, with spending tracked
cumulatively so the approved worst case still binds.

## Where are the files, really?

In the transaction history of the inscribing account, spread
across one AccountSet transaction per chunk. The Genesis
Reconstruction Card NFT (held by the inscription account)
carries the instructions for rebuilding the tool from the
ledger — start there if you want the full worked example.
