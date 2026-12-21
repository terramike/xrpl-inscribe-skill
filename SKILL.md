# xrpl-inscribe — companion skill

Cut a file into memo-sized chunks, inscribe them on an XRPL-family
ledger one transaction at a time, and reassemble the file from
transaction history alone — verified by hashes at every step.

**Version:** 0.2.2 · **Status:** hardened edition — second SOL clearance round built + testnet-proven (FIX-SPEC-V022); mainnet locked by default (signed go-live + per-plan mainnet signatures). Per Mike's release ruling, this hardened line is **parked as a future edition**; the public release is the simple edition cut from v0.2.1 + the H-01.1/H-04 fixes.
**Companion to:** XRPL Muse skill (core stays frozen — see below)

## What it does

- `estimate` — tx count, total fees, and submit time for a file, from
  measured constants. No network writes.
- `chunk` — slice a file into XMDL/2 chunk payloads + manifest, locally.
- `fetch` — scan an account's history and rebuild the file. Requires a
  **trusted inscription identifier** (`--model-id` or
  `--inscription-id <sha256>:<manifest_sha256>`); chunks count only
  from the origin account's own validated, successful AccountSet
  transactions (foreign-account memos are ignored). Read-only; works
  on mainnet networks too.
- `verify` — compare two files by hash (e.g. original vs reassembled).
- `inscribe` — **removed as an entry point in v0.2.1.** The v0.1
  direct-submit command bypassed per-plan approval and policy checks
  (SOL audit §3); it now refuses and points at plan → approve → run.

```bash
python3 src/xrpl_inscribe.py estimate model.npz
python3 src/xrpl_inscribe.py chunk model.npz chunks/
python3 src/xrpl_inscribe.py fetch rACCOUNT… rebuilt.npz \
    --network xrpl-testnet --inscription-id <sha256>:<manifest_sha256>
python3 src/xrpl_inscribe.py verify model.npz rebuilt.npz
```

## Autopilot (v0.2 + v0.2.1 clearance build + v0.2.2 hardened edition)

Three programs over a shared core (`src/inscribe_core.py`):

- `inscribe-plan <file> [--network N] [--encrypt]` — builds an
  **inscribe-plan/2**: file hash, the exact ordered chunk payloads
  (their hashes are in the plan), a **fee band** (per-tx base + max,
  worst-case total), totals — printed in full with its canonical
  SHA-256 **plan hash**. Never sees the seed.
- `inscribe-approve <plan-hash> [--signature HEX]` — records the
  human's approval of that exact hash (the approval itself is the
  human's word in chat). The plan must pass strict schema validation
  to be approvable. **Mainnet plans require more:** Mike's policy-key
  signature over the plan hash itself, made on the offline signing
  page — no signature, no approval.
- `inscribe-run wallet-create | status | policy-key-install |
  policy-propose | policy-install | policy-revoke-propose | live |
  read-only | run | resume` — the executor:
  - **per-network wallets** (`~/.inscribe/wallet-<network>.json`,
    0600, seed shown once at creation; separate seeds per network);
  - **signed policy under a human trust anchor**: the policy key is
    generated on Mike's own device with the self-contained offline
    page (`tools/policy_key_page.html` — pure-JS Ed25519, no
    WebCrypto, no external loads; the executor has **no keygen**).
    Installing the public key is a ceremony: the key's fingerprint
    (SHA-256, 8×4 hex) is displayed and must be confirmed against
    Mike's paper backup, and the hash-chained audit log anchors the
    installed key to that ceremony. Policies are **revisioned**:
    replay after relock is refused, a signed revocation kills
    earlier revisions, expired policies are refused. A tampered
    policy is refused; an unsigned policy can never authorize
    mainnet and, under an installed key, can only tighten caps
    (ceiling = the last authorized caps). `live` emits a go-live
    proposal; only Mike's signature installs it. `read-only`
    relocks instantly — and revokes every installed revision;
  - **budget enforced before every signature**: one cumulative
    expenditure ledger (validated spend + obligations from
    unresolved submissions) is established from a history scan
    before any signature — resumes included — and a tx is signed
    only if its fee is within its band max and the cumulative
    total + fee ≤ the approved worst-case total. Under-priced txs
    escalate within the band — by immediate resubmission on
    `telINSUF_FEE_P`, or by fee-bump replacement when rippled
    queues them instead;
  - **journal-before-submit + per-transaction reconciliation**:
    every submission is journaled (locally computed tx hash,
    sequence, fee, LastLedgerSequence) *before* it is sent, and
    reconciled by hash with actual-fee accounting (failed and
    duplicate txs count); unresolved entries block new signing —
    wallet-wide, across plans; an executor lock serializes runs;
    policy signature, lock, plan-total cap, max file size, balance
    and **live reserves** are re-checked before every batch;
  - **resume-by-scan** against provenance-valid, byte-exact chunks
    only (the ledger is the progress log), with a history-coverage
    check against the node's `complete_ledgers`;
  - **wallet purity**: paginated trustline scan + NFT check,
    fail-closed — anything held refuses mainnet runs;
  - optional `--encrypt` (scrypt + AES-256-GCM with manifest AAD,
    off by default) — see SECURITY.md for what encryption does
    *not* hide;
  - xahau-mainnet is refused at the executor level (its live
    fee-threshold probe needs its own authorization);
  - append-only audit log of hashes and totals.

```bash
bin/inscribe-run wallet-create --network xrpl-testnet
bin/inscribe-plan model.npz --network xrpl-testnet
bin/inscribe-approve <plan-hash>
bin/inscribe-run run <plan-hash>     # resume is the same command
```

Live receipts: `results-v0.2/` (v0.2.0 battery),
`results-v0.2.1/SUMMARY.json` (clearance re-proof: both networks
under XMDL/2, band escalation + below-band halt, poisoning drill,
signed-policy drill, interrupt/resume with actual-fee accounting),
and `results-v0.2.2/SUMMARY.json` (second clearance round:
resume-near-ceiling halt + corrected completion at actual fees,
policy drill v2 with page-generated keys incl. replay-after-
revocation refusal and the mainnet plan-signature gate, XMDL/2
conflicting-total rejection from the origin account, standard
XRPL + Xahau cycles MATCH).

## Why this is a companion, not a core feature

The XRPL Muse skill's signer enforces a *trading* policy: it rejects
memo-bearing transactions and transaction types outside its allowlist
by design, and signing never leaves that gate. Inscription is the
opposite shape — hundreds of memo transactions from a dedicated,
single-purpose wallet. Bolting it onto the core would break the core's
safety model, so it lives here as a separate skill, per the standing
rule that new features default to separate companions that share the
core's surface, not its signer.

The honest consequence, stated plainly: **this companion signs with its
own wallet files.** That is only acceptable because the wallets are
dedicated, per-network, and hold nothing else. Never point it at a
wallet that matters.

## Measured foundations (2026-12-21 spike)

- Memo ceiling 1,015 raw MemoData bytes (MemoType `M1`, no format) —
  binary-searched on XRPL testnet, confirmed identical on Xahau testnet.
- 954 data bytes per chunk after the 61-byte header.
- 1,100 txs / MiB; 0.011 XRP per MiB at the 10-drop base fee (XRPL);
  on Xahau testnet the clearing fee scales with memo size
  (3,511 drops at 1,015 B, bisected live) — ~3.9 XAH / MiB there.
- Round-trip proven: 219,522-byte model, 232 txs, rebuilt byte-identical
  from history alone, and the rebuilt model runs.
- Fee-queue behavior (v0.2.1 drill): an under-priced tx may be
  *queued* by rippled rather than rejected — the executor replaces
  it at the same sequence with a higher in-band fee.

Full process and receipts: `docs/PROCESS.md`, format: `SPEC.md`,
Xahau notes: `docs/XAHAU.md`.

## HOL Guard

This companion adds **no** subcommands to the core XRPL Muse skill, so
the core's HOL Guard parity is untouched. If a future version adds any
core-skill surface, the parity check and companion HOL update ship the
same day, per the standing gate.

## Roadmap (unbuilt, in spitball order)

1. Trained-model demo (TinyStories-class, fp16) on testnet.
2. PWALoader transport evaluation on Xahau (state-based alternative).
3. Xahau-mainnet live fee-threshold probe — until it exists and is
   separately authorized, xahau-mainnet planning *and* execution
   refuse outright.
4. Public release = the **simple edition** (v0.2.1 + H-01.1/H-04),
   cut separately on Mike's word; this hardened v0.2.2 line is
   parked as a future edition. SOL's HOLDs stand on the record for
   the hardened claims until a clearance round closes them.
