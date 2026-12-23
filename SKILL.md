# xrpl-inscribe — Simple Edition

> The simple edition: v0.2.1 + the H-01.1/H-04 correctness fixes, under a cooperative security model. See `docs/SIMPLE-EDITION.md` for exactly what that means and what was left on the parked `hardened-v0.2.2` branch. — companion skill

Cut a file into memo-sized chunks, inscribe them on an XRPL-family
ledger one transaction at a time, and reassemble the file from
transaction history alone — verified by hashes at every step.

**Version:** 0.2.2-simple · **Status:** released 2026-12-21 — public, and self-inscribed on XRPL mainnet (receipts in `results-release/SUMMARY.json`). Mainnet runs under the Simple Edition model: per-plan approval, cooperative guardrails, dedicated wallet with a small float; the release-day go-live was installed as a policy signed by the maintainer's human-held key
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
- **Blog kit** — an account whose inscriptions are dated markdown
  files (`YYYY-MM-DD-slug.md`) is a blog; convention in
  `docs/BLOG.md`, standalone reference reader in
  `web/blog-reader.html` (displays only posts whose SHA-256
  verifies). Demo posts live on the testnet account.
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

## Autopilot (v0.2 + v0.2.1 clearance build, shipped in 0.2.2-simple)

Three programs over a shared core (`src/inscribe_core.py`). Under
the Simple Edition the guardrails below are **cooperative** — they
keep the agent honest and bounded; the real blast-radius control
is the dedicated wallet's small float (`docs/SIMPLE-EDITION.md`).
The signed-policy machinery described here is present in the
codebase as an available layer, and was the mechanism used for the
release-day mainnet go-live:

- `inscribe-plan <file> [--network N] [--encrypt]` — builds an
  **inscribe-plan/2**: file hash, the exact ordered chunk payloads
  (their hashes are in the plan), a **fee band** (per-tx base + max,
  worst-case total), totals — printed in full with its canonical
  SHA-256 **plan hash**. Never sees the seed.
- `inscribe-approve <plan-hash>` — records the human's approval of
  that exact hash (the approval itself is the human's word in chat).
  The plan must pass strict schema validation to be approvable.
- `inscribe-run wallet-create | status | policy-keygen |
  policy-propose | policy-install | live | read-only | run |
  resume` — the executor:
  - **per-network wallets** (`~/.inscribe/wallet-<network>.json`,
    0600, seed shown once at creation; separate seeds per network);
  - **signed policy**: caps and the network lock live in a policy
    that takes effect only with a valid Ed25519 signature from
    Mike's human-held policy key (`tools/policy_sign.py` is his
    offline signing helper). A tampered policy is refused; an
    unsigned policy can never authorize mainnet and, under an
    installed key, can only tighten caps. `live` emits a go-live
    proposal; only Mike's signature installs it. `read-only`
    relocks instantly;
  - **budget enforced before every signature**: a tx is signed only
    if its fee is within its band max and spent + in-flight + fee ≤
    the approved worst-case total. Under-priced txs escalate within
    the band — by immediate resubmission on `telINSUF_FEE_P`, or by
    fee-bump replacement when rippled queues them instead;
  - **per-transaction reconciliation by hash** with actual-fee
    accounting (failed and duplicate txs count); unresolved
    submissions block new signing; an executor lock serializes runs;
    policy signature, lock, balance and **live reserves** are
    re-checked before every batch;
  - **resume-by-scan** against provenance-valid, byte-exact chunks
    only (the ledger is the progress log), with a history-coverage
    check against the node's `complete_ledgers`;
  - **wallet purity**: paginated trustline scan + NFT check,
    fail-closed — anything held refuses mainnet runs, except NFTs
    named in the signed policy's `expected_holdings` (the wallet's
    own Genesis Card; Mike's ruling 2026-12-23 — see SECURITY.md);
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
and `results-release/SUMMARY.json` (the mainnet self-inscription:
SKILL.md in 9 chunks + the release bundle in 115, 1,488 drops
total, both fetched back byte-identical).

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
4. ~~SOL re-audit of the v0.2.1 pinned commit; public release waits
   on that verdict + Mike's word.~~ Done in a different shape: SOL's
   re-audit of v0.2.1 returned HOLD (filed in `docs/audits/`); Mike
   ruled the Simple Edition is the release, and it shipped
   2026-12-21 under its own stated model. The hardened edition is
   parked on the `hardened-v0.2.2` branch.
