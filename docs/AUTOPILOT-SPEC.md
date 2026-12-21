# Autopilot inscription — build spec v0.1

Written 2026-12-21 from Mike's six interview rulings
(`docs/INTERVIEW.md`). This spec governs the v0.2 build. Status:
**BUILT and TESTNET-PROVEN 2026-12-21** — 21/21 unit tests; live
proofs: XRPL full cycle (232 chunks, 2,784 drops, byte-identical),
interrupt/resume drill (50/85 → 85/85), Xahau full cycle (22 chunks,
78,259 drops at the size-aware fee, byte-identical), Xahau fee-halt
drill (plan refused under a 100-drop cap), plus an encrypted cycle
(§8) with wrong-passphrase failure verified. Receipts:
`results-v0.2/SUMMARY.json`. Mainnet stayed locked throughout.
One deviation, recorded plainly: §6's Xahau-mainnet live fee-threshold
probe is NOT implemented in v0.2 — planning for xahau-mainnet refuses
outright (the probe submits mainnet transactions, which were out of
scope for this build); XRPL-mainnet plans are gated only by the lock
+ caps, as specced.

**v0.2.1 SUPERSESSION NOTE (2026-12-21):** the SOL audit of v0.2.0
(verdict HOLD, `docs/audits/SOL-AUDIT-V020-2026-12-21.md`) and Mike's
two fix-round rulings supersede parts of this spec. The governing
build spec is now `docs/FIX-SPEC-V021.md`. Where they differ, v0.2.1
wins: the §2 plan is now inscribe-plan/2 with a **fee band** (not a
single fee/total) and payload-hash binding; §4 policy is a **signed**
envelope under a human-held policy key (not a plain file the agent
reads); §5's typed `go live` is replaced by the signed-authorization
flow; §3 has one wallet **per network**; §7 execution adds per-tx
reconciliation by hash, actual-fee accounting, executor locking, and
fee-bump replacement for queued transactions; §8 encryption adds
manifest AAD and KDF validation. v0.2.1 is built and testnet-proven;
receipts in `results-v0.2.1/SUMMARY.json`.

## 1. Shape

Three programs, mirroring the core skill's separation:

- `inscribe-plan` — builds an inscription plan, prints it in full,
  saves the plan envelope. **Never sees the seed, never submits.**
- `inscribe-approve` — records Mike's approval of one exact plan hash.
  Approval is a chat-level human act; the command only records the
  hash Mike approved (same honesty rule as the core signer:
  `--approve` is an assertion, the human's word is the approval).
- `inscribe-run` — the executor. Loads the wallet, verifies the plan
  envelope + approval + policy caps, signs and submits inside the
  plan's bounds, resumes by scan, halts on any deviation. Appends
  every action to an audit log (hashes and totals only, never seeds).

## 2. The plan (what gets approved)

Canonical JSON, SHA-256 over its canonical form = **plan hash**:

```json
{"format": "inscribe-plan/1", "file": "model.npz",
 "file_sha256": "…", "size_bytes": 219522, "encrypted": false,
 "network": "xrpl-testnet", "wallet": "r…",
 "chunk_data_bytes": 954, "total_chunks": 232,
 "fee_schedule": {"model": "flat", "per_tx_drops": 12, "cap_drops": 100},
 "total_fee_cap_drops": 2784, "created_at": "…"}
```

The executor re-derives the file hash, chunk count, and fee totals
from the actual file and network before signing anything; a plan that
doesn't match its file is refused. Changing any field = a new plan =
a new approval.

## 3. Wallet (Gap 2)

- `inscribe-run wallet-create` generates a fresh wallet for
  inscription only; seed stored in `~/.inscribe/wallet.json`, mode
  0600, displayed **once** at creation for the operator's own backup.
- The executor refuses to run if the wallet file is not 0600, if the
  wallet holds anything but the network's native asset (inscription
  funds only), or if the balance can't cover the plan + reserve.
- The seed never appears in plans, logs, chat, or this repo.

## 4. Policy caps (Gap 3) — `~/.inscribe/policy.json`

```json
{"max_file_bytes": 26214400,
 "fee_cap_drops": {"xrpl": 100, "xahau": 5000},
 "plan_total_cap": {"XRP": "100", "XAH": "100"},
 "network_lock": "testnet"}
```

The executor enforces caps *in addition to* the plan: a plan that
exceeds policy is refused at plan time, and a run that would exceed
policy mid-flight halts. The agent can read policy; only Mike edits
it (the tooling offers no command that raises a cap).

## 5. Network lock & go-live (Gap 4)

- Default `network_lock: "testnet"`. Mainnet plans are refused while
  locked.
- `inscribe-run live` prints what changes (mainnet becomes
  available; per-plan approval still gates every run; caps still
  apply) and requires typing `go live`. `inscribe-run read-only`
  relocks instantly, no ceremony. No flag/env/config bypass exists;
  the lock bit changes only through those two commands.

## 6. Fee strategy (from the 2026-12-21 fee investigation)

Never the fee RPC's `median_fee` (polluted statistic — documented on
XRPL 2025-11-25, confirmed again 2026-12-21). Two models, chosen per
network and recorded in the plan's `fee_schedule`:

- **XRPL — flat:** base fee (10 drops) + 2-drop cushion = **12 drops**
  per tx, hard cap 100. (557/557 spike txs cleared at 10; 12 is
  Mike's standing baseline.)
- **Xahau — size-aware:** measured clearing threshold ≈
  `22 + 3.44 × memo_raw_bytes` drops on the public testnet node
  (366 @ 100 B, 3,511 @ 1,015 B). Schedule: `ceil(30 + 3.6 × bytes)`,
  hard cap 5,000. Xahau **mainnet** is unverified: the first mainnet
  plan on Xahau must be priced from a live threshold probe (the plan
  command runs the bisect on a 1-chunk test) — and if the probed
  requirement exceeds the cap, planning refuses rather than guessing.

If a submission returns `telINSUF_FEE_P`, the executor may escalate
the fee **only within the approved schedule + cap**; needing more
halts the run (plan deviation).

## 7. Execution & resume (Gaps 1, 5)

- Pre-sign the run with contiguous sequences; submit in parallel
  batches (measured 4.79 tx/s); `terPRE_SEQ` queueing is expected and
  handled.
- Progress is checkpointed locally after every validated batch, but
  **the ledger is the source of truth**: on any restart, `resume`
  scans the wallet's history for the plan's model_id, verifies landed
  chunks by hash, and submits only the missing ones — under the same
  approved plan, provided completion stays inside its bounds.
- Halt conditions (all logged, all need Mike or a new plan): file
  hash mismatch, fee requirement above schedule/cap, balance below
  plan + reserve, policy cap breach, network lock mismatch,
  sequence gaps that don't resolve within the plan's ledger window.

## 8. Encryption (Gap 6)

`--encrypt` (off by default): passphrase → scrypt (N=2^17, r=8, p=1,
32-byte key) → AES-256-GCM over the whole file; the *ciphertext* is
chunked and inscribed. Manifest gains `encrypted: true`, `kdf`
params, `salt`, `nonce`, and the ciphertext hash; the plaintext
SHA-256 stays in the manifest (a hash is a fingerprint, not the
content — noted, accepted). `fetch` with the passphrase decrypts
after reassembly and verifies the plaintext hash. A wrong passphrase
fails at the GCM tag, loudly.

## 9. Audit log

Append-only `~/.inscribe/audit.log`: plan created (hash), plan
approved (hash), run started/resumed (plan hash, chunks remaining),
batch validated (count, fees), halt (reason), run complete (file
hash, first/last tx hashes, total fees). No seeds, no file contents,
no passphrases — ever.

## 10. Out of scope for v0.2

- PWALoader transport (Xahau) — separate evaluation.
- Standing no-approval autopilot (not ruled in; per-plan only).
- Multi-file / multi-wallet plans; non-AccountSet carriers.
- Any change to the core XRPL Muse skill (companion stays separate;
  HOL Guard parity therefore untouched).

## 11. Test requirements before release

- Unit: plan canonicalization + hash stability; cap enforcement;
  fee-schedule math; encrypt/decrypt round-trip; resume diffing
  against a recorded history fixture.
- Live testnet: full plan → approve → run → fetch → verify cycle on
  both networks, including a deliberately interrupted run resumed to
  completion, and a fee-halt drill on Xahau (cap set below threshold).
- The go-live ceremony is tested on testnet config only; mainnet
  stays locked in every test environment.
