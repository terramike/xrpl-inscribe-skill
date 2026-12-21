# v0.2.1 fix spec — SOL audit clearance

Written 2026-12-21 from the SOL audit of v0.2.0
(`docs/audits/SOL-AUDIT-V020-2026-12-21.md`, verdict HOLD) plus
Mike's two fix-round rulings (`docs/INTERVIEW.md`). Every audit
clearance condition maps to a section here. Status: **IMPLEMENTED
and TESTNET-PROVEN 2026-12-21** (build authorized by Mike
2026-12-21, "green light all fixes"). 53/53 unit tests (incl. the
adversarial suite, one or more per finding). Live re-proof, all five
drills from §Live re-proof: XRPL + Xahau XMDL/2 cycles → MATCH;
band escalation within band + below-band pre-signature halt with
zero submissions; foreign-account poisoning ignored by resume and
fetch; signed-policy drill (tamper refused, signed run, signed
go-live, test-mode mainnet refusal, instant relock); interrupt/
resume with actual-fee accounting. Receipts:
`results-v0.2.1/SUMMARY.json`. Two implementation refinements the
drills forced, both within this spec's intent: (1) fee escalation
also covers rippled's QUEUE path — an under-priced tx may be
terQUEUED and stuck rather than telINSUF_FEE_P-rejected, so pending
txs are escalated by fee-bump replacement at the same sequence;
(2) XMDL/1 and XMDL/2 inscriptions of the same content share
model_id + data chunks, so chunk collection keeps all distinct
manifests and matches chunk 0 byte-exactly per plan/identifier.
Re-audit submission is a separate step; the public release still
waits on SOL's verdict + Mike's word.

## Rulings that shape this spec

- **Fee band:** plans state a per-tx fee MAX and a worst-case total.
  Approval binds the worst case. The executor may escalate within
  the band; budget is enforced before every signature; exceeding the
  band halts for a fresh plan. (Replaces the v0.2 exact-fee model;
  the plan schema gains `fee_band` and drops the single-fee field.)
- **Human-held policy key:** policy + network authorization must
  carry a valid Ed25519 signature from Mike's policy key. Public key
  lives in the install; the private key never touches the agent
  machine. Executor verifies signature before honoring policy/lock
  state on load and before every batch. Unsigned/altered → refuse.
  `live` becomes: executor emits an authorization payload → Mike
  signs it with the offline helper → signature is installed →
  executor verifies and unlocks. The build proves this with
  throwaway keys in an isolated home; Mike's production key
  ceremony is a separate human step at release time.

## Fixes by audit finding

### H-01 Fee enforcement (clearance 1, 3)
- Pre-signature budget check: before signing each tx, executor
  asserts `spent_actual + fee ≤ plan worst-case total` and
  `fee ≤ band max`; assertion failure = halt, nothing signed.
- Plan commits to the exact ordered memo payloads (see XMDL/2):
  plan hash covers every chunk's bytes, so payload substitution is
  impossible; strict JSON schema validation of plans at execution;
  integer-denominated fees throughout; executor independently
  recomputes file size, chunk count, and worst-case total and
  requires equality with the approved plan (closes the §2 table:
  description/manifest rebuild, size TOCTOU — hash the bytes read,
  enforce on the bytes actually chunked).

### H-02 Provenance (clearance 4)
- Resume and fetch accept a chunk only if its source tx: originates
  from the inscription wallet (`Account`), is an AccountSet, is
  validated, and has `meta.TransactionResult == tesSUCCESS`.
- Resume compares each recovered chunk byte-for-byte against the
  approved plan's payload for that index; mismatched or conflicting
  chunks are treated as absent (and logged), never as landed.
- Fetch requires an explicit trusted inscription identifier (full
  content hash / model_id from the user or the plan) and verifies
  the reconstruction against it; the account scan alone is never
  sufficient evidence.

### H-03 Trust boundary (clearance 2)
- Policy key mechanism per the ruling above. `INSCRIBE_HOME`
  override honored only when `INSCRIBE_TEST_MODE=1`, and test mode
  hard-refuses mainnet networks and the production policy key id.
- Separate wallet per network (`wallet-xrpl-testnet.json`,
  `wallet-xrpl-mainnet.json`, `wallet-xahau-testnet.json`,
  `wallet-xahau-mainnet.json`), each 0600; executor loads exactly
  the plan's network wallet.

### §3 Execution integrity (clearance 4, 5)
- Per-transaction reconciliation: every submitted tx is tracked by
  hash and reconciled against its final validated outcome
  (tesSUCCESS or not, actual fee from meta). Sequence advancement
  alone is never treated as success.
- Resume accounting uses actual validated fees (including failed
  fee-consuming txs and duplicates) plus outstanding/unresolved
  submissions; unresolved submissions block new signing for the
  affected sequence range until they resolve or expire by
  LastLedgerSequence.
- Exclusive executor lock per wallet+network (lockfile, stale-lock
  detection); policy signature, lock state, balance and reserves
  re-checked before every batch; a mid-run `read-only` relock or
  policy change stops the run at the next batch boundary.
- Reserves read live (base + owner reserve × owner count); the
  executor maintains `balance − reserve ≥ remaining worst-case
  fees` throughout, not just at startup.

### §3 Legacy entry point (clearance 6, partial)
- The v0.1 `inscribe` command is removed from README/SKILL as an
  entry point; the command itself refuses with a pointer to
  plan → approve → run. (Read-only `chunk`, `estimate`, `fetch`,
  `verify` remain.)

### §4 Encryption (audit §4)
- Plaintext hash verified BEFORE any re-encryption on the resume
  path; a changed plaintext under an existing salt/nonce aborts
  (fresh encryption with fresh salt/nonce = a new plan).
- Manifest metadata authenticated: canonical AAD defined
  (format, kdf params, salt, nonce, counts) and bound into the GCM
  tag; decryption validates declared KDF params against the
  accepted parameter set.
- **Erratum (v0.2.2, AAD harmonization):** the word "counts" in
  the bullet above is a spec error. The authoritative AAD — per
  SPEC.md §Encryption and the implementation, which never
  included counts — is the canonical JSON of
  `{"aad":"xrpl-inscribe-enc/1","format":…,"kdf":…,"salt":…,
  "nonce":…,"plaintext_sha256":…}`. Read the bullet with "counts"
  deleted.
- Disclosure documented in README/SECURITY: an encrypted
  inscription's public manifest still reveals filename, approximate
  size, and the plaintext SHA-256 (identifies known/guessable
  files). `--encrypt` hides content, not existence or identity.

### §5 Deviations
- (a) Executor-level refusal for `xahau-mainnet` (not just the
  planner) until the fee probe exists; the probe itself stays out
  of scope — it needs its own per-plan authorization.
- (b) Wallet purity completed: trustline scan paginated and
  fail-closed on RPC error; NFT holdings checked (account_nfts);
  any nonzero IOU balance or held NFT refuses mainnet runs (and is
  reported on testnet runs).

### §6 XMDL/2 (clearance 7)
- New format version **XMDL/2**: inscription identity binds the
  full content hash + canonical manifest hash; conflicting
  duplicate chunks resolve deterministically (first validated
  occurrence from the origin account wins; conflicts logged);
  strict header/total/schema validation; manifest-declared chunk
  count bounded (≤ policy max file ÷ min chunk) before allocation;
  UTF-8, encryption metadata, nonce size and tag representation
  specified in SPEC.md. XMDL/1 decoding preserved for the spike
  inscriptions.
- Fetch works on mainnet networks (read-only; no signing) so the
  advertised mainnet cycle is complete.
- Resume refuses when the node's `complete_ledgers` range cannot
  cover the wallet's inscription history.

### Tests (clearance 8)
Adversarial regression tests, one or more per finding: fee
escalation beyond band halts pre-signature; forged foreign-account
chunk ignored by resume and fetch; tampered policy refused;
tampered plan refused; concurrent executor refused; mid-run relock
stops at batch boundary; failed-tx fee accounting on resume;
plaintext-change-under-salt/nonce aborts; malformed XMDL/2 headers
rejected; oversized manifest counts refused pre-allocation.
Existing 21 tests stay green (updated where the fee-band model
changes plan shape).

### Live re-proof (testnet only)
- XRPL + Xahau full cycles under XMDL/2 → fetch MATCH.
- Band drill: forced `telINSUF_FEE_P` path escalates within band
  and completes; a second run with the band max set below the
  requirement halts pre-signature with zero submissions.
- Poisoning drill: a forged XMDL chunk sent to the executor wallet
  from a different account is ignored by resume and fetch.
- Policy drill (isolated home, throwaway key): tampered policy →
  executor refuses; properly signed policy → runs; signed go-live
  payload unlocks, `read-only` relocks.
- Interrupt/resume under the new reconciliation → MATCH, with
  actual-fee accounting shown in the receipt.

### Out of scope
- Xahau mainnet fee probe (separate authorization).
- Mike's production policy-key ceremony (human step at release).
- Any mainnet transaction. Network lock stays testnet in the real
  home throughout the build.
- Re-audit submission is a separate step after this build; the
  public release still waits on SOL's verdict + Mike's word.
