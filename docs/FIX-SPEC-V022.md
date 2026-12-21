# v0.2.2 fix spec — SOL re-audit clearance

Written 2026-12-21 from the SOL re-audit of v0.2.1
(`docs/audits/SOL-REAUDIT-V021-2026-12-21.md`, verdict HOLD;
architectures accepted, enforcement open) plus Mike's three
v0.2.2 rulings (`docs/INTERVIEW.md`). Status: **IMPLEMENTED
2026-12-21** (build authorized by Mike 2026-12-21, "go on
fixes") — see the implementation record at the end of this file.
Per Mike's release-model ruling, this hardened line is parked as
a future edition; the public release is the simple edition
(v0.2.1 + H-01.1 + H-04 cherry-picks). SOL's HOLDs stand on the
record for the hardened claims until a clearance round closes
them.

## Mike's rulings shaping this spec

- **Full trust anchor.** Production policy keypair is generated on
  Mike's device; the on-executor keygen command is **removed**.
  Fingerprint on paper; executor displays the fingerprint of the
  key it trusts at every ceremony.
- **Per-plan mainnet signature.** Mainnet plan approval is a
  policy-key signature over the plan hash (made in the offline
  page), verified by the executor. No standing approval window.
- **Offline HTML signing page.** `tools/policy_key_page.html` —
  one self-contained file, zero network, zero installs, pure-JS
  Ed25519 (compact implementation embedded; no WebCrypto
  dependency). Generates the keypair, displays the private key
  once, signs policies / revocations / plan hashes. **Interop is a
  release gate:** signatures produced by the page's JS must verify
  against the Python executor's `cryptography` Ed25519 and vice
  versa, proven by cross-implementation test vectors run in the
  build (extract the page's JS, run under node, compare).

**Fingerprint format:** `SHA-256(public_key)` rendered as 8 groups
of 4 hex chars (32 chars). Shown by the page at generation, and by
the executor at policy install, go-live, and mainnet plan
verification.

## Fixes by finding

### H-01.1 — One cumulative expenditure ledger
- The executor maintains ONE figure: validated fees actually paid
  (from meta) + fees obligated by unresolved submissions. It is
  established **before any signature in a run — including resume**:
  scan history and reconcile outstanding submissions FIRST, sign
  second.
- Every reconciliation updates the figure atomically: a tx leaving
  the in-flight set adds its actual fee to validated spend in the
  same step. No path signs while the figure is stale or partial;
  inability to establish it = halt, zero signatures.

### H-03.1 — Trust anchor mechanics
- Executor loses all key generation. It can *install* a public key
  record only via a policy-install ceremony that displays the
  fingerprint and requires the operator to confirm it was checked
  against the paper copy (typed confirmation recorded in the audit
  log with the fingerprint).
- The audit log is append-only and hash-chained (each entry carries
  the previous entry's hash) so anchor changes are evident.

### H-03.2 — Revision, expiry, revocation
- Signed policies carry: `revision` (monotonic integer),
  `issued_at`, and the network authorization they grant. The
  executor tracks the highest revision seen and refuses any policy
  with revision ≤ highest seen.
- `read-only` relock is instant locally; Mike may also install a
  signed **revocation** (revision = highest + 1, authorization:
  none) — after a revocation, older mainnet policies are refused
  by the revision rule. Residual, documented honestly in
  SECURITY.md: rolling back the executor's entire state directory
  also rolls back its revision memory; the paper fingerprint +
  ceremony eyeball check is the human backstop, and state rollback
  is outside the cooperative model.

### H-03.3 — Unsigned caps clamp
- `effective_policy()` clamps unsigned caps to the **last
  authorized limits** when any signed policy has ever been
  installed (built-in defaults only when none has). Unsigned state
  can tighten, never loosen, relative to the last authorization.

### Mainnet per-plan signature (Mike's ruling)
- `inscribe-approve` for a mainnet plan requires `--signature`
  (Ed25519 signature over the canonical plan hash, from the page).
  The executor verifies it against the anchored key before the
  first signature and displays the key fingerprint in the run
  banner. Testnet approvals keep the recorded chat-word model.
- A signed go-live policy authorizes the *network*; it never
  substitutes for a plan signature.

### H-04 — Journal before submit; wallet-wide reconciliation
- Before submitting any tx, the executor persists a journal record
  (plan hash, wallet, sequence, locally computed tx hash, fee,
  LastLedgerSequence). Submission responses reconcile against the
  journal; a crash between network acceptance and response leaves
  a journal entry the next run MUST resolve before signing.
- Opening any plan first reconciles **all** outstanding journal
  entries for that wallet, across plans.
- `created_ledger_seq` may not be null: the planner records it;
  the executor refuses plans without it and refuses to treat a
  failed tx lookup as expiry unless complete history coverage for
  the range is proven.
- Mid-run rechecks (per batch) now include the plan's total cap
  and max file size, not only the per-tx cap. Fee-bump signatures
  require fresh balance, reserve, and authorization checks, same
  as first submissions.

### §4 — Fail-closed RPC for purity and reserves
- `_rpc()` checks response success status; error or malformed
  responses raise and halt. Purity functions treat missing
  `lines`/`account_nfts` fields as errors, never as empty.
- `reserve_drops()` drops its hard-coded fallback: if the node
  omits reserve data, the run halts (mainnet and testnet alike).

### §5 — XMDL/2 consistency
- `collect_chunks()` enforces declared header totals: all chunks
  of an inscription must agree on total count and model id;
  disagreement = the conflicting chunk is rejected and logged.
- The manifest's full content hash is verified against the header
  model identifier (truncated hash must match the manifest's
  hash prefix); mismatch = rejected.
- Cross-version chunk reuse is defined in SPEC.md as an explicit
  protocol operation: a v2 plan may commit to data-section hashes
  already on-ledger from the same origin account (the plan's
  per-chunk hash binding is what authorizes reuse; the manifest
  itself is always current-version and payload-bound).
- Fetch size bound accounts for ciphertext growth (plaintext +
  16-byte tag + nonce/salt overhead): an encrypted file at the
  25 MiB plaintext cap fetches correctly.

### §6 — AAD harmonization
- One definition everywhere: SPEC.md and the implementation are
  authoritative (AAD = format, kdf params, salt, nonce — no chunk
  counts); FIX-SPEC-V021.md gets an erratum line pointing here.

## Decisive regression tests (SOL's seven, plus anchor tests)
1. Resume fee bump with historical spending near the ceiling →
   halt pre-signature; and a within-budget twin that completes.
2. Newly validated fee enters cumulative spend during
   pending-transaction replacement (no double-sign window).
3. Policy public-key substitution → refused at install/verify;
   signed mainnet policy replayed after relock + revocation →
   refused by revision rule.
4. Crash/timeout after submission before response → journal entry
   blocks new signing until resolved.
5. Outstanding tx from a *different* plan on the same wallet
   blocks a new plan's first signature.
6. RPC error responses during purity/reserve checks → halt.
7. Inconsistent XMDL header totals / model-id mismatch → rejected.
8. Page↔executor Ed25519 interop vectors (JS signs, Python
   verifies; Python signs, JS verifies) + fingerprint format test.
Existing 53 tests stay green (updated where behavior changes).

## Live re-proof (testnet only; isolated homes for policy drills)
- Resume-near-ceiling drill, live: land most of a plan, leave one
  chunk pending, resume with a bump that would exceed the worst
  case → halt, zero new signatures; then a corrected plan
  completes. Actual-fee ledger shown in the receipt.
- Policy drill v2 (isolated home): keypair generated by the
  page's JS (run under node), installed with fingerprint
  confirmation; signed policy runs; tamper refused; signed
  mainnet policy installed → relock → revocation installed → old
  mainnet policy replayed → refused; mainnet plan without a plan
  signature → refused; with a page-made signature → passes
  verification (test-mode still blocks actual mainnet submission).
- XMDL/2 consistency drill: origin account inscribes a malformed
  set (conflicting totals) → fetch/resume reject the bad chunks.
- Standard cycles (XRPL + Xahau) still MATCH under the new code.

## Out of scope
- Xahau mainnet fee probe (separately authorized work).
- Mike's production key ceremony (release-time human step, on his
  device, with the shipped page).
- Any mainnet transaction. Real home lock stays testnet.
- Re-audit submission is a separate step after this build.

## Implementation record (2026-12-21)

All items implemented; commits on main, in order: H-01.1
cumulative ledger → H-04 journal → fail-closed RPC → XMDL/2
consistency → trust-anchor package (page, ceremony, revisions,
per-plan mainnet signatures) → docs/version → receipts.

**Tests: 79/79 green** (`python -m unittest discover -s tests`) —
the 53 v0.2.1 tests (updated where behavior changed) plus 26 new
decisive tests covering SOL's seven re-audit scenarios, the trust
anchor (wrong-fingerprint install, key-swap anchor refusal,
replay-after-relock, revocation, clamp-to-last-authorized,
expiry, mainnet plan-signature gate) and page↔executor Ed25519
interop vectors extracted from the shipped page and run under
node (keypair derivation, canonical JSON byte-equality, policy +
plan-hash signatures both directions, SHA-256/512 vectors,
tamper rejection).

**Live re-proof (testnets only; receipts in `results-v0.2.2/`):**

- *Resume near ceiling:* 228 drops of historical spend burned on
  a plan's model_id (validated hash-corrupt chunk) + a stuck
  journal entry at 12 drops against a 240-drop worst case → the
  fee-bump to 24 **halted before signature, zero submissions**
  (history size unchanged, entry left outstanding). After the
  stuck sequence was consumed, a corrected plan (band max 96)
  completed the same file at **288 drops actual** (228 historical
  + 5×12); the wallet-wide gate resolved the stuck entry as
  `sequence_consumed`; fetch **MATCH**.
- *Policy drill v2* (isolated test home, page-generated throwaway
  key, fingerprint `4a4b ebc8 … fcad 1eb4`): wrong-fingerprint
  install refused; correct install OK; signed policy revision 1
  installed from a page signature and a 3-chunk inscription ran
  under it (fetch MATCH); tampered signed policy refused
  (signature invalid); go-live revision 2 installed → relock →
  **replay of revision 2 refused (REVOKED)**; signed revocation
  revision 3 installed; crafted mainnet plan: approval without a
  signature refused, with a page-made plan-hash signature
  recorded, run printed the fingerprint verification banner and
  then the test-mode mainnet refusal. No mainnet transaction of
  any kind; the real home's lock stayed `testnet` throughout.
- *XMDL/2 consistency:* after a clean 4-chunk inscription, the
  origin account itself submitted a conflicting-total chunk
  (declared 9 vs actual 4) and a manifest under a foreign model_id
  — the collector logged the total conflict and rejected the
  manifest (content hash does not derive the header model_id);
  the genuine inscription still fetches **MATCH** and the
  mismatched model_id fetches nothing.
- *Standard cycles:* XRPL 60,000 B / 64 chunks / 768 drops and
  Xahau 20,000 B / 22 chunks / 78,518 drops, both fetch **MATCH**.
  Journal local-hash check: **86/86** locally computed tx hashes
  equal the nodes' response hashes across both networks —
  journal-before-submit's hash recipe is exact.
- One drill incident, recorded honestly: the first funding
  payment to the isolated drill wallet (200 XRP) exceeded the
  source wallet's balance and validated as
  `tecUNFUNDED_PAYMENT` (fee charged, nothing moved); resent at
  50 XRP, `tesSUCCESS`.
