# Security

## The trust boundary (v0.2.2): the human is the trust anchor

The SOL audit of v0.2.0 found (H-03) that the network lock and caps
lived in a plain file the agent itself could edit; v0.2.1 added a
signed policy under a human-held key. The v0.2.1 re-audit then
found the anchor itself was movable: the executor generated the
key (a key born on the agent's machine can be born substituted),
the installed public key could be swapped silently, and a signed
policy could be replayed after a relock. v0.2.2 closes the anchor:

- **The policy key is born on Mike's device, never here.** The
  executor's keygen is *removed*. Keypairs are generated with the
  self-contained offline page `tools/policy_key_page.html` (pure-JS
  Ed25519, no WebCrypto, no external loads — it runs air-gapped);
  the page shows the private key exactly once, for Mike's password
  manager + paper backup. The page also signs policy documents,
  revocations, and plan hashes.
- **Fingerprint ceremony.** A key's fingerprint — SHA-256 of the
  public key as 8 groups of 4 hex chars, computed identically by
  the page and the executor — is the human check. Installing a
  public key (`policy-key-install`) displays the fingerprint and
  requires it to be confirmed against the paper backup; a mismatch
  refuses the install. The executor displays the fingerprint again
  in the run banner of every mainnet plan.
- **Hash-chained audit log.** Every audit record carries the
  previous record's hash. `load_policy_key` anchors the installed
  key to the fingerprint recorded at its install ceremony — a
  silent key-file swap is refused.
- **Signed policy, revisioned.** `~/.inscribe/policy.json` is an
  envelope `{policy, signature, key_id}`; the policy document
  carries a **revision counter** and `issued_at` (both covered by
  the signature) and may carry `expires_at`. The executor verifies
  the signature on load and before every batch; an altered policy
  with an old signature is **refused outright**. Install rules:
  a revoked or stale revision is refused, a different document at
  an already-used revision is refused, an expired document is
  refused. `read-only` (relock) **revokes every installed
  revision**, so the old signed mainnet policy cannot be replayed
  back in afterwards; a signed **revocation** document
  (`policy-revoke-propose`) does the same job through the signing
  path. An *unsigned* policy can never authorize mainnet, and
  under an installed key its caps are clamped to the **last
  authorized** caps (built-in defaults if none) — unsigned edits
  can only tighten, never loosen past what Mike last signed.
  The agent may *propose* (`policy-propose`); a proposal has no
  effect until Mike signs it and it is installed
  (`policy-install --signature …`).
- **Per-plan mainnet signatures.** Going live unlocks the network
  only. Every *mainnet plan* additionally requires Mike's policy-
  key signature over the plan hash itself
  (`inscribe-approve --signature …`, signed on the page); the
  executor re-verifies it at run time and prints the key
  fingerprint before any network gate. There is no standing
  mainnet approval window. Testnet plans keep the recorded chat
  approval.
- **State-directory override.** `INSCRIBE_HOME` is honored only with
  `INSCRIBE_TEST_MODE=1` (isolated test environments), and test mode
  **hard-refuses all mainnet networks and non-test policy keys** —
  even under a validly signed mainnet lock.
- **Residual (stated plainly):** revision tracking lives in local
  state (`policy_state.json`, the audit log). An attacker who can
  roll back *all* local state — policy, state file, audit log and
  journal together — to a pre-revocation snapshot defeats it. The
  anchor that survives that is the human one: the fingerprint on
  paper, checked at the ceremony and in every mainnet run banner.
- Mike's production key ceremony is a human step at release time;
  the v0.2.2 drills proved the full mechanism with page-generated
  throwaway test keys in an isolated home. **No production policy
  key exists**, so the production install currently runs in legacy
  unsigned mode, in which mainnet cannot be authorized at all.

Per-plan approval for testnet remains the cooperative assertion
model (audit §5c): `inscribe-approve` records the hash the human
approved; the human's word in chat is the approval. The policy key
is the technically enforced boundary; plan approval is the human
one.

## Fees: the band is the approval

Plans state a per-tx fee **band** (base + max) and a **worst-case
total**; approving the plan hash approves that worst case. The
executor asserts *before every signature* that the fee is within
its band max and that actual spent + in-flight + this fee ≤ the
worst-case total (audit H-01). Escalation inside the band — on
`telINSUF_FEE_P`, or by fee-bump replacement when rippled queues an
under-priced transaction — never exceeds the band; needing more
halts the run for a fresh plan. Fees are reconciled per transaction
by hash, and resume accounting uses **actual** validated fees
(including failed and duplicate transactions).

Two v0.2.2 strengthenings (re-audit H-01.1 / H-04):

- **One cumulative expenditure ledger.** A single figure —
  validated spend plus fees obligated by unresolved submissions —
  is established from a history scan *before* any signature in a
  run (including resumes and fee-bump reconciliations) and updated
  atomically at every reconciliation, so a fee increase can never
  be signed against a counter that forgot historical spend.
- **Journal-before-submit.** Every submission is written to a
  wallet-wide journal (`runs/journal-<network>.json`) — with its
  locally computed transaction hash — *before* it leaves the
  machine. A crash between network acceptance and the response
  leaves a record the next run must resolve (by hash, by sequence
  scan, or by coverage-proven expiry — a failed lookup is never
  expiry) before it signs anything, and no plan opens while
  another plan's entry is unresolved.

## Provenance

Resume and fetch accept a chunk only from a transaction that
originates from the inscription account, is an AccountSet, is
validated, and succeeded — and resume additionally requires the
chunk bytes to equal the approved plan's payload for that index
(audit H-02). A forged memo on an incoming payment from a foreign
account is invisible to both (proven live, drill D). Fetch requires
a trusted inscription identifier; an account scan alone never
identifies an inscription.

## Wallet rules

- **Dedicated, per-network wallets.** One seed per network
  (`wallet-xrpl-testnet.json`, `wallet-xahau-testnet.json`, …) —
  separate testnet/mainnet seeds close the cross-network replay
  exposure the audit flagged. An inscription wallet is
  single-purpose: it inscribes and holds nothing of value.
- Wallet files are JSON with a seed, must be mode **0600** (the
  tooling refuses otherwise), and are git-ignored by default.
- **Seeds are displayed exactly once** — at `wallet-create`, for the
  operator's own backup — and never again: not logged (the audit log
  carries hashes/totals only), not committed, not pasted into chat,
  not present in any report. Only addresses and transaction hashes
  appear in reports.
- **Purity is enforced:** before a run, the executor scans the
  wallet's trustlines (paginated, fail-closed on RPC error) and NFT
  holdings. Any nonzero IOU balance or held NFT refuses a mainnet
  run and is reported on testnet runs.

## What inscription does and does not protect

- **Integrity: strong.** Every chunk carries its own SHA-256 and the
  manifest carries the whole file's; XMDL/2 additionally binds the
  canonical manifest hash into the inscription identity. Reassembly
  fails loudly on any corruption or missing chunk.
- **Confidentiality: none by default.** Memos are public. Anything
  inscribed is world-readable forever.
- **Encryption (`--encrypt`) hides content, not existence or
  identity.** Even with `--encrypt`, the public manifest permanently
  reveals the **filename, the approximate file size, and the
  plaintext SHA-256** — which identifies known or guessable files
  without decrypting anything. Ciphertext on a public ledger is
  also a permanent bet on that encryption. Inscribe accordingly.
- **Availability: node-dependent.** Data lives in transaction
  history. Full-history nodes serve it; limited-history nodes return
  `lgrNotFound` for old ledgers. Resume refuses to trust a scan when
  the node's `complete_ledgers` cannot cover the inscription
  window. This is a retrieval caveat, not data loss — but plan
  retrieval accordingly.
- **Cost honesty:** fee figures are measured on testnet (XRPL: flat
  10–12 drops/tx across 700+ txs; Xahau testnet public node: the
  clearing fee scales with memo size, bisected live). Xahau
  **mainnet** fee behavior is unverified — xahau-mainnet planning
  and execution refuse outright until the live fee-threshold probe
  exists and is separately authorized. Mainnet fees under load are
  never quoted from testnet numbers without that caveat attached.

## Relationship to the core XRPL Muse skill

This companion never calls the core skill's signer, and the core's
policy (which rejects memos by design) is untouched. No core files are
modified by anything in this repo, so the core's HOL Guard parity is
unaffected.
