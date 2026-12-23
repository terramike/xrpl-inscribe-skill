# Security

## The shipped model (Simple Edition, 0.2.2-simple)

Stated plainly, per `docs/SIMPLE-EDITION.md`: the security model
is **cooperative**. The agent is trusted; the guardrails (per-plan
approval, fee band, policy caps, network lock) keep it honest and
bounded — they are not a vault against the agent itself. The real
blast-radius control is the dedicated inscription wallet holding a
small float: fund it for the job, top up per plan.

The signed-policy machinery below (built in v0.2.1) exists in this
codebase as an available layer, and it was the mechanism used for
the release-day mainnet go-live. The full hardened edition —
paper fingerprint anchor, per-plan mainnet signatures, offline
signing page — is parked intact on the `hardened-v0.2.2` branch.

## The signed-policy layer (v0.2.1): human-held key

The SOL audit of v0.2.0 found (H-03) that the network lock and caps
lived in a plain file the agent itself could edit. v0.2.1 fixes the
boundary:

- **Policy key.** An Ed25519 keypair is generated once
  (`inscribe-run policy-keygen`); the **public** key is installed in
  `~/.inscribe/policy_key.json`, and the **private key ends up only
  in Mike's hands** — for the production key (`mike-policy-1`) it
  was exported once into a 0600 backup file, Mike took it into his
  password manager, and every agent-side copy was then deleted and
  verified gone. He signs with the offline helper
  (`tools/policy_sign.py`). Whoever holds that key is the only
  party who can authorize policy changes or go-live.
- **Signed policy.** `~/.inscribe/policy.json` is an envelope
  `{policy, signature, key_id}`. The executor verifies the signature
  on load and before every batch. An altered policy with an old
  signature is **refused outright**. An *unsigned* policy can never
  authorize mainnet, and when a policy key is installed its caps are
  clamped to the built-in defaults (unsigned can only tighten).
  The agent may *propose* policy changes (`policy-propose`); a
  proposal has no effect until Mike signs it and it is installed
  (`policy-install --signature …`).
- **Go-live.** `inscribe-run live` emits the authorization proposal
  (lock → mainnet); only Mike's signature installs it. Going live
  unlocks the network only: every mainnet inscription still needs
  its own per-plan approval and must fit the signed caps.
  `inscribe-run read-only` relocks to testnet instantly (the safe
  direction needs no signature — an unsigned testnet policy can
  never authorize anything).
- **State-directory override.** `INSCRIBE_HOME` is honored only with
  `INSCRIBE_TEST_MODE=1` (isolated test environments), and test mode
  **hard-refuses all mainnet networks and non-test policy keys** —
  even under a validly signed mainnet lock.
- The production key ceremony happened on release day
  (2026-12-21): the go-live was installed as a policy **signed by
  Mike's key `mike-policy-1`**, the private key is held by Mike
  only, and every agent-side copy was deleted and verified gone
  after install (receipt: `results-release/SUMMARY.json`). Under
  that signed policy the two release inscriptions ran on mainnet,
  each under its own per-plan approval.

Per-plan approval remains the cooperative assertion model (audit
§5c): `inscribe-approve` records the hash the human approved; the
human's word in chat is the approval. The policy key is the
technically enforced boundary; plan approval is the human one.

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
  run and is reported on testnet runs. One named exception (Mike's
  ruling, 2026-12-23): NFTs listed in the **signed** policy's
  `expected_holdings` — the Genesis Reconstruction Card the wallet
  itself issued as its archive receipt — are expected holdings and
  do not refuse a run. The list can only enter the policy under
  Mike's policy-key signature (unsigned policies have it stripped
  by the caps clamp), and any NFT not named still refuses.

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
