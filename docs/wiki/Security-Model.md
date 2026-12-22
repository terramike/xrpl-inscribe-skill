# Security Model

## The Simple Edition model, stated plainly

The shipped release (v0.2.2-simple) runs a **cooperative**
security model. The agent is trusted; the guardrails keep it
honest and bounded — they are not a vault against the agent
itself.

The guardrails:

- **Per-plan approval.** Every inscription is a plan binding the
  file hash, chunk payloads, fee band, network, and wallet. A
  human approves the plan's hash once; the executor runs inside
  those bounds or halts.
- **Fee band.** A plan states a per-tx max and a worst-case total;
  approval binds the worst case. Budget is enforced *before* every
  signature, with a single cumulative expenditure ledger — an
  approved plan cannot be overspent, including across resumes.
- **Network lock.** Mainnet is locked by default; going live is a
  separate, explicit step and never itself a spend.
- **Dedicated wallet, small float.** The real blast-radius
  control. The inscription wallet is single-purpose, holds
  inscription funds only, and is funded per job (the release
  wallet ran on 2.22 XRP). Whatever an agent could possibly lose
  is whatever sits in that wallet.

## The audit record — read this before trusting the tool

An external auditor (SOL) reviewed v0.2.0 and v0.2.1 and returned
**HOLD** both times for the hardened claims. Those audits are
filed verbatim in the repo under `docs/audits/`, and their HOLDs
**stand on the record**. The Simple Edition does not claim to
have cleared them; it publishes under the cooperative model above
because the maintainer ruled that model sufficient for a tool
whose real control is a small-float dedicated wallet. SOL
advises; the maintainer decides; the record shows both.

What the fix rounds *did* close, and what shipped:

- Fee escalation beyond an approved plan — closed by the fee-band
  architecture (accepted by the re-audit).
- Foreign-account chunk poisoning — closed: resume/fetch accept
  only the origin account's own validated chunks, bound to the
  approved payloads (cleared by the re-audit).
- Overspend across resume — closed by the cumulative expenditure
  ledger (H-01.1 fix, in this edition).
- Crash-window double-submits — closed by journal-before-submit
  with wallet-wide reconciliation (H-04 fix, in this edition).
- Encryption weaknesses — cleared with minor corrections.

## The hardened edition (parked)

A hardened build exists, intact, on the repo's
`hardened-v0.2.2` branch: a human-held policy key with a paper
fingerprint trust anchor, per-plan mainnet signatures, signed
policy revisions with replay protection, and an offline signing
page. It was parked by the maintainer's ruling — the simple
edition is the release — not because it failed. If your threat
model includes a hostile local agent, that branch is where to
look, and its remaining audit items are the honest starting
point.

Note what *was* used from that line on release day: the mainnet
go-live was installed as a policy signed by the maintainer's
human-held key (`mike-policy-1`); the private key exists only in
the maintainer's custody, and every agent-side copy was deleted
and verified gone after install.

## Wallet rules (summary)

- One seed per network, in a 0600 file; separate testnet/mainnet
  seeds.
- Seeds are displayed exactly once, at creation, for the
  operator's backup — never logged, never committed, never in a
  report.
- Wallet purity is checked before runs: an inscription wallet
  that holds IOUs or NFTs refuses mainnet runs.
- Never point this tool at a wallet that matters.

## What inscription does and does not protect

- **Integrity: strong.** Per-chunk SHA-256 in every header, the
  whole-file hash in the manifest, and (XMDL/2) the manifest hash
  bound into the inscription identity. Reassembly fails loudly on
  any corruption or missing chunk.
- **Confidentiality: none by default.** Memos are public;
  anything inscribed is world-readable forever. `--encrypt` hides
  content, not existence or identity — the manifest still reveals
  filename, approximate size, and the plaintext SHA-256.
- **Availability: node-dependent.** Data lives in transaction
  history; full-history nodes serve it, limited-history nodes
  cannot. A retrieval caveat, not data loss — plan accordingly.

Full text: `SECURITY.md` in the repo.
