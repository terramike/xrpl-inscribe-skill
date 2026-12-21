# Simple Edition — what this release is

This is the **simple edition** of xrpl-inscribe (Mike's ruling,
2026-12-21, recorded in `docs/INTERVIEW.md`): a tool that simply
and easily inscribes files to XRPL / Xahau under a per-plan
approval from its human.

**Lineage:** v0.2.1 + exactly two correctness fixes lifted from
the hardened build — H-01.1 (single cumulative expenditure
ledger: the executor can never overspend an approved plan,
including across resumes) and H-04 (journal-before-submit with
wallet-wide reconciliation: plain reliability). Nothing else from
the hardened line is in this edition.

**Security model, stated plainly:** cooperative. The agent is
trusted; the guardrails (per-plan approval, fee band, policy caps,
network lock) keep it honest and bounded, they are not a vault
against the agent itself. The real blast-radius control is the
dedicated inscription wallet holding a small float — fund it for
the job, top up per plan. The signed-policy machinery exists in
this codebase (v0.2.1) as an available layer; the hardened
edition — human-held policy key with paper fingerprint anchor,
per-plan mainnet signatures, offline signing page — is parked
intact on the `hardened-v0.2.2` branch for if it's ever wanted.

**Audits:** SOL's audits of v0.2.0 and v0.2.1 are filed in
`docs/audits/`. Their HOLDs stand on the record for the hardened
claims; this edition publishes under the model stated above.
Encryption (`--encrypt`) remains available as an optional flag;
it is not this tool's headline and memos are public by default —
never inscribe secrets in plaintext.
