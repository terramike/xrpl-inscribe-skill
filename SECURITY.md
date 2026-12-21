# Security

## The network lock (v0.2)

The legacy v0.1 CLI (`src/xrpl_inscribe.py inscribe`) still refuses
mainnet outright. The v0.2 autopilot programs use the ruled design
(AUTOPILOT-SPEC §5): the network lock in `~/.inscribe/policy.json`
starts at `testnet`, and mainnet planning/running is refused while
locked. The only way to flip it is `inscribe-run live` — which prints
exactly what changes and requires typing `go live` — and
`inscribe-run read-only` relocks instantly. No flag, env var, or
config edit is offered as a bypass by the tooling, and **going live
unlocks the network only**: every mainnet inscription still needs its
own per-plan approval and must fit the policy caps. Xahau-mainnet
planning additionally refuses outright in v0.2 (its live fee-threshold
probe from spec §6 is unimplemented — no guessing).

## Wallet rules

- **Dedicated wallets only.** An inscription wallet is single-purpose:
  it inscribes and holds nothing of value. Testnet funds are free;
  treat the wallet as disposable.
- Wallet files are JSON with a seed, must be mode **0600** (the CLI
  refuses otherwise), and are git-ignored by default.
- **Seeds are displayed exactly once** — at `inscribe-run
  wallet-create`, for the operator's own backup — and never again:
  not logged (the audit log carries hashes/totals only), not
  committed, not pasted into chat, not present in any report. Only
  addresses and transaction hashes appear in reports.
- One wallet per file/account keeps histories clean: a busy account
  buries chunks under unrelated transactions and slows reassembly.

## What inscription does and does not protect

- **Integrity: strong.** Every chunk carries its own SHA-256 and the
  manifest carries the whole file's; reassembly fails loudly on any
  corruption or missing chunk.
- **Confidentiality: none.** Memos are public. Anything inscribed is
  world-readable forever. Encrypt before inscribing if the content is
  private — and understand that ciphertext on a public ledger is a
  permanent bet on that encryption.
- **Availability: node-dependent.** Data lives in transaction history.
  Full-history nodes serve it; limited-history nodes return
  `lgrNotFound` for old ledgers. This is a retrieval caveat, not data
  loss — but plan retrieval accordingly.
- **Cost honesty:** fee figures are measured on testnet (XRPL: flat
  10 drops/tx across 557 txs; Xahau testnet public node: 5,000-drop
  median). Mainnet fees under load are *not* measured and are never
  quoted from testnet numbers without that caveat attached.

## Relationship to the core XRPL Muse skill

This companion never calls the core skill's signer, and the core's
policy (which rejects memos by design) is untouched. No core files are
modified by anything in this repo, so the core's HOL Guard parity is
unaffected.
