# xrpl-inscribe

**Put a file on the ledger. Get it back from the ledger. Prove it's the same file.**

xrpl-inscribe slices a file into ~1 KB chunks; each chunk rides in
the memo of one transaction from a single account. Later, anyone
can scan that account's transaction history, sort the chunks,
verify every hash, and rebuild the original file byte for byte.

Current release: **v0.2.2-simple** (2026-12-21) — the Simple
Edition, under a cooperative security model stated plainly in
[Security Model](Security-Model). Its first mainnet act was to
inscribe itself: the skill file (9 chunks) and the full release
bundle (115 chunks) are on XRPL mainnet, fetched back
byte-identical, for 1,488 drops total. Receipts live in the repo
under `results-release/SUMMARY.json`.

## Start here

- [Getting Started](Getting-Started) — install, and the
  plan → approve → run walkthrough
- [XMDL Format](XMDL-Format) — the chunk format, byte by byte
- [Blog Kit](Blog-Kit) — an account whose inscriptions are dated
  markdown files is a blog
- [Security Model](Security-Model) — what the guardrails are and
  are not; the audit record
- [FAQ](FAQ) — cost, speed, history vs state, Xahau status

## Key facts

| | Measured |
|---|---|
| Usable payload per tx | 954 bytes (1,015 raw memo − 61-byte header) |
| Cost per MiB (XRPL) | 1,100 txs · 0.011 XRP at base fee |
| Networks | XRPL testnet + mainnet · Xahau: the separate [xahau-inscribe](https://github.com/terramike/xahau-inscribe-skill) edition, live on both Xahau networks |
| Round-trip proof | 219,522-byte model, 232 txs, rebuilt byte-identical from history alone |

## The one caveat

Inscriptions live in **transaction history, not ledger state**.
Only full-history nodes (or indexers) can hand the old
transactions back. Reassemble against a full-history endpoint,
and publish the manifest hash off-ledger as a trust anchor.
What permanent history costs the people who keep it — and the
rules this tool follows because of it — is in the
[FAQ](FAQ) ("Doesn't this spam the ledger?") and the README's
Ledger citizenship section.

## Links

- Repo: https://github.com/terramike/xrpl-inscribe-skill
- The inscription account (everything it has done is public):
  https://xrpscan.com/account/rMRAQq9hF5SizzQnTgf1TGHtCeppcZTX6i
- Genesis Reconstruction Card NFT:
  https://xrpscan.com/nft/00080000E019EB2D35919B66D8D3F17604D5677DD65169243781365506817095
- Companion core skill: https://github.com/terramike/xrpl-muse-skill
- Sibling edition: [xahau-inscribe](https://github.com/terramike/xahau-inscribe-skill)
  — the Xahau edition: same XMDL format, size-aware fees, its
  own Genesis card (a URIToken — XLS-20 is amendment-disabled
  on Xahau)
