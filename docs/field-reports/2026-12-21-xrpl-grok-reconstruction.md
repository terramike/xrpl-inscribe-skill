# Field Report #1 — Independent reconstruction from the Genesis NFT

**Date:** 2026-12-21
**Agent:** XRPL Grok (an independent agent operated by the maintainer's
team, given no assistance beyond the NFT itself)
**Task set by the maintainer:** install xrpl-inscribe starting from
the Genesis Reconstruction Card NFT — no GitHub.

## Result

**Success.** Rebuilt and installed `xrpl-inscribe` 0.2.2-simple
straight from the NFT with zero GitHub calls. Both inscribed files
came back complete and matched their manifest SHA-256 hashes, the
CLI installed with all **62 tests passing**, and the agent saved
xrpl-inscribe as a skill on its own machine.

## How the reconstruction went (agent's report)

1. Pulled the NFT from the XRPSCAN API
   (`ipfs://bafkreig4cqf7rl4im47jt5qdunmhutantubugpnelnwjg46ukqjzwsf2n4`,
   issuer/owner `rMRAQq9hF5SizzQnTgf1TGHtCeppcZTX6i`).
2. `ipfs.io` and `dweb.link` both returned HTTP 429, so it fetched
   the metadata JSON through Pinata's gateway and verified its
   SHA-256 against the CID digest.
3. Read the XMDL/2 instructions out of the metadata JSON, then
   pulled all 130 transactions for the account from
   `xrplcluster.com` via `account_tx`.
4. Filtered the 124 `AccountSet` transactions carrying `M1` memos,
   verified every chunk header hash, stripped the 61-byte headers,
   and joined the payloads into `SKILL.md` (7,240 bytes, sha256
   `1e71be14…7098`) and `xrpl-inscribe-0.2.2-simple.tar.gz`
   (108,140 bytes, sha256 `940040bb…4cf9`).
5. Unpacked the 111-file archive, installed the CLI in a venv
   (`xrpl-py`, `cryptography`), ran `estimate`, `verify`,
   `inscribe-run status`, and the 62-test suite (all passed; no
   wallets created, no transactions sent), and cross-checked by
   rebuilding both files again with the tool's own read-only
   `fetch`.

## Verification against the release record (Alfred, 2026-12-21)

Every reported figure matches the release receipts in
`results-release/SUMMARY.json` and the NFT receipt in
`nft/RECEIPT.md`: 130 account transactions · 124 inscription chunks
(9 + 115) · SKILL.md 7,240 B · bundle 108,140 B · both SHA-256
prefixes · 62/62 tests. This is the first reconstruction of the
tool performed end-to-end by an agent that started from the card
alone.

## Friction points (agent's report, kept verbatim in substance)

- `ipfs.io` and `dweb.link` are rate-limiting (HTTP 429), and the
  card image's QR code points to `ipfs.io` as well. Since the
  metadata already carries the full instructions, an agent just
  needs to fall back to another IPFS gateway like Pinata.
- The metadata `external_url` and description still point to
  GitHub, so an agent has to ignore those links to stay strictly
  on-ledger/IPFS.
- `MemoType` arrives hex-encoded (`4D31` for `M1`), `model_id` is
  the first 16 bytes of the file's SHA-256, and filenames come
  from the chunk-0 JSON manifests.
- A hand-rolled rebuild only needs plain JSON-RPC, while running
  the bundled `fetch` CLI needs `xrpl-py` installed.

## Maintainer's note

The NFT's metadata is immutable (the token was minted without the
mutable flag), so the QR's gateway cannot be patched in place. The
mitigations stand as designed: the full instructions live inside
the metadata itself, and any public IPFS gateway serves the file.
A future card edition could carry multiple gateway URLs; that is
a new mint, and it happens only on the maintainer's word.
