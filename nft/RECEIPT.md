# Genesis Reconstruction Card NFT — receipt (2026-12-21)

## Current (v2 card) — the single Genesis NFT

- **NFTokenID:** `00080000E019EB2D35919B66D8D3F17604D5677DD65169243781365506817095`
- **Issuer / holder:** `rMRAQq9hF5SizzQnTgf1TGHtCeppcZTX6i` (the inscription wallet)
- **Taxon:** 20261221 · transferable · mint tx `1F0627819AEB36BCBD421BDA82D7319D9730559AE64D52DAC983E72A5E009707`
- **Image:** `reconstruction-card-v2.png` — IPFS `bafkreicsrrzm7ypy4rdbrpytdj5knb6flbcbxgs263sl3va7jvxbddzony`
- **Metadata:** IPFS `bafkreig4cqf7rl4im47jt5qdunmhutantubugpnelnwjg46ukqjzwsf2n4` (the NFT URI)
- **QR (v2):** encodes ONE URL — the instructions file on IPFS
  (`bafkreieyh2otsred5hjobgxgqtmrfyewke3qxjv3cmy4b5yxhilnz6zuv4`,
  content = `qr-payload.txt`) via the public ipfs.io gateway.
  QR version 5 (v1 was 30); decode-verified before pinning.
  The full instructions also remain in the metadata description
  in plain text.

## v1 — burned

- NFTokenID `00080000E019EB2D35919B66D8D3F17604D5677DD65169241EFB674A06817094`,
  burn tx `CF1068C5A1A8B72D42F222056DFBD7FB29C411C11CD998189006DD1EA5230558`.
- Why: its QR carried the instructions as plain text (1,347 bytes,
  version 30). The code was valid — independently decode-verified —
  but phone camera apps refuse non-URL QR payloads ("no usable data
  found"), which defeats the card's purpose as a starting point for
  normies. Burned and replaced pre-announcement, on Mike's ruling.
- v1 image/metadata CIDs (still on IPFS, no longer referenced by any
  live NFT): image `bafkreidvvfc4sb6bscuqswael4rhtjejewuyirtswjvhhxuxonkcu6hu5i`,
  metadata `bafkreic7sc627qhp4j32nt3icaqkayry6zyjx2rxvqghdvyfoo5dpoi4om`.

## Field verification

- 2026-12-21: an independent agent (XRPL Grok) rebuilt and
  installed the tool starting from this NFT alone — zero GitHub
  calls, both files hash-matched, 62/62 tests passed on its
  machine. Full report:
  `docs/field-reports/2026-12-21-xrpl-grok-reconstruction.md`.
