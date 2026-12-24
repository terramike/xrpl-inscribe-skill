# Ledger Save Vault — terramike.com/snes — SPEC v0.1 (2026-12-23)

Status: **spec only — nothing built.** Mike's ruling 2026-12-23: the
save page is **public, bring-your-own-wallet, from day one** (chosen
over a Mike-only v1). The build itself runs in the terramike.com site
lane; this spec is the contract it builds to.

## 1. What it is

One page where anyone can:

1. Load their own SNES ROM from their own device (the file never
   leaves the browser — nothing is uploaded, hosted, or distributed).
2. Play it in the page (Snes9x core via EmulatorJS, WebAssembly).
3. Seal a game save — the battery SRAM, or a save state — onto
   **their own XRPL account** as a standard XMDL inscription, signed
   in Xaman, paid from their own wallet.
4. Load that save back later, from any machine, by reconnecting the
   wallet or pasting the inscription ID — reconstructed from ledger
   history and hash-verified in the page before the emulator sees it.

The save uses the exact XMDL format this repo already ships, so the
existing tools (`fetch`, `verify`, any agent with the feed) can
rebuild a page-made save without the page.

## 2. Non-goals and hard lines

- **No ROMs on the server, ever.** Bring-your-own is both the legal
  line and the technical fact: the ROM is read locally by the
  emulator and never transmitted.
- **No custody.** The page never sees a seed or key. Signing happens
  inside Xaman. terramike.com stores no visitor saves server-side;
  the only storage is the ledger itself and the visitor's browser
  (their save shelf, §6).
- **ZSNES cannot be hosted.** It is a Windows binary; no browser runs
  it. The page's engine is Snes9x/WASM — same games, same battery
  saves. Format note: `.srm` SRAM is interchangeable between ZSNES
  and Snes9x; ZSNES save *states* (`.zst`) are **not** compatible
  with Snes9x states and cannot be sealed through the page (they can
  still be inscribed as opaque files by the CLI tools).
- **Public means public.** A sealed save sits in the sealing
  account's public transaction history; anyone can fetch it. The
  page says so in plain words before the first signature. Encryption
  is a v2 item (§9), not a v1 promise.

## 3. The signing math (why this is shippable)

Chunk submissions are grouped into XRPL **Batch** transactions
(XLS-56 / BatchV1_1, live on mainnet since 2026-10-09): one Batch
carries **2–8 inner transactions** under **one signature**, the
outer transaction pays the fee, inner transactions are unsigned
with zero fee, mode `ALLORNOTHING`.

- Grouping rule: batches of 2–8 chunks; never a batch of 1. If the
  chunk count leaves a remainder of 1, rebalance the last two
  groups (e.g. 9 chunks = 5 + 4, not 8 + 1); a save of exactly 1
  chunk goes as a plain AccountSet.
- **SRAM save, 8 KB → 10 chunks → 2 batches → 2 Xaman signatures.**
- Save state, ~120 KB compressed → ~127 chunks → 16 batches → 16
  signatures. Allowed, but the page shows the signature count up
  front and recommends SRAM as the canonical seal.
- Fees: the outer Batch pays ≈ (inner count × base fee) + a small
  surcharge (observed on mainnet 2026-12-23: 80 drops for a 6-tx
  batch). Before the first signature the page quotes the whole
  seal: chunk count, batch count, signature count, and a worst-case
  fee — the plan ethos from the CLI, in page form. If live fees
  would exceed the quote, the page stops and re-quotes; it never
  silently spends past what the user saw.

## 4. Format

Unchanged XMDL (61-byte header, manifest in chunk 0, ≤954 B data
per chunk). The manifest JSON gains optional fields — all ignored
by readers that don't know them, so existing tools stay compatible:

```json
{
  "kind": "game-save",
  "game": "CHRONO TRIGGER",
  "save_type": "sram | state",
  "core": "snes9x",
  "filename": "saves/chrono-trigger.srm"
}
```

`game` is read from the ROM's internal SNES header
(0x7FC0 / 0xFFC0) in the browser. `filename` follows the existing
manifest convention. The inscription ID is computed exactly as in
the CLI: `sha256(file) : sha256(manifest chunk)`.

## 5. Page flow

1. **Insert cartridge** — drag/drop or pick a ROM. Emulator starts.
   (Optional: paste an account address or inscription ID first to
   pull an existing save for this game — §6.)
2. **Play.** Standard EmulatorJS controls; SRAM and states live in
   the emulator as usual.
3. **Seal save** — choose SRAM or state. The page chunks the bytes
   in-browser (JS chunker, §7), builds the batches, and shows the
   quote card (§3): game, save type, size, chunks, batches,
   signatures, worst-case fee, and the public-forever notice.
4. **Sign in Xaman** — one payload per batch (QR on desktop,
   deeplink on mobile). The page watches each payload's status and
   walks the user through the sequence; an abandoned batch leaves
   nothing half-written that matters (partial chunk sets simply
   never verify — resume re-scans the account and skips chunks
   already on-ledger, same as the CLI).
5. **Verify-back** — the page immediately re-fetches the chunks
   from a full-history node, reassembles, and checks the SHA-256
   against the manifest. Only a match shows the success seal.
6. **Cartridge issued** — success screen shows the inscription ID
   and a deep link: `terramike.com/load#<inscription_id>` (the
   loader Mike specced 2026-12-23: paste-a-hash, watch-it-rebuild).
   The save joins the local shelf (§6).

## 6. Loading saves back

- **Shelf:** the browser keeps a local list (localStorage) of the
  user's seals — game, date, account, inscription ID. No server
  account, nothing to leak.
- **Scan an account:** reconnect Xaman (account known) or paste any
  address → the page lists that account's save inscriptions (game,
  save type, date, size, verified badge) using the same server-side
  full-history scanner as `/load`. Anyone's shelf can be browsed
  by address; saves are public (§2).
- **Load into the game:** pick a save → reconstruct → hash-verify →
  inject into the running emulator (SRAM write + reset for battery
  saves; state load for states). A save that fails verification is
  refused, with the reason shown — the reader rule from the blog
  kit applies verbatim: *display only what verifies.*

## 7. Components

| Piece | Notes |
|---|---|
| Emulator | EmulatorJS + Snes9x core, self-hosted assets (no CDN dependency at runtime). |
| JS XMDL chunker | Byte-compatible port of `src/inscribe_core.py` chunking. Conformance gate: chunk the repo's test files in JS and in Python, outputs must be byte-identical before launch. |
| Batch builder | Constructs Batch outer + inner AccountSet txs (tfInnerBatchTxn, zero-fee inners), grouping per §3. |
| Xaman integration | Payload create/status via two thin Worker endpoints; the Xaman API key/secret live only as Worker secrets (same keep-bindings discipline as the site's other secrets). Payload per batch; status polled until signed/rejected/expired. |
| Account scanner | Shared with `/load` — server-side (Worker) full-history scan, returns verified manifests + chunks. Browser-direct node calls are the fallback, never the only path. |
| Verifier | In-page reassembly + SHA-256 (WebCrypto), used on both seal (verify-back) and load paths. |

No database. No server-side save storage. The Worker's only jobs
are Xaman proxying and ledger scanning.

## 8. Guardrails

- **Per-seal cap: 256 KB** on the page (covers every SRAM and
  typical states). Larger files are directed to the CLI tools or a
  hash-seal; the page does not offer them.
- **Pacing:** batches are submitted sequentially as the user signs;
  the page never parallel-blasts payloads. Human signing speed is
  the rate limit, and that's fine.
- **XRPL mainnet only at launch.** Xahau is a later slot: its
  per-byte fee (≈3.7 drops/byte measured 2026-12-21) makes a
  120 KB state ≈ 0.44 XAH — reasonable, but the Xaman/Batch flow
  ships on XRPL first.
- **Testnet rehearsal before mainnet:** the full flow runs against
  XRPL testnet with a throwaway account in staging; the page goes
  mainnet only after a testnet seal verifies back byte-identical.
- **Copy rules:** no claim that saves are private, backed up by
  terramike, or recoverable if the user loses their wallet. The
  ledger is the backup; the wallet is the key.

## 9. v2 shelf (recorded, not promised)

- `--encrypt` parity: password-sealed saves (client-side AES-GCM,
  the CLI's envelope as the reference).
- Xahau network slot.
- Crossmark / GemWallet signing as alternatives to Xaman.
- Hash-seal mode for oversized states (hash on-ledger, bytes on
  IPFS) — the citizenship pattern from the README.

## 10. Open decisions (Mike's, with Alfred's leans)

1. **Route:** **RULED by Mike 2026-12-23: `/snes`.** (Closed.)
2. **v1 scope:** SRAM + states (lean, with the signature-count
  warning doing the honest work) vs SRAM-only at launch.
3. **Signing:** Xaman only at launch (lean) vs adding a browser
   extension wallet.
4. **Discovery:** no public wall of strangers' saves in v1 (lean) —
   shelves are per-browser, browsing is by address.

## 11. Founding test case

Mike's Chrono Trigger battery save — `chronotrigger.srm`, 8,192 B,
sha256 `7d2c7ac4888bfd75cd5f56e8d61f69595121183afc81556c876732fd3782c62f`
— is save #1: either through this page once built (his wallet, his
signature, the full public flow), or through the existing agent
flow on his word before then. The ROM itself is never inscribed
(copyright + the ledger-citizenship rules in this repo's README);
bring-your-own is the design, not a limitation.

## 12. Build order (for the site lane)

1. JS chunker + conformance vs Python vectors.
2. Emulator page shell (BYO ROM, play, SRAM/state export hooks).
3. Batch builder + Xaman payload endpoints.
4. Scanner integration (shared with `/load`) + load-into-emulator.
5. Verify-back, success cartridge, local shelf.
6. Testnet dress rehearsal → mainnet.
