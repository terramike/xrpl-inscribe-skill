# xrpl-inscribe — companion skill

Cut a file into memo-sized chunks, inscribe them on an XRPL-family
ledger one transaction at a time, and reassemble the file from
transaction history alone — verified by hashes at every step.

**Version:** 0.1.0 · **Status:** testnet-proven, mainnet disabled
**Companion to:** XRPL Muse skill (core stays frozen — see below)

## What it does

- `estimate` — tx count, total fees, and submit time for a file, from
  measured constants. No network writes.
- `chunk` — slice a file into XMDL/1 chunk payloads + manifest, locally.
- `inscribe` — submit the chunks from a dedicated testnet wallet.
- `fetch` — scan an account's history and rebuild the file, verifying
  the per-chunk and whole-file SHA-256s.
- `verify` — compare two files by hash (e.g. original vs reassembled).

```bash
python3 src/xrpl_inscribe.py estimate model.npz
python3 src/xrpl_inscribe.py inscribe model.npz --wallet wallet_testnet.json
python3 src/xrpl_inscribe.py fetch rACCOUNT… rebuilt.npz --network xrpl-testnet
python3 src/xrpl_inscribe.py verify model.npz rebuilt.npz
```

Networks: `xrpl-testnet` (default), `xahau-testnet`. Mainnet names are
refused in v0.1 — see SECURITY.md.

## Why this is a companion, not a core feature

The XRPL Muse skill's signer enforces a *trading* policy: it rejects
memo-bearing transactions and transaction types outside its allowlist
by design, and signing never leaves that gate. Inscription is the
opposite shape — hundreds of memo transactions from a dedicated,
single-purpose wallet. Bolting it onto the core would break the core's
safety model, so it lives here as a separate skill, per the standing
rule that new features default to separate companions that share the
core's surface, not its signer.

The honest consequence, stated plainly: **this companion signs with its
own wallet file.** That is only acceptable because the wallet is
dedicated, testnet-funded in v0.1, and holds nothing else. Never point
it at a wallet that matters.

## Measured foundations (2026-12-21 spike)

- Memo ceiling 1,015 raw MemoData bytes (MemoType `M1`, no format) —
  binary-searched on XRPL testnet, confirmed identical on Xahau testnet.
- 954 data bytes per chunk after the 61-byte header.
- 1,100 txs / MiB; 0.011 XRP per MiB at the 10-drop base fee (XRPL);
  On Xahau testnet the clearing fee scales with memo size
  (3,511 drops at 1,015 B, bisected live) — ~3.9 XAH / MiB there.
- Round-trip proven: 219,522-byte model, 232 txs, rebuilt byte-identical
  from history alone, and the rebuilt model runs.

Full process and receipts: `docs/PROCESS.md`, format: `SPEC.md`,
Xahau notes: `docs/XAHAU.md`.

## HOL Guard

This companion adds **no** subcommands to the core XRPL Muse skill, so
the core's HOL Guard parity is untouched. If a future version adds any
core-skill surface, the parity check and companion HOL update ship the
same day, per the standing gate.

## Roadmap (unbuilt, in spitball order)

1. Trained-model demo (TinyStories-class, fp16) on testnet.
2. PWALoader transport evaluation on Xahau (state-based alternative).
3. Parallel submitter in the CLI (measured 4.79 tx/s vs 1.59 sequential).
4. Mainnet: a separate design conversation — fee discovery, dedicated
   wallet ceremony, and an explicit go — before any code unlock.
