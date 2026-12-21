# xrpl-inscribe

**Put a file on the ledger. Get it back from the ledger. Prove it's the same file.**

A small open-weight model — or any file — is sliced into ~1 KB chunks.
Each chunk rides in the memo of one transaction from a single account.
Later, anyone can scan that account's transaction history, sort the
chunks, verify every hash, and rebuild the original file byte for byte.

Proven end-to-end on testnet (2026-12-21): a 219,522-byte model went up
in 232 transactions and came back **byte-identical**, then loaded and ran.

| | Measured |
|---|---|
| Usable payload per tx | 954 bytes (1,015 raw memo − 61-byte header) |
| Cost per MiB (XRPL) | 1,100 txs · **0.011 XRP** at base fee |
| Submit rate | 1.59 tx/s sequential · 4.79 tx/s parallel |
| Networks | XRPL testnet · Xahau testnet (same memo ceiling) |
| Mainnet | Locked by default; typed `go live` ceremony unlocks the network, per-plan approval still gates every run — see SECURITY.md |

## Quick start

```bash
pip install xrpl-py
python3 src/xrpl_inscribe.py estimate model.npz     # what will this cost?
python3 src/xrpl_inscribe.py chunk model.npz chunks/  # slice it locally
python3 src/xrpl_inscribe.py inscribe model.npz --wallet wallet_testnet.json
python3 src/xrpl_inscribe.py fetch rACCOUNT… rebuilt.npz
python3 src/xrpl_inscribe.py verify model.npz rebuilt.npz   # MATCH
```

## The one caveat to understand before you use it

Inscriptions live in **transaction history, not ledger state**. The
file is on the ledger forever, but only full-history nodes (or
indexers) can hand the old transactions back. Reassemble against a
full-history endpoint, and publish the manifest hash off-ledger as a
trust anchor. Details in [docs/PROCESS.md](docs/PROCESS.md).

## Docs

- [SKILL.md](SKILL.md) — the companion-skill contract (it deliberately
  does *not* use the XRPL Muse skill's signer — read why there)
- [SPEC.md](SPEC.md) — the XMDL/1 chunk format
- [docs/PROCESS.md](docs/PROCESS.md) — the full process, with measurements
- [docs/XAHAU.md](docs/XAHAU.md) — Xahau results + the PWALoader alternative
- [SECURITY.md](SECURITY.md) — wallet rules, testnet lock, threat notes

## Status

v0.2.0 — autopilot built and testnet-proven (per-plan approval,
dedicated wallet, caps, go-live lock, resume-by-scan, optional
encryption; receipts in `results-v0.2/`). Companion to the
[XRPL Muse skill](https://github.com/terramike/xrpl-muse-skill);
each skill works without the other. The HOL Guard maintainer profile
for the core skill is at https://hol.org/guard/extensions/command.xrpl-muse-skill
— a maintainer profile, not a security certification or endorsement.
