# Getting Started

## Install

```bash
git clone https://github.com/terramike/xrpl-inscribe-skill
cd xrpl-inscribe-skill
pip install xrpl-py cryptography
```

No build step. The write path is three programs in `bin/` over a
shared core (`src/inscribe_core.py`); the read-only CLI is
`src/xrpl_inscribe.py`.

## The write path: plan → approve → run

There is deliberately **no direct-submit command**. Every
inscription is a plan that a human approves by hash before anything
is signed. (The v0.1 `inscribe` command bypassed this and was
removed as an entry point in v0.2.1 — it now refuses, with a
pointer to this flow.)

### 1. Create a wallet (once per network)

```bash
bin/inscribe-run wallet-create --network xrpl-testnet
```

Creates a dedicated, single-purpose inscription wallet
(`~/.inscribe/wallet-<network>.json`, mode 0600). **The seed is
shown exactly once** — back it up then. Use a separate wallet per
network; never point the tool at a wallet that holds anything else.
Fund it with a small float sized for the job — that float is the
blast-radius control.

### 2. Build a plan

```bash
bin/inscribe-plan model.npz --network xrpl-testnet
```

The plan binds the file's hash, the exact ordered chunk payloads,
a **fee band** (per-tx base + max, worst-case total), the network,
and the wallet. It prints in full with its canonical SHA-256
**plan hash**. Planning never touches the seed.

### 3. Approve the plan

```bash
bin/inscribe-approve <plan-hash>
```

Records the human's approval of that exact hash. Any deviation —
different file, more chunks, higher fee, different network or
wallet — is a different plan and needs a fresh approval.

### 4. Run

```bash
bin/inscribe-run run <plan-hash>
```

The executor signs and submits inside the approved bounds only:
budget is enforced *before* every signature, fees escalate only
within the band, and every transaction is reconciled by hash with
actual-fee accounting. Interrupted? Run the same command again —
**resume is by ledger scan**: only chunks missing from the
account's validated history are resubmitted, under the original
plan.

### Mainnet

Mainnet is behind a network lock. Going live is a separate,
explicit step (in the Simple Edition release it was installed as
a policy signed by the maintainer's human-held key), and it
unlocks the network only — every mainnet inscription still needs
its own per-plan approval. Read [Security Model](Security-Model)
before going live. (Xahau belongs to the separate
[xahau-inscribe](https://github.com/terramike/xahau-inscribe-skill)
edition — see [FAQ](FAQ).)

## The read path

Fetching needs a **trusted inscription identifier** — an account
scan alone never identifies an inscription.

```bash
python3 src/xrpl_inscribe.py fetch rACCOUNT… rebuilt.npz \
    --network xrpl-testnet \
    --inscription-id <sha256>:<manifest_sha256>
python3 src/xrpl_inscribe.py verify model.npz rebuilt.npz   # MATCH
```

Fetch is read-only and works on mainnet too. Chunks count only
from the origin account's own validated, successful AccountSet
transactions — foreign-account memos are ignored.

## Handy extras

```bash
python3 src/xrpl_inscribe.py estimate model.npz   # tx count, fees, submit time — no writes
python3 src/xrpl_inscribe.py chunk model.npz chunks/   # slice locally (XMDL/2) without inscribing
bin/inscribe-plan post.md --encrypt               # optional: scrypt + AES-256-GCM (off by default)
```

Encryption hides content, not existence: even encrypted, the
public manifest reveals the filename, the approximate size, and
the plaintext SHA-256. Never inscribe secrets in plaintext —
memos are public forever.

Next: [XMDL Format](XMDL-Format) · [Blog Kit](Blog-Kit)
