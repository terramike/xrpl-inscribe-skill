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
| Mainnet | **Live, under the Simple Edition model** (see below): cooperative guardrails — per-plan approval, a dedicated wallet holding a small float, and a network lock. The release-day go-live was installed as a policy signed by the maintainer's human-held key; per-plan approval still gates every run. See [docs/SIMPLE-EDITION.md](docs/SIMPLE-EDITION.md) and [SECURITY.md](SECURITY.md) |

## Its first mainnet act: it inscribed itself

On release day (2026-12-21) this tool's first mainnet inscriptions
were **itself** — its own skill file, then its full release bundle —
from the dedicated inscription account
[`rMRAQq9hF5SizzQnTgf1TGHtCeppcZTX6i`](https://xrpscan.com/account/rMRAQq9hF5SizzQnTgf1TGHtCeppcZTX6i).
Both were fetched back from mainnet and verified **byte-identical**.
Full receipts: [results-release/SUMMARY.json](results-release/SUMMARY.json).

| Inscription | Chunks | Inscription ID |
|---|---|---|
| `SKILL.md` | 9 | `1e71be14067da6e8639ca39bc1db3f897266f3bedf61c979ebbc4c5cd8757098:44f7db105579e053cd017b13bd8909bffd4434388f8b3e4600018a1e6b1e7983` |
| Release bundle (`xrpl-inscribe-0.2.2-simple.tar.gz`) | 115 | `940040bb88df18190bbc79f6f40fbb686234b440debd7335e4c786f3bab84cf9:61aca5496879528f3b5b89d0dc805228dbaf595503421d6411f89a2737646b51` |

Total actual fees: **1,488 drops** (124 chunks × 12, no escalation).
The wallet was funded with 2.22 XRP for the job — that small float is
the blast-radius control, by design.

Anyone can rebuild the tool from the ledger alone:

```bash
python3 src/xrpl_inscribe.py fetch rMRAQq9hF5SizzQnTgf1TGHtCeppcZTX6i SKILL.md \
    --network xrpl-mainnet \
    --inscription-id 1e71be14067da6e8639ca39bc1db3f897266f3bedf61c979ebbc4c5cd8757098:44f7db105579e053cd017b13bd8909bffd4434388f8b3e4600018a1e6b1e7983
```

## The Genesis Reconstruction Card

One NFT, minted from the inscription wallet, is the starting point
for anyone who finds the collection: its card carries a QR code and
its metadata carries the full instructions for reconstructing the
inscribed files — scan the QR, get the instructions, rebuild the
tool from the ledger.

- **NFT:** [xrpscan.com/nft/00080000…6817095](https://xrpscan.com/nft/00080000E019EB2D35919B66D8D3F17604D5677DD65169243781365506817095)
- **Receipt** (including why v1 was burned and re-minted as v2):
  [nft/RECEIPT.md](nft/RECEIPT.md)

## Blog kit

An XRPL account whose inscriptions are dated markdown files
(`YYYY-MM-DD-slug.md`) is a blog: no server, no database — the
account's history is the blog, and any reader that can scan it can
render it. Corrections are new posts; nothing is edited or deleted.

- [docs/BLOG.md](docs/BLOG.md) — the convention, the posting flow,
  and the agent-run mirror pattern
- [web/blog-reader.html](web/blog-reader.html) — a standalone
  reference reader (one file, works hosted anywhere or from disk;
  it only ever displays posts whose SHA-256 verifies)
- Demo (testnet): account `rLNoggBEDjSWZ7Br8LJnrfdjR6eArN5vZM`
  carries two demonstration posts —
  `2026-12-21-hello-ledger.md` and
  `2026-12-21-how-this-blog-works.md` — alongside its archive
  inscriptions

## Quick start

The write path is plan → approve → run. There is no direct-submit
command: the v0.1 `inscribe` command bypassed per-plan approval and
was removed as an entry point in v0.2.1 (it now refuses, with a
pointer here).

```bash
pip install xrpl-py cryptography

bin/inscribe-run wallet-create --network xrpl-testnet   # seed shown ONCE
bin/inscribe-plan model.npz --network xrpl-testnet      # prints the plan + its hash
bin/inscribe-approve <plan-hash>                        # record the human's approval
bin/inscribe-run run <plan-hash>                        # execute inside the approved bounds

python3 src/xrpl_inscribe.py fetch rACCOUNT… rebuilt.npz \
    --inscription-id <sha256>:<manifest_sha256>         # trusted identifier required
python3 src/xrpl_inscribe.py verify model.npz rebuilt.npz   # MATCH

python3 src/xrpl_inscribe.py estimate model.npz         # what will this cost?
python3 src/xrpl_inscribe.py chunk model.npz chunks/    # slice it locally (XMDL/2)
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
- [SPEC.md](SPEC.md) — the XMDL/2 chunk format (XMDL/1 still decodable)
- [docs/SIMPLE-EDITION.md](docs/SIMPLE-EDITION.md) — what this
  release's security model actually is, stated plainly
- [docs/BLOG.md](docs/BLOG.md) — the blog kit
- [docs/PROCESS.md](docs/PROCESS.md) — the full process, with measurements
- [docs/XAHAU.md](docs/XAHAU.md) — Xahau results + the PWALoader alternative
- [docs/FIX-SPEC-V021.md](docs/FIX-SPEC-V021.md) — the v0.2.1 clearance
  build (SOL audit response), with live re-proof receipts
- [docs/audits/](docs/audits/) — SOL's audits of v0.2.0 and v0.2.1,
  filed verbatim; their HOLDs stand on the record for the hardened
  claims (see Status)
- [SECURITY.md](SECURITY.md) — wallet rules, policy, threat notes

## Ledger citizenship

Inscription writes into **transaction history**, and history is
permanent. Validators don't carry that cost — a normal server
keeps only ~512 recent ledgers and validates from current
state. The cost lands on **full-history operators**: the
people and organizations who keep every transaction ever made.
Their XRPL store is ~44 TB today and grows roughly 400–500 GB
a month (xrpl.org's full-history documentation, 2026
production figures). Every inscribed byte is kept forever,
replicated across every one of those operators. That is the
real price of permanence, and it is paid by them, not by the
inscriber.

This tool's own footprint, from the release receipts: **124
transactions, ~115 KB total** (SKILL.md at 7,240 B + the
release bundle at 108,140 B). Against ~12 GB of new XRPL
history a day, that is about a second's worth of one day's
growth. Small — but small is not free, and we don't claim
otherwise.

The honest fee point: XRPL fees are **flat** — 10 drops
whether the memo is empty or full — so the byte cost is *not*
priced in proportion to what gets stored. That is a fair
criticism of inscribing on XRPL, and we state it rather than
argue it. The protocol's bounds are the ~1 KB memo cap and
load-based fee escalation, which raises fees when ledgers
actually contend; neither makes a full memo cost what it
weighs.

And the scale caveat, plainly: at ~1,100 transactions per
MiB, bulk inscription at mass scale would be a real load.
This tool is for artifacts that deserve permanence — skill
files, texts, receipts, small models — not a storage layer.

So the rules, which this tool follows and asks its users to:

1. **Inscribe only what deserves permanence.** If a file just
   needs to exist somewhere, ordinary storage is cheaper for
   everyone.
2. **For anything large, put the hash on-ledger and the
   content elsewhere.** A SHA-256 in a memo proves a file
   forever at ~1 KB; the bytes can live on IPFS or ordinary
   storage. (The Genesis Card does exactly this for its
   image.)
3. **Submit in small, paced batches.** The executor's default
   is batches of 8 — never a firehose.
4. **The 25 MB cap is a ceiling, not a target.**

*Added 2026-12-22, after a veteran XRP developer raised the
history-weight concern with us directly. He was partly right,
and the part he was right about is the part written above.*

## Family — related projects

- **[xahau-inscribe](https://github.com/terramike/xahau-inscribe-skill)**
  — the Xahau edition: same XMDL format, size-aware fees, its
  own Genesis card (a URIToken — XLS-20 is amendment-disabled on
  Xahau). Self-inscribed on xahau-mainnet the same day as this
  edition, from the same inscription account.
- **[XRPL Muse skill](https://github.com/terramike/xrpl-muse-skill)**
  — the core signing/policy skill this tool is a companion to. It
  enforces a trading policy and rejects memos by design, which is
  exactly why inscription lives here instead. Each skill works
  without the other. Its HOL Guard maintainer profile is at
  [hol.org/guard/extensions/command.xrpl-muse-skill](https://hol.org/guard/extensions/command.xrpl-muse-skill)
  — a maintainer profile is **not** a security certification or an
  official endorsement.
- **[qr-file-pack](https://github.com/terramike/qr-file-pack)** —
  the offline sibling: the same envelope idea (compress → encrypt →
  encode → split) carried on printed QR codes instead of a ledger.
  Physical transport, no chain.
- **[TrustLink](https://trust.terramike.com)** — the trust/identity
  rail from the same workshop.
- **[The inscription account](https://xrpscan.com/account/rMRAQq9hF5SizzQnTgf1TGHtCeppcZTX6i)**
  — the dedicated mainnet wallet that holds this tool's
  self-inscriptions and the Genesis Card. Everything it has ever
  done is public, by design.
- **[Inscriptions feed](https://terramike.com/inscribe/feed.xml)**
  — every inscription, published as an RSS feed (plus a
  [JSON twin](https://terramike.com/inscribe/inscriptions.json) and a
  [human page](https://terramike.com/inscribe/)) carrying the full
  map an agent needs to rebuild each file from the ledger alone.
  Registry and generator live in [feed/](feed/) and
  [tools/build_feed.py](tools/build_feed.py).

## Status

**v0.2.2-simple — released 2026-12-21.** The Simple Edition:
v0.2.1 plus exactly two correctness fixes lifted from the hardened
build — H-01.1 (a single cumulative expenditure ledger, so an
approved plan can never be overspent, including across resumes) and
H-04 (journal-before-submit with wallet-wide reconciliation).
Security model is **cooperative**: the guardrails keep an agent
honest and bounded; the real blast-radius control is the dedicated
wallet's small float. Stated plainly in
[docs/SIMPLE-EDITION.md](docs/SIMPLE-EDITION.md).

SOL's audits of v0.2.0 and v0.2.1 are filed in
[docs/audits/](docs/audits/). Their HOLDs stand on the record for
the hardened claims; this edition publishes under the model stated
above. The hardened edition — human-held policy key with paper
fingerprint anchor, per-plan mainnet signatures, offline signing
page — is parked intact on the `hardened-v0.2.2` branch for if
it's ever wanted.
