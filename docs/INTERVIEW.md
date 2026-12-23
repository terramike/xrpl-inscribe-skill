# Autopilot design interview — rulings log

The release shape is being interviewed into existence with Mike, one
ruling at a time (started 2026-12-21). Nothing in this file is built
until the interview closes and a spec is written from it.

**Release direction (Mike, 2026-12-21):** the skill signs transactions
itself — autopilot; the agent handles inscription end to end.

## Ruled

1. **Approval model — PER-PLAN (Mike, 2026-12-21).** The agent builds
   an inscription plan (file, file hash, chunk count, per-tx fee,
   total fee, network, wallet) and shows it; Mike approves the plan's
   hash once; the agent then signs and submits every chunk inside
   those exact bounds. Any deviation from the approved plan (different
   file/hash, more chunks, higher fee, different network or wallet)
   halts execution and needs a fresh plan approval. Per-tx approval is
   impossible at inscription scale (thousands of txs) and standing
   no-approval autopilot was not chosen.

## Open gaps (in interview order)

2. **Wallet custody — DEDICATED LOCAL WALLET (Mike, 2026-12-21).**
   A fresh wallet created for inscription only; its seed lives in a
   0600 file on the agent's machine (the core skill's autopilot
   pattern). It holds inscription funds only — the blast radius is
   whatever balance sits in it, so funding stays small. Not
   vault-injected per run, not a fresh wallet per file.
3. **Caps — ROOMY (Mike, 2026-12-21).** Max file **25 MB**; per-tx
   fee caps **100 drops (XRPL) / 5,000 drops (Xahau)**; per-plan total
   fee cap **100 (XRP/XAH)**. Caps live in a policy file the agent
   reads but can never raise — only Mike changes them. Notes: 25 MB
   is ~26,200 chunks (~90 min at the measured parallel rate), and a
   full 25 MB Xahau run at the measured size-scaled fee (~92 XAH)
   nearly reaches the plan cap — the cap is a real constraint there,
   not decoration.
4. **Release scope — MAINNET FROM DAY ONE, behind a typed go-live
   ceremony (Mike, 2026-12-21).** Like the core skill: the network
   lock starts on testnet; `live` prints exactly what changes and
   requires typing `go live` to flip it; no flag, env var, or config
   edit can bypass the ceremony. Per-plan approval (Gap 1) applies on
   every network, mainnet included — go-live unlocks the *network*,
   never a specific spend. Runtime guard carried from the fee work:
   Xahau mainnet memo-fee behavior is unverified, so the plan builder
   must price from the size-aware fee model and the executor halts if
   the network's actual required fee would exceed the approved plan.
5. **Failure / resume — RESUME BY SCAN (Mike, 2026-12-21).** The
   ledger is the progress log: on any restart, the agent scans the
   wallet's history for chunks of the plan's model_id that already
   validated, and submits only the missing ones, still under the
   original approved plan (same file/hash, same caps). If completing
   the run would exceed the approved plan's bounds, it halts and
   needs a fresh plan — resume never widens an approval.
6. **Encryption — OPTIONAL `--encrypt`, OFF by default (Mike,
   2026-12-21).** Open models are public by intent, so the default
   path is plaintext. `--encrypt` encrypts the whole file before
   chunking (passphrase → scrypt KDF → AES-256-GCM; salt/nonce in the
   manifest, key never on-ledger); the manifest marks
   `encrypted: true`. Fetching an encrypted inscription requires the
   passphrase and verifies the plaintext hash after decryption.

## Status: INTERVIEW CLOSED 2026-12-21 — all six gaps ruled.

The build spec written from these rulings is
`docs/AUTOPILOT-SPEC.md`. Building it is a separate step.

## v0.2.1 fix-round rulings (SOL audit HOLD, 2026-12-21)

Mike green-lit all fixes from the SOL audit
(`docs/audits/SOL-AUDIT-V020-2026-12-21.md`) and ruled the two open
design forks:

1. **Fee model — APPROVED FEE BAND (Mike, 2026-12-21).** The plan
   states a per-tx fee MAX and the worst-case total; Mike's approval
   binds the worst case. The executor may escalate a struggling
   transaction up to the band max, never past it, and enforces the
   cumulative budget BEFORE every signature (H-01). Any requirement
   above the band max halts the run and needs a fresh plan.
2. **Trust boundary — HUMAN-HELD POLICY KEY (Mike, 2026-12-21).**
   Policy state and network authorization (go-live) must carry a
   valid signature from a policy key whose private half is generated
   once, shown to Mike once, and kept by him (password manager /
   paper) — never stored on the agent's machine. The executor
   verifies the signature before honoring any policy or lock state;
   unsigned or altered policy = refuse everything. The agent may
   propose policy changes; only Mike's signature makes one effective.
   (Mike's production key is generated in a human ceremony at
   release time — the v0.2.1 build proves the mechanism with
   throwaway test keys in an isolated home.)

## Release rulings — the self-inscription (Mike, 2026-12-21)

Mike green-lit the release path: xrpl-inscribe's first mainnet act
is to inscribe ITSELF. Gates still fire in order — v0.2.1 build,
Alfred's receipt verification, SOL re-audit CLEAR, then public flip
+ ceremony — his green light pre-stages the path, it does not skip
a gate.

1. **Network — MAINNET, after a full testnet rehearsal of the exact
   plan (Mike, 2026-12-21).** The rehearsal runs the identical plan
   (same file, same chunking) on testnet first; only a clean
   rehearsal proceeds to the mainnet ceremony.
2. **Payload — TWO INSCRIPTIONS (Mike, 2026-12-21).** First mainnet
   act: SKILL.md alone (4,844 B, 6 chunks — the headline). Second:
   the full release bundle (~112 KB, ~118 chunks — code, spec,
   docs) so the tool is genuinely rebuildable from the ledger alone.
3. **Policy key custody — BOTH (Mike, 2026-12-21).** Password
   manager is the primary store; a paper backup goes in his safe.
   Same pattern as his master-key custody. Loss of both = fresh
   install with a new key (annoying, not catastrophic — the policy
   key is not the wallet).
4. **Mainnet float — 5 XRP (Mike, 2026-12-21).** The dedicated
   XRPL-mainnet inscription wallet is funded with 5 XRP at the
   ceremony: activation + reserve + both inscriptions' fees
   (~0.0015 XRP) + cushion. Top-ups happen per plan later; the
   wallet never holds more than the job needs.

## Release interview status: CLOSED 2026-12-21 — all four ruled.

Sequence from here (gates in order): v0.2.1 build lands → Alfred
verifies receipts → re-audit courier to SOL → SOL CLEAR → Mike's
policy-key ceremony (key generated, stored per Ruling 3, policy
signed) → mainnet wallet created + funded 5 XRP on Mike's word →
testnet rehearsal of the exact two plans → per-plan approvals →
SKILL.md inscription → bundle inscription → fetch + verify both
from mainnet → repo flips public + v0.2.1 tagged. Announcement copy
is a separate, later decision.

## v0.2.2 fix-round rulings (SOL re-audit HOLD, 2026-12-21)

Mike green-lit all v0.2.2 fixes and ruled his parts:

1. **Trust anchor — FULL (Mike, 2026-12-21).** The production
   policy keypair is generated on Mike's own device, never on the
   executor machine (the on-machine keygen command is removed).
   The installed public key's fingerprint (short human-readable
   hash form) goes on paper in his safe; the executor displays the
   fingerprint of the key it is trusting at every ceremony (policy
   install, go-live, mainnet plan approval), and Mike eyeball-checks
   it against the paper before signing. The documented-limitation
   path was offered and declined.
2. **Mainnet consent — PER-PLAN SIGNATURE (Mike, 2026-12-21).**
   For mainnet, plan approval is cryptographic: Mike signs the
   plan's hash with the policy key in the offline helper; the
   executor verifies the signature before signing anything. No
   standing unlock window for approvals. (Network authorization
   remains a signed policy with revision counter + signed
   revocation, closing the H-03.2 replay hole; testnet approvals
   keep the recorded chat-word model.)
3. **Key birthplace — OFFLINE HTML PAGE (Mike, 2026-12-21).** One
   self-contained file, zero installs, zero network: pure-JS
   Ed25519 inside the page (no WebCrypto dependency). It generates
   the production keypair on Mike's device, displays the private
   key once for custody (Ruling 3 of the release interview), and
   serves as his signing desk for policies, revocations, and
   mainnet plan hashes. Python-helper-only and ship-both were
   offered and declined.

## v0.2.2 interview status: CLOSED 2026-12-21 — all three parts ruled.

## Release-model ruling — SIMPLE EDITION is the release (Mike, 2026-12-21)

Mike's call, verbatim sense: SOL's rounds keep making the tool
harder than the original idea — "we want a tool that simply and
easily inscribes, we're not selling it to the NSA." Disposition:

- **v0.2.2 (hardened) finishes building and is PARKED** as a future
  hardened edition (branch), not the release line.
- **The release is the SIMPLE EDITION:** v0.2.1 + the two
  correctness fixes cherry-picked from the hardened work —
  H-01.1 (cumulative spend ledger; the tool must never overspend
  an approved plan) and H-04 (journal-before-submit; plain
  reliability) — plus an honest docs pass: cooperative model,
  guardrails-not-vaults, dedicated wallet + small float is the
  real blast-radius control, encryption stays an optional flag
  and leaves the headline.
- SOL's HOLDs stand on the record for the hardened claims; the
  simple edition publishes under its own stated model. SOL
  advises; Mike decides.
- Release-interview consequences: no production policy-key
  ceremony for the simple edition (Ruling 3 of the release
  interview is moot on this line; the typed go-live ceremony and
  per-plan chat approvals stand). Mainnet float (5 XRP), two
  inscriptions, testnet rehearsal — unchanged.

## Release-day record (2026-12-21)

- Mainnet inscription wallet created: `rMRAQq9hF5SizzQnTgf1TGHtCeppcZTX6i`
  (seed only in its 0600 wallet file; never printed).
- Funding: Mike sent **2.22 XRP** from Xaman himself (his adjustment
  of the 5 XRP float ruling — "that'll cover this"; latest word
  wins). Covers activation, reserve, and both inscriptions' fees
  (~0.0015 XRP) with ample headroom.

## Release day — COMPLETE (2026-12-21)

- Go-live installed as a signed policy (key `mike-policy-1`, Mike's
  backup confirmed first). One fumble, owned on the record: the
  first install attempt failed on a mis-extracted signature and the
  agent-side key copy was deleted before the failure was seen; Mike
  re-supplied the file from his backup, the corrected sequence
  (install → verify → delete) completed, all agent-side copies
  verified gone.
- Batch size 8 for mainnet, per Mike; bundle rebuilt (after catching
  and fixing a recursive self-archive), re-rehearsed on testnet,
  byte-identical.
- **Both mainnet inscriptions landed and verified byte-identical
  from mainnet** — see `results-release/SUMMARY.json`. Actual fees
  1,488 drops total (124 chunks × 12, no escalation). Wallet balance
  after: 2.218523 XRP.
- Remaining: repo public flip + release tag — Mike's word.

## Addendum — 2026-12-23: purity guard meets the Genesis Card

The release wallet holds the Genesis Reconstruction Card NFT it
issued on 2026-12-21 — by design, the archive account carries its own
receipt. The §5b purity guard (any held NFT refuses a mainnet run)
therefore refused the wallet's next legitimate inscription (the Doom
QR payload plan, Grok/community, at Mike's word). Mike ruled: amend
the guard — the signed policy gains `expected_holdings.nfts`, naming
NFTokenID 00080000E019EB2D35919B66D8D3F17604D5677DD65169243781365506817095.
The exception exists only inside a policy signed by Mike's policy
key; `_clamp_caps` strips it from unsigned policies, and any unnamed
NFT still refuses. Tests: 65/65 (3 new). The Doom plan's approval
predates the amendment; the amendment changes the guard, not the plan.
