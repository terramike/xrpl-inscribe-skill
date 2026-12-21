# Ideas — filed, not scheduled

## Printed QR stack for open weights (Mike, 2026-12-21 — "just for fun, but also why not")

Save a small open-weight model as a printed stack of QR codes
(qr-file-pack's QRF1 envelopes: numbered parts, per-part checksum,
manifest card on top), scan the stack back, reassemble, run the
model. Filed while v0.2.1 lands first; not started.

Measured shape (from qr-file-pack's capacity reference + our spike
numbers): ~870 usable bytes of weights per phone-scannable QR at
the 1,200 B default budget. A 25–40 KB tiny trained model ≈ 30–50
codes (a few sheets) — the pocket version, and the right first run:
pack → print → scan back → model runs. Our 219,522 B spike model ≈
~250 codes (its random weights don't compress; trained weights do,
somewhat) — the flex version, a pure print-job scale-up once the
pocket loop is proven.

Design notes for when it's picked up:
- Manifest QR as the stack's cover card (file hash, part count,
  model name) — the stack is self-describing.
- QRF1 parts restore in any order and refuse on missing parts —
  the "in order" stack is a presentation choice, not a requirement.
- Sibling-tool convergence is possible (QRF1 envelope ↔ XMDL
  chunking share the same pattern) but is its own conversation.
