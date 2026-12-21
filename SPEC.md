# XMDL — chunk format specification

Two versions exist. **XMDL/2** (current, written by v0.2.1+) is defined
first; **XMDL/1** (the 2026-12-21 spike format) remains decodable
forever — the spike inscriptions are on testnet history permanently.

Common transport (both versions): one chunk per transaction, carried
in a single Memo:

| Field | Value |
|---|---|
| Tx type | `AccountSet` (moves no value) |
| `MemoType` | hex of ASCII `M1` |
| `MemoFormat` | *(absent — every metadata byte is a payload byte lost)* |
| `MemoData` | header (61 B) + data (≤ 954 B), hex-encoded; ≤ 1,015 raw bytes total |

## Header (61 bytes, integers big-endian)

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `XMDL` |
| 4 | 1 | version (1 or 2) |
| 5 | 4 | chunk_index (0 = manifest, 1..N = data) |
| 9 | 4 | total_chunks (including manifest) |
| 13 | 16 | model_id = first 16 bytes of the inscribed blob's SHA-256 |
| 29 | 32 | SHA-256 of this chunk's data section |
| 61 | ≤954 | data section |

## XMDL/2

### Manifest (chunk 0's data section)

The manifest is a JSON object serialized **canonically**: UTF-8,
keys sorted, compact separators (`,`, `:`), no ASCII escaping beyond
JSON's own. Fields:

```json
{"format": "XMDL/2", "filename": "model.npz", "size_bytes": 219522,
 "sha256": "<sha256 of the inscribed blob, hex>",
 "chunk_data_bytes": 954, "data_chunks": 231,
 "description": "free text",
 "manifest_sha256": "<sha256 of the canonical manifest without this field>"}
```

Encrypted inscriptions add: `"encrypted": true`, `"kdf"` (the accepted
parameter set, see below), `"salt"` (16 bytes, hex), `"nonce"`
(12 bytes, hex — the AES-256-GCM nonce; the 16-byte GCM tag is the
trailing 16 bytes of the ciphertext blob, as produced by the
`cryptography` AESGCM API), `"plaintext_sha256"`.

### Identity

An inscription's identity is the pair **(content `sha256`,
`manifest_sha256`)**, written `<sha256>:<manifest_sha256>`. Fetching
requires one of these trusted identifiers (full id, full content
hash, or the 16-byte model_id); an account scan alone never
identifies an inscription (audit H-02).

### Strict decoding rules (decoders MUST enforce)

1. Header length exactly as tabled; data section ≤ 954 bytes; whole
   MemoData ≤ 1,015 bytes.
2. `chunk_index < total_chunks`; `total_chunks` consistent across all
   chunks of an inscription; declared totals bounded (≤ policy max
   file ÷ 1 byte-chunk minimum, and in practice ≤
   ⌈max_file_bytes / 954⌉ + 1) **before** any allocation.
   Consistency is *enforced* by the collector (v0.2.2): the first
   declared total for a model_id governs, and any chunk declaring a
   conflicting total is rejected and logged (`total_conflicts`) —
   never mixed into the inscription.
3. Per-chunk SHA-256 verified against the header before acceptance.
4. Provenance: a chunk counts only from a transaction that
   **originates from the inscription account**, is an AccountSet, is
   **validated**, and has `TransactionResult == tesSUCCESS`.
5. Manifest schema validated (`validate_manifest`): required fields,
   types, `data_chunks` exactly ⌈size_bytes / 954⌉ (1 for an empty
   file), `size_bytes` within the caller's bound, and for XMDL/2 the
   `manifest_sha256` recomputed and compared.
6. Conflicting duplicates (same model + index, different bytes):
   the **first validated occurrence in ledger order wins**; later
   conflicts are logged and ignored, never merged.
7. Reconstruction must match `size_bytes` exactly and hash to the
   manifest `sha256`; anything else is not the file.
8. **Manifest binding (v0.2.2):** a manifest is accepted only if its
   content `sha256` derives the header model_id it arrived under
   (model_id = first 16 bytes of the content hash). A manifest
   carried under a foreign model_id is rejected and logged
   (`manifest_rejects`), even from the origin account itself.

### Cross-version chunk reuse (an explicit, payload-bound operation)

An XMDL/2 plan may commit to data sections that are **already
on-ledger** from the same origin account under the same model_id —
the normal case is an XMDL/1 inscription of identical content,
whose data chunks are byte-identical to the XMDL/2 ones. Reuse is
never implicit and never positional:

- it happens only because the approved plan binds the **exact
  payload bytes** of every chunk (the plan's `chunk_hashes`), and
  the resume scan counts a chunk as landed only when the on-ledger
  data section equals the plan's payload for that index,
  byte-for-byte, from a provenance-valid transaction;
- chunk 0 is never reused across versions: the XMDL/2 manifest
  chunk differs from the XMDL/1 one and must be submitted (and
  counts as landed only when the on-ledger manifest's canonical
  form equals the plan's);
- fees already spent on the reused chunks count toward the new
  plan's actual-fee accounting like any other historical spend on
  the model_id.

Anything weaker — same index, same account, different bytes — is a
conflict under rule 6, not reuse.

### Encryption (XMDL/2)

Whole-blob AES-256-GCM before chunking. Key: scrypt(passphrase,
salt, N=2^17, r=8, p=1, dklen=32) — the ONLY accepted parameter set;
decoders refuse manifests declaring anything else. The GCM
associated data is the canonical JSON of
`{"aad":"xrpl-inscribe-enc/1","format":"XMDL/2","kdf":…,"salt":…,
"nonce":…,"plaintext_sha256":…}`, binding the manifest metadata into
the authentication tag.

**Disclosure:** even encrypted, the public manifest reveals the
filename, the approximate size, and the plaintext SHA-256 (which
identifies known or guessable files). `--encrypt` hides content,
not existence or identity.

## XMDL/1 (legacy)

Identical header with version byte 1. The manifest is the JSON above
minus `manifest_sha256` (any JSON serialization; decoders parse it),
`format: "XMDL/1"`. Its encryption (v0.2) used AES-256-GCM with no
associated data; decoders accept that for XMDL/1 manifests only.
Identity for XMDL/1 is the content `sha256` / model_id alone.
Decoding rules 1, 3, 4, 6, 7 apply unchanged.

## Measured limits behind the constants

- Whole-memo cap ≈ 1,024 bytes (rippled, both XRPL and Xahau):
  MemoData max = 1,015 raw bytes with MemoType `M1` and no MemoFormat;
  998 bytes with a 12-byte type + 5-byte format. Binary-searched on
  testnet, 2026-12-21 — see docs/PROCESS.md.
- A multi-memo transaction does not raise the ceiling usefully for
  this format (the cap is per memo, and per-tx overhead grows); one
  memo per tx keeps a 1-chunk = 1-tx audit trail.
