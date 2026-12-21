# XMDL/1 — chunk format specification

One chunk per transaction, carried in a single Memo:

| Field | Value |
|---|---|
| Tx type | `AccountSet` (any tx type that carries Memos works; AccountSet moves no value) |
| `MemoType` | hex of ASCII `M1` |
| `MemoFormat` | *(absent — every metadata byte is a payload byte lost)* |
| `MemoData` | header (61 B) + data (≤ 954 B), hex-encoded; ≤ 1,015 raw bytes total |

## Header (61 bytes, integers big-endian)

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `XMDL` |
| 4 | 1 | version = 1 |
| 5 | 4 | chunk_index (0 = manifest, 1..N = data) |
| 9 | 4 | total_chunks (including manifest) |
| 13 | 16 | model_id = first 16 bytes of the file's SHA-256 |
| 29 | 32 | SHA-256 of this chunk's data section |
| 61 | ≤954 | data section |

## Manifest (chunk 0's data section, UTF-8 JSON)

```json
{"format": "XMDL/1", "filename": "model.npz", "size_bytes": 219522,
 "sha256": "<full-file sha256 hex>", "chunk_data_bytes": 954,
 "data_chunks": 231, "description": "free text"}
```

## Reassembly rules

1. Scan the inscribing account's `account_tx` history (full-history node).
2. Keep AccountSet memos with MemoType `M1` whose MemoData starts `XMDL`.
3. Verify each chunk's SHA-256 against its header; discard failures loudly.
4. Chunk 0 parses as the manifest; chunks 1..N must all be present.
5. Concatenate 1..N in index order; the result must hash to the
   manifest's `sha256` and match `size_bytes`. Anything else is not the file.

## Measured limits behind the constants

- Whole-memo cap ≈ 1,024 bytes (rippled, both XRPL and Xahau):
  MemoData max = 1,015 raw bytes with MemoType `M1` and no MemoFormat;
  998 bytes with a 12-byte type + 5-byte format. Binary-searched on
  testnet, 2026-12-21 — see docs/PROCESS.md.
- A multi-memo transaction does not raise the ceiling usefully for this
  format (the cap is per memo, and per-tx overhead grows); v1 uses one
  memo per tx for a 1-chunk = 1-tx audit trail.
