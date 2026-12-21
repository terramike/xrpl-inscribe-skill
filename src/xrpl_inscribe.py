#!/usr/bin/env python3
"""xrpl-inscribe — cut a file into memo-sized chunks, inscribe them on an
XRPL-family ledger (one chunk per transaction), and reassemble the file
from transaction history alone.

Chunk formats: XMDL/1 (legacy, decode preserved) and XMDL/2 (current —
see SPEC.md). Measured constants (2026-12-21 spike, docs/PROCESS.md):
whole-memo cap ~1,024 bytes on both XRPL and Xahau; MemoType 'M1' + no
MemoFormat leaves 1,015 raw MemoData bytes; the 61-byte header leaves
954 data bytes per tx.

Commands:
  estimate <file> [--network N]     tx count, fees, time — no network writes
  chunk    <file> <outdir>          write XMDL/2 chunk payloads + manifest locally
  inscribe                          REFUSED — use plan -> approve -> run
                                    (bin/inscribe-plan, inscribe-approve,
                                    inscribe-run); the v0.1 direct signer
                                    bypassed per-plan approval (SOL audit §3)
  fetch    <account> <outfile> --model-id HEX | --inscription-id ID
                                    reassemble from account_tx history with
                                    provenance checks; read-only, works on
                                    mainnet networks too
  verify   <fileA> <fileB>          compare SHA-256 of two files
"""
import argparse, hashlib, json, os, struct, sys, time

MAGIC = b"XMDL"; VERSION = 1; VERSION2 = 2; HEADER_LEN = 61
MAX_MEMODATA_RAW = 1015
CHUNK_DATA = MAX_MEMODATA_RAW - HEADER_LEN  # 954
MEMO_TYPE = "M1"
# Absolute decode bound: no legitimate inscription under the default
# policy (25 MB max file) can exceed this many chunks. Manifests or
# headers declaring more are refused BEFORE any allocation (audit §6).
ABS_MAX_CHUNKS = 1_000_000

NETWORKS = {
    "xrpl-testnet": {"url": "https://s.altnet.rippletest.net:51234/",
                     "network_id": None, "fee_drops": "10",
                     "faucet": "https://faucet.altnet.rippletest.net/accounts"},
    "xahau-testnet": {"url": "https://xahau-test.net/",
                      "network_id": 21338, "fee_drops": "5000",
                      "faucet": "https://xahau-test.net/accounts"},
    # read-only entries (fetch): no signing path exists in this CLI
    "xrpl-mainnet": {"url": "https://s1.ripple.com:51234/",
                     "network_id": None, "fee_drops": None, "faucet": None},
    "xahau-mainnet": {"url": "https://xahau.network/",
                      "network_id": 21337, "fee_drops": None, "faucet": None},
}
TESTNETS = ("xrpl-testnet", "xahau-testnet")

# ---------------------------------------------------------------- chunks
def canonical_json(obj):
    """Canonical JSON: sorted keys, compact separators, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")

def pack_chunk(index, total, model_id16, data, version=VERSION):
    assert len(model_id16) == 16 and len(data) <= CHUNK_DATA
    assert version in (VERSION, VERSION2)
    hdr = MAGIC + bytes([version]) + struct.pack(">II", index, total) \
        + model_id16 + hashlib.sha256(data).digest()
    return hdr + data

def unpack_chunk(raw):
    """Lenient decode (XMDL/1 + XMDL/2). Returns None on bad magic/version."""
    if len(raw) < HEADER_LEN or raw[:4] != MAGIC or raw[4] not in (VERSION, VERSION2):
        return None
    index, total = struct.unpack(">II", raw[5:13])
    return {"version": raw[4], "index": index, "total": total,
            "model_id": raw[13:29],
            "chunk_sha256": raw[29:61], "data": raw[61:],
            "hash_ok": hashlib.sha256(raw[61:]).digest() == raw[29:61]}

def decode_chunk_strict(raw, max_total=ABS_MAX_CHUNKS):
    """Strict decode for resume/fetch (audit §6): exact header length,
    bounded totals, in-range index, per-chunk hash must verify.
    Raises ValueError on any violation."""
    if len(raw) < HEADER_LEN:
        raise ValueError(f"chunk too short: {len(raw)} bytes < {HEADER_LEN}-byte header")
    if len(raw) > MAX_MEMODATA_RAW:
        raise ValueError(f"chunk too long: {len(raw)} bytes > {MAX_MEMODATA_RAW} memo cap")
    u = unpack_chunk(raw)
    if u is None:
        raise ValueError("bad magic or unsupported XMDL version")
    if u["total"] < 1 or u["total"] > max_total:
        raise ValueError(f"declared total_chunks {u['total']} out of bounds (1..{max_total})")
    if u["index"] >= u["total"]:
        raise ValueError(f"chunk index {u['index']} >= total {u['total']}")
    if len(u["data"]) > CHUNK_DATA:
        raise ValueError("chunk data section exceeds 954 bytes")
    if not u["hash_ok"]:
        raise ValueError("chunk data does not match its header SHA-256")
    return u

def manifest_sha256(manifest):
    """SHA-256 of the canonical manifest, excluding the manifest_sha256
    field itself. XMDL/2 identity = (content sha256, manifest sha256)."""
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    return hashlib.sha256(canonical_json(body)).hexdigest()

def inscription_id(manifest):
    return f"{manifest['sha256']}:{manifest['manifest_sha256']}"

def validate_manifest(m, max_file_bytes=26214400):
    """Strict manifest schema + consistency validation (audit §6).
    Bounds are checked BEFORE any chunk allocation. Raises ValueError."""
    if not isinstance(m, dict):
        raise ValueError("manifest is not a JSON object")
    fmt = m.get("format")
    if fmt not in ("XMDL/1", "XMDL/2"):
        raise ValueError(f"unsupported manifest format: {fmt!r}")
    for k in ("filename", "sha256", "size_bytes", "chunk_data_bytes", "data_chunks"):
        if k not in m:
            raise ValueError(f"manifest missing required field: {k}")
    if not isinstance(m["filename"], str) or not m["filename"]:
        raise ValueError("manifest filename must be a non-empty string")
    sha = m["sha256"]
    if not isinstance(sha, str) or len(sha) != 64:
        raise ValueError("manifest sha256 must be 64 hex chars")
    try:
        bytes.fromhex(sha)
    except ValueError:
        raise ValueError("manifest sha256 is not hex")
    size = m["size_bytes"]
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise ValueError("manifest size_bytes must be a non-negative integer")
    if size > max_file_bytes:
        raise ValueError(f"manifest size_bytes {size} exceeds bound {max_file_bytes} — refused pre-allocation")
    if m["chunk_data_bytes"] != CHUNK_DATA:
        raise ValueError(f"manifest chunk_data_bytes {m['chunk_data_bytes']} != {CHUNK_DATA}")
    n = m["data_chunks"]
    if not isinstance(n, int) or isinstance(n, bool) or n < 1:
        raise ValueError("manifest data_chunks must be a positive integer")
    max_chunks = max(1, -(-size // CHUNK_DATA))  # ceil; empty file still takes 1
    if n != max_chunks:
        raise ValueError(f"manifest data_chunks {n} inconsistent with size_bytes "
                         f"{size} (expected {max_chunks}) — refused pre-allocation")
    if fmt == "XMDL/2":
        ms = m.get("manifest_sha256")
        if not isinstance(ms, str) or len(ms) != 64:
            raise ValueError("XMDL/2 manifest missing manifest_sha256")
        if manifest_sha256(m) != ms:
            raise ValueError("manifest_sha256 does not match canonical manifest")
    if m.get("encrypted"):
        for k in ("kdf", "salt", "nonce", "plaintext_sha256"):
            if k not in m:
                raise ValueError(f"encrypted manifest missing field: {k}")
    return m

def _manifest_for(blob, filename, description, extra, fmt, version):
    file_hash = hashlib.sha256(blob).hexdigest()
    data = [blob[i:i + CHUNK_DATA] for i in range(0, len(blob), CHUNK_DATA)] or [b""]
    manifest = {"format": fmt, "filename": filename,
                "size_bytes": len(blob), "sha256": file_hash,
                "chunk_data_bytes": CHUNK_DATA, "data_chunks": len(data),
                "description": description}
    if extra:
        manifest.update(extra)
    if version == VERSION2:
        manifest["manifest_sha256"] = manifest_sha256(manifest)
    return manifest, data, bytes.fromhex(file_hash)[:16]

def build_chunks(blob, filename, description="", extra=None):
    """XMDL/1 payloads + manifest (legacy format; decode/round-trip kept
    for the spike inscriptions). New inscriptions use build_chunks_v2."""
    manifest, data, model_id = _manifest_for(blob, filename, description,
                                             extra, "XMDL/1", VERSION)
    total = 1 + len(data)
    payloads = [pack_chunk(0, total, model_id, canonical_json(manifest), VERSION)]
    payloads += [pack_chunk(i + 1, total, model_id, ch, VERSION)
                 for i, ch in enumerate(data)]
    return payloads, manifest

def build_chunks_v2(blob, filename, description="", extra=None):
    """XMDL/2 payloads + manifest. The manifest is serialized canonically
    (UTF-8, sorted keys) and carries manifest_sha256; the inscription
    identity binds content hash + manifest hash (audit §6)."""
    manifest, data, model_id = _manifest_for(blob, filename, description,
                                             extra, "XMDL/2", VERSION2)
    total = 1 + len(data)
    payloads = [pack_chunk(0, total, model_id, canonical_json(manifest), VERSION2)]
    payloads += [pack_chunk(i + 1, total, model_id, ch, VERSION2)
                 for i, ch in enumerate(data)]
    return payloads, manifest

def join_chunks(chunks_by_index, manifest, max_blob_bytes=None):
    """Reassemble + verify. `max_blob_bytes` is the caller's fetch
    bound, checked against the manifest BEFORE any allocation; for
    encrypted inscriptions the caller passes policy max + 16 (the
    AES-GCM tag), because size_bytes measures the ciphertext."""
    validate_manifest(manifest,
                      max_file_bytes=max_blob_bytes
                      if max_blob_bytes is not None else 26214400)
    if max_blob_bytes is not None \
            and manifest["size_bytes"] > max_blob_bytes:
        raise ValueError(f"manifest size_bytes {manifest['size_bytes']} "
                         f"exceeds the fetch bound {max_blob_bytes} — "
                         f"refused pre-allocation")
    n = manifest["data_chunks"]
    missing = [i for i in range(1, n + 1) if i not in chunks_by_index]
    if missing:
        raise ValueError(f"missing chunks: {missing}")
    blob = b"".join(chunks_by_index[i] for i in range(1, n + 1))
    if len(blob) != manifest["size_bytes"]:
        raise ValueError(f"reconstructed length {len(blob)} != manifest "
                         f"size_bytes {manifest['size_bytes']}")
    if hashlib.sha256(blob).hexdigest() != manifest["sha256"]:
        raise ValueError("reassembled file hash does not match manifest")
    return blob

# ------------------------------------------------------- provenance scan
def tx_parts(entry):
    """Normalize an account_tx entry across xrpl-py shapes."""
    tx = entry.get("tx_json") or entry.get("tx") or {}
    meta = entry.get("meta") or {}
    return tx, meta, bool(entry.get("validated"))

def is_provenance_valid(entry, origin_account):
    """Audit H-02: a chunk counts only if its source tx originates from
    the inscription account, is an AccountSet, is validated, and
    succeeded (tesSUCCESS)."""
    tx, meta, validated = tx_parts(entry)
    return (validated
            and tx.get("Account") == origin_account
            and tx.get("TransactionType") == "AccountSet"
            and meta.get("TransactionResult") == "tesSUCCESS")

def collect_chunks(entries, origin_account, max_total=ABS_MAX_CHUNKS):
    """Scan account_tx entries -> {model_id_hex: {"manifest": dict|None,
    "manifests": [dict...], "chunks": {index: data},
    "conflicts": [index...]}}.

    Only provenance-valid chunks are considered (H-02). Conflicting
    duplicate DATA chunks (same model+index, different bytes) resolve
    deterministically: the FIRST validated occurrence in ledger order
    wins; later conflicts are recorded, never silently merged (§6).

    Manifests are different: one model_id can legitimately carry
    several DISTINCT manifests — e.g. an XMDL/1 and an XMDL/2
    inscription of the same content share the model_id and every data
    chunk, differing only in chunk 0. All distinct manifests are kept
    (ledger order); callers select by trusted identifier / exact
    payload match. "manifest" holds the first for convenience.
    Entries must be passed in ledger order (oldest first).

    XMDL/2 consistency (v0.2.2, SPEC §Consistency): every accepted
    chunk's declared header total must agree with the total first
    declared for the model_id — a chunk declaring a conflicting
    total is rejected and logged in "total_conflicts", never mixed
    in. A manifest is accepted only if its content hash derives the
    header model_id it arrived under (first 16 bytes of its own
    sha256); a mismatched manifest is rejected and logged in
    "manifest_rejects"."""
    by_model = {}
    for e in entries:
        if not is_provenance_valid(e, origin_account):
            continue
        tx, _meta, _v = tx_parts(e)
        for m in tx.get("Memos", []):
            memo = m.get("Memo", {})
            if (memo.get("MemoType") or "").upper() != MEMO_TYPE.encode().hex().upper() \
                    or "MemoData" not in memo:
                continue
            try:
                u = decode_chunk_strict(bytes.fromhex(memo["MemoData"]), max_total)
            except Exception:
                continue
            slot = by_model.setdefault(u["model_id"].hex(),
                                       {"manifest": None, "manifests": [],
                                        "chunks": {}, "conflicts": [],
                                        "total": None,
                                        "total_conflicts": [],
                                        "manifest_rejects": []})
            if slot["total"] is None:
                slot["total"] = u["total"]
            elif u["total"] != slot["total"]:
                slot["total_conflicts"].append(
                    {"index": u["index"], "declared": u["total"],
                     "expected": slot["total"]})
                continue
            if u["index"] == 0:
                try:
                    man = json.loads(u["data"].decode("utf-8"))
                except Exception:
                    continue
                try:
                    want_mid = bytes.fromhex(man.get("sha256", ""))[:16]
                except Exception:
                    want_mid = None
                if want_mid != u["model_id"]:
                    slot["manifest_rejects"].append(
                        {"reason": "manifest content hash does not "
                                   "derive the header model_id",
                         "sha256": man.get("sha256")})
                    continue
                if all(canonical_json(man) != canonical_json(x)
                       for x in slot["manifests"]):
                    slot["manifests"].append(man)
                if slot["manifest"] is None:
                    slot["manifest"] = man
            else:
                prev = slot["chunks"].get(u["index"])
                if prev is None:
                    slot["chunks"][u["index"]] = u["data"]
                elif prev != u["data"]:
                    slot["conflicts"].append(u["index"])
    return by_model

def select_manifest(slot, sha256=None, manifest_sha256=None):
    """Pick the manifest a trusted identifier refers to from a slot's
    distinct manifests. Returns None if none matches. With no
    discriminator, prefers XMDL/2, then ledger order."""
    mans = slot.get("manifests") or ([slot["manifest"]] if slot.get("manifest") else [])
    if manifest_sha256:
        for m in mans:
            if m.get("manifest_sha256") == manifest_sha256:
                return m
        return None
    cands = [m for m in mans if sha256 is None or m.get("sha256") == sha256]
    if not cands:
        return None
    cands.sort(key=lambda m: 0 if m.get("format") == "XMDL/2" else 1)
    return cands[0]

def validated_fees_for_model(entries, origin_account, model_id16):
    """Actual fees (drops) charged by ALL validated txs from the origin
    account carrying this model_id — including failed (tec) and
    duplicate txs (audit §3 resume accounting)."""
    total = 0
    for e in entries:
        tx, _meta, validated = tx_parts(e)
        if not validated or tx.get("Account") != origin_account:
            continue
        for m in tx.get("Memos", []):
            memo = m.get("Memo", {})
            if (memo.get("MemoType") or "").upper() != MEMO_TYPE.encode().hex().upper() \
                    or "MemoData" not in memo:
                continue
            try:
                raw = bytes.fromhex(memo["MemoData"])
            except ValueError:
                continue
            u = unpack_chunk(raw)
            if u is not None and u["model_id"] == model_id16:
                total += int(tx.get("Fee", "0"))
                break
    return total

# ---------------------------------------------------------------- commands
def cmd_estimate(args):
    if args.network not in TESTNETS:
        raise SystemExit("estimate covers the measured testnets only; "
                         "mainnet fees are unmeasured and never quoted from testnet numbers")
    size = os.path.getsize(args.file)
    net = NETWORKS[args.network]
    import math
    n_data = math.ceil(size / CHUNK_DATA) if size else 1
    n = n_data + 1
    fee = int(net["fee_drops"])
    print(f"file: {args.file} ({size:,} bytes)")
    print(f"network: {args.network}  fee/tx: {fee} drops")
    print(f"txs: {n} (1 manifest + {n_data} data @ {CHUNK_DATA} B)")
    print(f"total fees: {n * fee:,} drops = {n * fee / 1e6:.4f} (XRP/XAH)")
    print(f"submit time at measured rates: ~{n / 4.79 / 60:.1f} min parallel, "
          f"~{n / 1.59 / 60:.1f} min sequential")
    return 0

def cmd_chunk(args):
    blob = open(args.file, "rb").read()
    payloads, manifest = build_chunks_v2(blob, os.path.basename(args.file),
                                         args.description)
    os.makedirs(args.outdir, exist_ok=True)
    for i, p in enumerate(payloads):
        with open(os.path.join(args.outdir, f"chunk_{i:06d}.bin"), "wb") as f:
            f.write(p)
    with open(os.path.join(args.outdir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    print(f"{len(payloads)} XMDL/2 chunks -> {args.outdir}  "
          f"sha256: {manifest['sha256']}  inscription: {inscription_id(manifest)}")
    return 0

def _client(network):
    for k in ("NO_PROXY", "no_proxy"):  # httpx chokes on bracketed IPv6 in NO_PROXY
        if k in os.environ:
            os.environ[k] = "localhost,127.0.0.1"
    from xrpl.clients import JsonRpcClient
    return JsonRpcClient(NETWORKS[network]["url"])

def cmd_inscribe(args):
    raise SystemExit(
        "REFUSED: the v0.1 direct `inscribe` command bypasses per-plan "
        "approval and policy checks (SOL audit §3) and is disabled.\n"
        "Use the approved-plan flow instead:\n"
        "  bin/inscribe-plan <file> --network <net>   # build a plan, note its hash\n"
        "  bin/inscribe-approve <plan-hash>           # record the human's approval\n"
        "  bin/inscribe-run run <plan-hash>           # execute inside the approved bounds")

def scan_account_history(c, account):
    from xrpl.models.requests import AccountTx
    txs, marker = [], None
    while True:
        req = AccountTx(account=account, ledger_index_min=-1, ledger_index_max=-1,
                        limit=200, forward=True, **({"marker": marker} if marker else {}))
        r = c.request(req).result
        txs += r["transactions"]; marker = r.get("marker")
        if not marker:
            break
    return txs

def cmd_fetch(args):
    if not args.model_id and not args.inscription_id:
        raise SystemExit(
            "REFUSED: fetch requires a trusted inscription identifier "
            "(audit H-02) — pass --model-id <first-16-bytes-of-sha256 hex>, "
            "--model-id <full sha256 hex>, or --inscription-id "
            "<sha256>:<manifest_sha256>. An account scan alone is never "
            "sufficient evidence of which inscription you meant.")
    want_mid = want_sha = want_man = None
    if args.inscription_id:
        parts = args.inscription_id.split(":")
        if len(parts) != 2:
            raise SystemExit("--inscription-id must be <sha256>:<manifest_sha256>")
        want_sha, want_man = parts[0].lower(), parts[1].lower()
        want_mid = bytes.fromhex(want_sha)[:16]
    elif args.model_id:
        h = args.model_id.lower()
        if len(h) == 64:
            want_sha = h; want_mid = bytes.fromhex(h)[:16]
        elif len(h) == 32:
            want_mid = bytes.fromhex(h)
        else:
            raise SystemExit("--model-id must be 32 hex chars (16 bytes) or a full 64-char sha256")
    c = _client(args.network)
    txs = scan_account_history(c, args.account)
    print(f"scanned {len(txs)} txs from {args.account} on {args.network}")
    by_model = collect_chunks(txs, args.account)
    slot = by_model.get(want_mid.hex())
    if slot is None or not slot["manifests"]:
        raise SystemExit("no provenance-valid XMDL manifest from that account "
                         "for that identifier (foreign-account memos are ignored)")
    manifest = select_manifest(slot, sha256=want_sha,
                                manifest_sha256=want_man)
    if manifest is None:
        raise SystemExit("no manifest in that account's history matches the "
                         "trusted identifier")
    fetch_bound = 26214400 + (16 if manifest.get("encrypted") else 0)
    validate_manifest(manifest, max_file_bytes=fetch_bound)
    if want_sha and manifest["sha256"] != want_sha:
        raise SystemExit("manifest content hash does not match the trusted identifier")
    if want_man and manifest.get("manifest_sha256") != want_man:
        raise SystemExit("manifest_sha256 does not match the trusted inscription id")
    if slot["conflicts"]:
        print(f"note: {len(slot['conflicts'])} conflicting duplicate chunk(s) "
              f"ignored (first validated occurrence kept): {slot['conflicts'][:10]}")
    blob = join_chunks(slot["chunks"], manifest,
                       max_blob_bytes=fetch_bound)
    print(f"reassembled {len(blob):,} bytes (hash verified against manifest)")
    if manifest.get("encrypted"):
        # AUTOPILOT-SPEC §8: decrypt after reassembly, verify plaintext hash
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import inscribe_core
        pw = inscribe_core.get_passphrase()
        try:
            blob = inscribe_core.decrypt_inscription(blob, manifest, pw)
        except Exception as e:
            raise SystemExit(f"DECRYPTION FAILED ({type(e).__name__}) — "
                             f"wrong passphrase or corrupted ciphertext; nothing written")
        print(f"decrypted OK; plaintext sha256 verified: {manifest['plaintext_sha256']}")
    with open(args.outfile, "wb") as f:
        f.write(blob)
    print(f"written -> {args.outfile}")
    print(f"sha256 verified against manifest: {manifest['sha256']}")
    return 0

def cmd_verify(args):
    for p in (args.file_a, args.file_b):
        print(f"{hashlib.sha256(open(p, 'rb').read()).hexdigest()}  {p}")
    a = hashlib.sha256(open(args.file_a, 'rb').read()).hexdigest()
    b = hashlib.sha256(open(args.file_b, 'rb').read()).hexdigest()
    print("MATCH" if a == b else "MISMATCH")
    return 0 if a == b else 1

def main():
    ap = argparse.ArgumentParser(prog="xrpl-inscribe")
    sub = ap.add_subparsers(required=True)
    for name, fn in (("estimate", cmd_estimate), ("chunk", cmd_chunk),
                     ("inscribe", cmd_inscribe), ("fetch", cmd_fetch)):
        p = sub.add_parser(name); p.set_defaults(fn=fn)
        p.add_argument("--network", default="xrpl-testnet",
                       choices=list(NETWORKS))
        if name in ("estimate", "chunk", "inscribe"):
            p.add_argument("file", nargs="?", default=None)
        if name == "chunk":
            p.add_argument("outdir"); p.add_argument("--description", default="")
        if name == "inscribe":
            p.add_argument("--wallet", default=None); p.add_argument("--description", default="")
        if name == "fetch":
            p.add_argument("account"); p.add_argument("outfile")
            p.add_argument("--model-id", default=None,
                           help="trusted identifier: 32-hex model id or full sha256")
            p.add_argument("--inscription-id", default=None,
                           help="trusted identifier: <sha256>:<manifest_sha256>")
    p = sub.add_parser("verify"); p.set_defaults(fn=cmd_verify)
    p.add_argument("file_a"); p.add_argument("file_b")
    args = ap.parse_args()
    if getattr(args, "fn", None) in (cmd_estimate, cmd_chunk) and not getattr(args, "file", None):
        ap.error(f"{args.fn.__name__} requires a file")
    return args.fn(args)

if __name__ == "__main__":
    sys.exit(main())
