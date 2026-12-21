#!/usr/bin/env python3
"""xrpl-inscribe — cut a file into memo-sized chunks, inscribe them on an
XRPL-family ledger (one chunk per transaction), and reassemble the file
from transaction history alone.

v0.1 scope: TESTNETS ONLY. Mainnet is hard-disabled in code (see
SECURITY.md). Two networks are wired:

  xrpl-testnet   https://s.altnet.rippletest.net:51234/   fee 10 drops/tx
  xahau-testnet  https://xahau-test.net/  (NetworkID 21338) fee 5,000 drops/tx
                 (observed public-node median 2026-12-21; a 10-drop
                 autofill fee was rejected telINSUF_FEE_P there)

Chunk format XMDL/1 — see SPEC.md. Measured constants (2026-12-21 spike,
see docs/PROCESS.md): whole-memo cap ~1,024 bytes on both networks;
MemoType 'M1' + no MemoFormat leaves 1,015 raw MemoData bytes; the
61-byte header leaves 954 data bytes per tx.

Commands:
  estimate <file> [--network N]     tx count, fees, time — no network writes
  chunk    <file> <outdir>          write chunk payloads + manifest locally
  inscribe <file> --wallet W.json   chunk + submit (testnet, wallet file 0600)
  fetch    <account> <outfile>      reassemble from account_tx history, verify
  verify   <fileA> <fileB>          compare SHA-256 of two files
"""
import argparse, hashlib, json, os, struct, sys, time

MAGIC = b"XMDL"; VERSION = 1; HEADER_LEN = 61
MAX_MEMODATA_RAW = 1015
CHUNK_DATA = MAX_MEMODATA_RAW - HEADER_LEN  # 954
MEMO_TYPE = "M1"

NETWORKS = {
    "xrpl-testnet": {"url": "https://s.altnet.rippletest.net:51234/",
                     "network_id": None, "fee_drops": "10",
                     "faucet": "https://faucet.altnet.rippletest.net/accounts"},
    "xahau-testnet": {"url": "https://xahau-test.net/",
                      "network_id": 21338, "fee_drops": "5000",
                      "faucet": "https://xahau-test.net/accounts"},
}

# ---------------------------------------------------------------- chunks
def pack_chunk(index, total, model_id16, data):
    assert len(model_id16) == 16 and len(data) <= CHUNK_DATA
    hdr = MAGIC + bytes([VERSION]) + struct.pack(">II", index, total) \
        + model_id16 + hashlib.sha256(data).digest()
    return hdr + data

def unpack_chunk(raw):
    if raw[:4] != MAGIC or raw[4] != VERSION:
        return None
    index, total = struct.unpack(">II", raw[5:13])
    return {"index": index, "total": total, "model_id": raw[13:29],
            "chunk_sha256": raw[29:61], "data": raw[61:],
            "hash_ok": hashlib.sha256(raw[61:]).digest() == raw[29:61]}

def build_chunks(blob, filename, description="", extra=None):
    file_hash = hashlib.sha256(blob).hexdigest()
    model_id = bytes.fromhex(file_hash)[:16]
    data = [blob[i:i + CHUNK_DATA] for i in range(0, len(blob), CHUNK_DATA)] or [b""]
    total = 1 + len(data)
    manifest = {"format": "XMDL/1", "filename": filename,
                "size_bytes": len(blob), "sha256": file_hash,
                "chunk_data_bytes": CHUNK_DATA, "data_chunks": len(data),
                "description": description}
    if extra:
        manifest.update(extra)
    payloads = [pack_chunk(0, total, model_id, json.dumps(manifest).encode())]
    payloads += [pack_chunk(i + 1, total, model_id, ch) for i, ch in enumerate(data)]
    return payloads, manifest

def join_chunks(chunks_by_index, manifest):
    n = manifest["data_chunks"]
    missing = [i for i in range(1, n + 1) if i not in chunks_by_index]
    if missing:
        raise ValueError(f"missing chunks: {missing}")
    blob = b"".join(chunks_by_index[i] for i in range(1, n + 1))
    if hashlib.sha256(blob).hexdigest() != manifest["sha256"]:
        raise ValueError("reassembled file hash does not match manifest")
    return blob

# ---------------------------------------------------------------- commands
def cmd_estimate(args):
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
    payloads, manifest = build_chunks(blob, os.path.basename(args.file), args.description)
    os.makedirs(args.outdir, exist_ok=True)
    for i, p in enumerate(payloads):
        with open(os.path.join(args.outdir, f"chunk_{i:06d}.bin"), "wb") as f:
            f.write(p)
    with open(os.path.join(args.outdir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    print(f"{len(payloads)} chunks -> {args.outdir}  sha256: {manifest['sha256']}")
    return 0

def _client(network):
    for k in ("NO_PROXY", "no_proxy"):  # httpx chokes on bracketed IPv6 in NO_PROXY
        if k in os.environ:
            os.environ[k] = "localhost,127.0.0.1"
    from xrpl.clients import JsonRpcClient
    return JsonRpcClient(NETWORKS[network]["url"])

def _wallet(path):
    if oct(os.stat(path).st_mode)[-3:] != "600":
        raise SystemExit(f"wallet file must be mode 0600: {path}")
    from xrpl.wallet import Wallet
    d = json.load(open(path))
    return Wallet.from_seed(d["seed"]), d["address"]

def cmd_inscribe(args):
    if args.network not in NETWORKS:
        raise SystemExit("mainnet is disabled in v0.1 — testnets only (see SECURITY.md)")
    blob = open(args.file, "rb").read()
    payloads, manifest = build_chunks(blob, os.path.basename(args.file), args.description)
    net = NETWORKS[args.network]
    c = _client(args.network)
    wallet, addr = _wallet(args.wallet)
    from xrpl.models.transactions import AccountSet, Memo
    from xrpl.models.requests import AccountInfo, ServerInfo
    from xrpl.transaction import sign, submit
    from xrpl.utils import str_to_hex
    seq = c.request(AccountInfo(account=addr, ledger_index="validated")).result["account_data"]["Sequence"]
    lls = c.request(ServerInfo()).result["info"]["validated_ledger"]["seq"] + 400
    print(f"inscribing {manifest['data_chunks'] + 1} txs from {addr} on {args.network}")
    hashes = []
    t0 = time.time()
    for i, p in enumerate(payloads):
        kw = {"account": addr, "sequence": seq + i, "fee": net["fee_drops"],
              "last_ledger_sequence": lls,
              "memos": [Memo(memo_type=str_to_hex(MEMO_TYPE), memo_data=p.hex().upper())]}
        if net["network_id"]:
            kw["network_id"] = net["network_id"]
        r = submit(sign(AccountSet(**kw), wallet), c).result
        eng = r.get("engine_result")
        if eng not in ("tesSUCCESS", "terQUEUED"):
            raise SystemExit(f"chunk {i} rejected at submit: {eng} — inscription INCOMPLETE, "
                             f"{len(hashes)} chunks already on-ledger")
        hashes.append(r.get("tx_json", {}).get("hash"))
    print(f"submitted {len(hashes)} txs in {time.time() - t0:.1f}s")
    print(f"manifest sha256: {manifest['sha256']}")
    print(f"first tx: {hashes[0]}  last tx: {hashes[-1]}")
    return 0

def cmd_fetch(args):
    if args.network not in NETWORKS:
        raise SystemExit("testnets only in v0.1")
    c = _client(args.network)
    from xrpl.models.requests import AccountTx
    txs, marker = [], None
    while True:
        req = AccountTx(account=args.account, ledger_index_min=-1, ledger_index_max=-1,
                        limit=200, forward=False, **({"marker": marker} if marker else {}))
        r = c.request(req).result
        txs += r["transactions"]; marker = r.get("marker")
        if not marker:
            break
    print(f"scanned {len(txs)} txs from {args.account} on {args.network}")
    # group chunks by model_id — an account can carry many inscriptions
    by_model = {}
    want = bytes.fromhex(args.model_id) if args.model_id else None
    for e in txs:
        tx = e["tx_json"] if "tx_json" in e else e.get("tx", {})
        for m in tx.get("Memos", []):
            memo = m["Memo"]
            if memo.get("MemoType") != MEMO_TYPE.encode().hex().upper() or "MemoData" not in memo:
                continue
            u = unpack_chunk(bytes.fromhex(memo["MemoData"]))
            if u is None or not u["hash_ok"]:
                continue
            if want and u["model_id"] != want:
                continue
            slot = by_model.setdefault(u["model_id"].hex(), {"manifest": None, "chunks": {}})
            if u["index"] == 0:
                slot["manifest"] = json.loads(u["data"])
            else:
                slot["chunks"][u["index"]] = u["data"]
    complete = {k: v for k, v in by_model.items() if v["manifest"] is not None}
    if not complete:
        raise SystemExit("no XMDL/1 manifest found for that account/model")
    if want is None and len(complete) > 1:
        listing = "\n".join(f"  --model-id {k}  ({v['manifest']['filename']}, "
                            f"{v['manifest']['size_bytes']} bytes)" for k, v in complete.items())
        raise SystemExit(f"account carries {len(complete)} inscriptions — "
                         f"pick one with --model-id:\n{listing}")
    _mid, slot = next(iter(complete.items()))
    manifest, chunks = slot["manifest"], slot["chunks"]
    blob = join_chunks(chunks, manifest)
    print(f"reassembled {len(blob):,} bytes (hash verified against manifest)")
    if manifest.get("encrypted"):
        # AUTOPILOT-SPEC §8: decrypt after reassembly, verify plaintext hash
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import inscribe_core
        pw = inscribe_core.get_passphrase()
        try:
            blob = inscribe_core.decrypt_blob(blob, manifest, pw)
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
                       choices=list(NETWORKS) + ["xrpl-mainnet", "xahau-mainnet"])
        if name in ("estimate", "chunk", "inscribe"):
            p.add_argument("file")
        if name == "chunk":
            p.add_argument("outdir"); p.add_argument("--description", default="")
        if name == "inscribe":
            p.add_argument("--wallet", required=True); p.add_argument("--description", default="")
        if name == "fetch":
            p.add_argument("account"); p.add_argument("outfile")
            p.add_argument("--model-id", default=None, help="hex; default: any XMDL/1 model")
    p = sub.add_parser("verify"); p.set_defaults(fn=cmd_verify)
    p.add_argument("file_a"); p.add_argument("file_b")
    args = ap.parse_args()
    return args.fn(args)

if __name__ == "__main__":
    sys.exit(main())
