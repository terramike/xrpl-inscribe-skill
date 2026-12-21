"""inscribe_core — shared core for the v0.2 autopilot programs
(inscribe-plan / inscribe-approve / inscribe-run).

Implements docs/AUTOPILOT-SPEC.md:
  - plan envelope + canonical SHA-256 plan hash (§2)
  - dedicated wallet, 0600, seed shown once at creation (§3)
  - policy caps (§4), network lock + typed go-live ceremony (§5)
  - fee strategy: XRPL flat 12; Xahau size-aware; NEVER median_fee (§6)
  - execution with resume-by-scan (§7), optional encryption (§8)
  - append-only audit log, hashes/totals only (§9)

State home: ~/.inscribe/ (override with INSCRIBE_HOME for tests/drills —
each home carries its own lock; the default home is what production
runs use).
"""
import hashlib, json, math, os, sys, threading, time
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xrpl_inscribe import (build_chunks, unpack_chunk, join_chunks,
                           CHUNK_DATA, MEMO_TYPE)

# ------------------------------------------------------------------ state
def home():
    h = os.environ.get("INSCRIBE_HOME") or os.path.join(os.path.expanduser("~"), ".inscribe")
    return h

def _path(*parts):
    p = os.path.join(home(), *parts)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p

def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

DEFAULT_POLICY = {"max_file_bytes": 26214400,
                  "fee_cap_drops": {"xrpl": 100, "xahau": 5000},
                  "plan_total_cap": {"XRP": "100", "XAH": "100"},
                  "network_lock": "testnet"}

NETWORKS = {
    "xrpl-testnet":   {"url": "https://s.altnet.rippletest.net:51234/",
                       "network_id": None, "family": "xrpl", "asset": "XRP",
                       "mainnet": False, "faucet": "https://faucet.altnet.rippletest.net/accounts"},
    "xrpl-mainnet":   {"url": "https://s1.ripple.com:51234/",
                       "network_id": None, "family": "xrpl", "asset": "XRP",
                       "mainnet": True, "faucet": None},
    "xahau-testnet":  {"url": "https://xahau-test.net/",
                       "network_id": 21338, "family": "xahau", "asset": "XAH",
                       "mainnet": False, "faucet": "https://xahau-test.net/accounts"},
    "xahau-mainnet":  {"url": "https://xahau.network/",
                       "network_id": 21337, "family": "xahau", "asset": "XAH",
                       "mainnet": True, "faucet": None},
}
RESERVE_DROPS = 10_000_000          # conservative balance cushion kept untouched
BATCH_SIZE = 50
WORKERS = 16

class Halt(Exception):
    """Any condition that must stop a run/plan cleanly (spec §7)."""

# ------------------------------------------------------------------ audit
def audit(event, **fields):
    rec = {"ts": _now(), "event": event}
    rec.update(fields)
    with open(_path("audit.log"), "a") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")

# ------------------------------------------------------------------ policy
def load_policy():
    p = _path("policy.json")
    if not os.path.exists(p):
        save_policy(DEFAULT_POLICY)
        return json.loads(json.dumps(DEFAULT_POLICY))
    return json.load(open(p))

def save_policy(policy):
    p = _path("policy.json")
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump(policy, f, indent=2, sort_keys=True)
    os.replace(tmp, p)

def check_network_allowed(network, policy):
    """The lock gate. No flag/env bypass: the lock bit in policy.json is
    only changed by the `live` / `read-only` commands in inscribe-run."""
    if network not in NETWORKS:
        raise Halt(f"unknown network: {network}")
    if NETWORKS[network]["mainnet"] and policy.get("network_lock") != "mainnet":
        raise Halt(f"network {network} is MAINNET and the network lock is "
                   f"'{policy.get('network_lock')}' — run `inscribe-run live` "
                   f"(typed ceremony) before planning or running mainnet work")

# ------------------------------------------------------------------ wallet
def wallet_path():
    return _path("wallet.json")

def wallet_address():
    p = wallet_path()
    if not os.path.exists(p):
        raise Halt("no wallet — run `inscribe-run wallet-create` first")
    return json.load(open(p))["address"]

def create_wallet():
    p = wallet_path()
    if os.path.exists(p):
        raise Halt(f"wallet already exists at {p} — refusing to overwrite")
    from xrpl.wallet import Wallet
    w = Wallet.create()
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"address": w.classic_address, "seed": w.seed,
                   "created_at": _now(), "purpose": "xrpl-inscribe dedicated wallet"}, f)
    os.chmod(p, 0o600)
    audit("wallet_created", address=w.classic_address)
    return w

def load_wallet():
    p = wallet_path()
    if not os.path.exists(p):
        raise Halt("no wallet — run `inscribe-run wallet-create` first")
    mode = oct(os.stat(p).st_mode)[-3:]
    if mode != "600":
        raise Halt(f"wallet file mode is {mode}, must be 600 — refusing to load seed")
    from xrpl.wallet import Wallet
    d = json.load(open(p))
    w = Wallet.from_seed(d["seed"])
    if w.classic_address != d["address"]:
        raise Halt("wallet seed does not derive the stored address — refusing")
    return w

# ------------------------------------------------------------------ fees (§6)
def fee_schedule_for(network, policy):
    fam = NETWORKS[network]["family"]
    cap = int(policy["fee_cap_drops"][fam])
    if fam == "xrpl":
        return {"model": "flat", "per_tx_drops": 12, "cap_drops": cap}
    return {"model": "size-aware", "base_drops": 30, "per_byte": 3.6,
            "cap_drops": cap}

def fee_for_chunk(schedule, memo_raw_bytes):
    """Drops to pay for one chunk tx carrying memo_raw_bytes of MemoData."""
    if schedule["model"] == "flat":
        fee = int(schedule["per_tx_drops"])
    else:
        fee = math.ceil(schedule["base_drops"] + schedule["per_byte"] * memo_raw_bytes)
    if fee > int(schedule["cap_drops"]):
        raise Halt(f"fee schedule requires {fee} drops for a {memo_raw_bytes}-byte "
                   f"memo but the cap is {schedule['cap_drops']} drops — "
                   f"planning/running refuses rather than guessing")
    return fee

# ------------------------------------------------------------------ encryption (§8)
SCRYPT = {"n": 2 ** 17, "r": 8, "p": 1, "dklen": 32}

def _derive_key(passphrase, salt):
    return hashlib.scrypt(passphrase.encode(), salt=salt,
                          n=SCRYPT["n"], r=SCRYPT["r"], p=SCRYPT["p"],
                          dklen=SCRYPT["dklen"], maxmem=1024 * 1024 * 1024)

def encrypt_blob(blob, passphrase, salt=None, nonce=None):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = salt or os.urandom(16)
    nonce = nonce or os.urandom(12)
    ct = AESGCM(_derive_key(passphrase, salt)).encrypt(nonce, blob, None)
    info = {"encrypted": True,
            "kdf": {"name": "scrypt", "n": SCRYPT["n"], "r": SCRYPT["r"],
                    "p": SCRYPT["p"], "dklen": SCRYPT["dklen"]},
            "salt": salt.hex(), "nonce": nonce.hex(),
            "plaintext_sha256": hashlib.sha256(blob).hexdigest()}
    return ct, info

def decrypt_blob(ct, info, passphrase):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = _derive_key(passphrase, bytes.fromhex(info["salt"]))
    blob = AESGCM(key).decrypt(bytes.fromhex(info["nonce"]), ct, None)  # raises on wrong passphrase
    if hashlib.sha256(blob).hexdigest() != info["plaintext_sha256"]:
        raise Halt("decrypted plaintext hash does not match manifest plaintext_sha256")
    return blob

def get_passphrase():
    pw = os.environ.get("INSCRIBE_PASSPHRASE")
    if pw:
        return pw
    import getpass
    return getpass.getpass("Inscription passphrase: ")

# ------------------------------------------------------------------ plans (§2)
def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def plan_hash(plan):
    return hashlib.sha256(canonical(plan)).hexdigest()

def prepare_blob(file_path, encrypt, passphrase=None):
    """Return (blob_to_inscribe, manifest_extra, plaintext_sha256, size)."""
    raw = open(file_path, "rb").read()
    if encrypt:
        if not passphrase:
            raise Halt("--encrypt requires a passphrase (INSCRIBE_PASSPHRASE or prompt)")
        ct, info = encrypt_blob(raw, passphrase)
        return ct, info, info["plaintext_sha256"], len(raw)
    return raw, {}, hashlib.sha256(raw).hexdigest(), len(raw)

def build_plan(file_path, network, policy, encrypt=False, passphrase=None,
               description=""):
    check_network_allowed(network, policy)
    if network == "xahau-mainnet":
        # Spec §6: first Xahau mainnet plan must be priced from a live
        # threshold probe (which submits mainnet txs). That probe is out
        # of scope for the v0.2 testnet-proven build — refuse, don't guess.
        raise Halt("xahau-mainnet pricing requires the live fee-threshold probe "
                   "(spec §6) — not available in v0.2; refusing to guess a fee")
    file_path = os.path.abspath(file_path)
    if not os.path.exists(file_path):
        raise Halt(f"file not found: {file_path}")
    size = os.path.getsize(file_path)
    if size > int(policy["max_file_bytes"]):
        raise Halt(f"file is {size} bytes, policy max_file_bytes is "
                   f"{policy['max_file_bytes']} — plan refused")
    addr = wallet_address()
    blob, extra, _pt_hash, _sz = prepare_blob(file_path, encrypt, passphrase)
    payloads, manifest = build_chunks(blob, os.path.basename(file_path),
                                      description, extra=extra)
    schedule = fee_schedule_for(network, policy)
    fees = [fee_for_chunk(schedule, len(p)) for p in payloads]  # raises if over cap
    total_fee = sum(fees)
    asset = NETWORKS[network]["asset"]
    plan_cap_drops = int(float(policy["plan_total_cap"][asset]) * 1_000_000)
    if total_fee > plan_cap_drops:
        raise Halt(f"plan total fee {total_fee} drops exceeds policy plan_total_cap "
                   f"{policy['plan_total_cap'][asset]} {asset} ({plan_cap_drops} drops) — plan refused")
    plan = {"format": "inscribe-plan/1",
            "file": os.path.basename(file_path), "file_path": file_path,
            "file_sha256": manifest["sha256"],
            "plaintext_sha256": manifest.get("plaintext_sha256", manifest["sha256"]),
            "size_bytes": size,
            "inscribed_size_bytes": len(blob),
            "encrypted": bool(encrypt),
            "enc": extra if encrypt else None,
            "network": network, "wallet": addr,
            "chunk_data_bytes": CHUNK_DATA, "total_chunks": len(payloads),
            "fee_schedule": schedule, "per_chunk_fees_drops": fees,
            "total_fee_cap_drops": total_fee,
            "created_at": _now()}
    h = plan_hash(plan)
    env = {"plan": plan, "plan_hash": h}
    with open(_path("plans", h + ".json"), "w") as f:
        json.dump(env, f, indent=2)
    audit("plan_created", plan_hash=h, network=network, total_chunks=len(payloads),
          total_fee_drops=total_fee, file_sha256=plan["file_sha256"])
    return env

def load_plan(h):
    p = _path("plans", h + ".json")
    if not os.path.exists(p):
        raise Halt(f"no such plan: {h}")
    env = json.load(open(p))
    if plan_hash(env["plan"]) != env["plan_hash"] or env["plan_hash"] != h:
        raise Halt("plan envelope hash mismatch — plan file was modified; refusing")
    return env

# ------------------------------------------------------------------ approvals
def _approvals_file():
    return _path("approvals.json")

def record_approval(h):
    load_plan(h)  # must exist and verify
    p = _approvals_file()
    approvals = json.load(open(p)) if os.path.exists(p) else {}
    approvals[h] = {"approved_at": _now(),
                    "note": "recorded by inscribe-approve; the approval itself is the human's word in chat"}
    with open(p, "w") as f:
        json.dump(approvals, f, indent=2)
    audit("plan_approved", plan_hash=h)
    return approvals[h]

def is_approved(h):
    p = _approvals_file()
    if not os.path.exists(p):
        return False
    return h in json.load(open(p))

# ------------------------------------------------------------------ ledger IO
def client_for(network):
    for k in ("NO_PROXY", "no_proxy"):  # httpx chokes on bracketed IPv6 in NO_PROXY
        if k in os.environ:
            os.environ[k] = "localhost,127.0.0.1"
    from xrpl.clients import JsonRpcClient
    return JsonRpcClient(NETWORKS[network]["url"])

def scan_history(c, address):
    from xrpl.models.requests import AccountTx
    txs, marker = [], None
    while True:
        req = AccountTx(account=address, ledger_index_min=-1, ledger_index_max=-1,
                        limit=200, forward=False, **({"marker": marker} if marker else {}))
        r = c.request(req).result
        txs += r["transactions"]; marker = r.get("marker")
        if not marker:
            break
    return txs

def landed_chunks(txs, model_id):
    """Set of chunk indices (incl. 0=manifest) on-ledger for model_id,
    each verified against its own per-chunk hash."""
    landed = {}
    for e in txs:
        tx = e["tx_json"] if "tx_json" in e else e.get("tx", {})
        if tx.get("Account") is None:
            continue
        for m in tx.get("Memos", []):
            memo = m["Memo"]
            if memo.get("MemoType") != MEMO_TYPE.encode().hex().upper() or "MemoData" not in memo:
                continue
            try:
                u = unpack_chunk(bytes.fromhex(memo["MemoData"]))
            except Exception:
                continue
            if u is None or not u["hash_ok"] or u["model_id"] != model_id:
                continue
            landed[u["index"]] = u["data"]
    return landed

def missing_indices(total_chunks, landed):
    return [i for i in range(total_chunks) if i not in landed]

# ------------------------------------------------------------------ executor (§7)
def _account_info(c, addr):
    from xrpl.models.requests import AccountInfo
    return c.request(AccountInfo(account=addr, ledger_index="validated")).result["account_data"]

def _current_ledger(c):
    from xrpl.models.requests import ServerInfo
    return c.request(ServerInfo()).result["info"]["validated_ledger"]["seq"]

def execute_plan(h, max_batches=None):
    """Run (or resume) an approved plan. Returns a result dict.
    max_batches: stop cleanly after N validated batches (drill/testing)."""
    policy = load_policy()
    env = load_plan(h)
    plan = env["plan"]
    if not is_approved(h):
        raise Halt(f"plan {h} has no recorded approval — inscribe-approve it first")
    check_network_allowed(plan["network"], policy)
    # --- re-derive everything from the actual file (spec §2)
    if not os.path.exists(plan["file_path"]):
        raise Halt(f"plan file is gone: {plan['file_path']}")
    passphrase = get_passphrase() if plan["encrypted"] else None
    if plan["encrypted"]:
        # reproduce the exact ciphertext using the plan's salt/nonce
        raw = open(plan["file_path"], "rb").read()
        ct, _info = encrypt_blob(raw, passphrase,
                                 salt=bytes.fromhex(plan["enc"]["salt"]),
                                 nonce=bytes.fromhex(plan["enc"]["nonce"]))
        blob = ct
    else:
        blob = open(plan["file_path"], "rb").read()
    payloads, manifest = build_chunks(blob, plan["file"],
                                      extra=plan["enc"] or {})
    if manifest["sha256"] != plan["file_sha256"] or len(payloads) != plan["total_chunks"]:
        raise Halt("file no longer matches the approved plan (hash/chunk-count "
                   "mismatch) — build a new plan and get a new approval")
    fees = [fee_for_chunk(plan["fee_schedule"], len(p)) for p in payloads]
    if fees != plan["per_chunk_fees_drops"]:
        raise Halt("re-derived fees differ from the approved plan — new plan required")
    # --- policy re-check (spec §4: enforced at run time too)
    if plan["size_bytes"] > int(policy["max_file_bytes"]):
        raise Halt("plan file size exceeds current policy max_file_bytes")
    fam = NETWORKS[plan["network"]]["family"]
    if max(fees) > int(policy["fee_cap_drops"][fam]):
        raise Halt("plan per-tx fee exceeds current policy fee cap")
    asset = NETWORKS[plan["network"]]["asset"]
    if plan["total_fee_cap_drops"] > int(float(policy["plan_total_cap"][asset]) * 1_000_000):
        raise Halt("plan total fee exceeds current policy plan_total_cap")
    # --- wallet + balance + native-only checks (spec §3)
    wallet = load_wallet()
    if wallet.classic_address != plan["wallet"]:
        raise Halt("loaded wallet does not match the plan's wallet")
    c = client_for(plan["network"])
    info = _account_info(c, plan["wallet"])
    balance = int(info["Balance"])
    from xrpl.models.requests import AccountLines
    lines = c.request(AccountLines(account=plan["wallet"])).result.get("lines", [])
    nonzero = [l for l in lines if float(l["balance"]) != 0.0]
    if nonzero:
        raise Halt(f"wallet holds {len(nonzero)} non-native asset(s) — inscription "
                   f"wallets hold native funds only (spec §3); refusing")
    # --- resume by scan (spec §7): ledger is the source of truth
    model_id = bytes.fromhex(plan["file_sha256"])[:16]
    landed = landed_chunks(scan_history(c, plan["wallet"]), model_id)
    missing = missing_indices(plan["total_chunks"], landed)
    spent_before = sum(plan["per_chunk_fees_drops"][i] for i in landed)
    remaining_cost = sum(plan["per_chunk_fees_drops"][i] for i in missing)
    if balance - RESERVE_DROPS < remaining_cost:
        raise Halt(f"balance {balance} drops cannot cover remaining fees "
                   f"{remaining_cost} + reserve {RESERVE_DROPS} — fund the wallet")
    resumed = len(landed) > 0 and len(missing) > 0
    audit("run_resumed" if resumed else "run_started", plan_hash=h,
          chunks_landed=len(landed), chunks_remaining=len(missing))
    print(f"plan {h[:16]}… network={plan['network']} landed={len(landed)} "
          f"remaining={len(missing)} fees_spent_before={spent_before}")
    if not missing:
        audit("run_complete", plan_hash=h, total_chunks=plan["total_chunks"],
              total_fee_drops=spent_before, note="already fully on-ledger")
        return {"plan_hash": h, "status": "already_complete",
                "chunks_total": plan["total_chunks"], "chunks_landed": len(landed),
                "total_fee_drops": spent_before, "first_tx": None, "last_tx": None}
    # --- submit missing in batches
    from xrpl.models.transactions import AccountSet, Memo
    from xrpl.transaction import sign, submit
    from xrpl.utils import str_to_hex
    net = NETWORKS[plan["network"]]
    ckpt_path = _path("runs", h + ".json")
    ckpt = {"plan_hash": h, "batches": [], "first_tx": None, "last_tx": None,
            "fees_paid_this_process": 0}
    if os.path.exists(ckpt_path):
        ckpt = json.load(open(ckpt_path))
    batches_done = 0
    total_paid = spent_before
    idx = 0
    while idx < len(missing):
        if max_batches is not None and batches_done >= max_batches:
            audit("run_interrupted", plan_hash=h, reason="max_batches_reached",
                  chunks_landed=plan["total_chunks"] - (len(missing) - idx))
            _save_ckpt(ckpt_path, ckpt)
            return {"plan_hash": h, "status": "interrupted",
                    "chunks_total": plan["total_chunks"],
                    "chunks_landed": plan["total_chunks"] - (len(missing) - idx),
                    "total_fee_drops": total_paid,
                    "first_tx": ckpt["first_tx"], "last_tx": ckpt["last_tx"]}
        batch = missing[idx:idx + BATCH_SIZE]
        seq0 = _account_info(c, plan["wallet"])["Sequence"]
        lls = _current_ledger(c) + 400
        fee_map = {ci: plan["per_chunk_fees_drops"][ci] for ci in batch}
        results = _submit_batch(c, wallet, plan, batch, payloads, fee_map, seq0, lls,
                                sign, submit, AccountSet, Memo, str_to_hex, net)
        bad = [r for r in results if not r["ok"]]
        if bad:
            audit("run_halted", plan_hash=h, reason=f"batch rejected: {bad[0]}")
            _save_ckpt(ckpt_path, ckpt)
            raise Halt(f"batch submission failed: {bad[0]} — run halted; "
                       f"resume re-scans the ledger and submits only what's missing")
        batch_fees = sum(r["fee"] for r in results)
        total_paid += batch_fees
        if total_paid > plan["total_fee_cap_drops"]:
            audit("run_halted", plan_hash=h, reason="total fee would exceed plan cap")
            raise Halt("total fees paid exceed the approved plan's total_fee_cap_drops")
        # wait for the batch's last sequence to validate
        _wait_sequence(c, plan["wallet"], seq0 + len(batch))
        ckpt["batches"].append({"chunks": batch, "fees_drops": batch_fees,
                                 "at": _now()})
        ckpt["first_tx"] = ckpt["first_tx"] or results[0]["hash"]
        ckpt["last_tx"] = results[-1]["hash"]
        ckpt["fees_paid_this_process"] += batch_fees
        _save_ckpt(ckpt_path, ckpt)
        audit("batch_validated", plan_hash=h, count=len(batch), fees_drops=batch_fees)
        print(f"batch validated: {len(batch)} chunks, {batch_fees} drops "
              f"(total paid {total_paid})")
        idx += BATCH_SIZE
        batches_done += 1
    # --- final verification by fresh scan
    landed = landed_chunks(scan_history(c, plan["wallet"]), model_id)
    still = missing_indices(plan["total_chunks"], landed)
    if still:
        raise Halt(f"after submission, chunks still missing on-ledger: {still[:10]}…")
    audit("run_complete", plan_hash=h, total_chunks=plan["total_chunks"],
          total_fee_drops=total_paid, first_tx=ckpt["first_tx"], last_tx=ckpt["last_tx"])
    return {"plan_hash": h, "status": "complete",
            "chunks_total": plan["total_chunks"], "chunks_landed": len(landed),
            "total_fee_drops": total_paid,
            "first_tx": ckpt["first_tx"], "last_tx": ckpt["last_tx"]}

def _save_ckpt(path, ckpt):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(ckpt, f, indent=2)
    os.replace(tmp, path)

def _submit_batch(c, wallet, plan, batch, payloads, fee_map, seq0, lls,
                  sign, submit, AccountSet, Memo, str_to_hex, net):
    """Sign a batch with contiguous sequences and submit in parallel.
    On telINSUF_FEE_P, escalate that tx's fee (x2) within schedule+cap
    and retry once (spec §6); anything else is a hard failure."""
    def build(ci, fee, seq):
        kw = {"account": plan["wallet"], "sequence": seq, "fee": str(fee),
              "last_ledger_sequence": lls,
              "memos": [Memo(memo_type=str_to_hex(MEMO_TYPE),
                             memo_data=payloads[ci].hex().upper())]}
        if net["network_id"]:
            kw["network_id"] = net["network_id"]
        return sign(AccountSet(**kw), wallet)
    results = [None] * len(batch)
    def work(k):
        ci = batch[k]
        fee = fee_map[ci]
        stx = build(ci, fee, seq0 + k)
        r = submit(stx, c).result
        eng = r.get("engine_result")
        if eng == "telINSUF_FEE_P":
            cap = int(plan["fee_schedule"]["cap_drops"])
            fee2 = min(cap, fee * 2)
            if fee2 > fee:
                r = submit(build(ci, fee2, seq0 + k), c).result
                eng = r.get("engine_result"); fee = fee2
        # terPRE_SEQ is provisional, NOT a rejection: measured live
        # (spike rate test + v0.2 run (a)) — the node holds the tx and
        # applies it when its predecessor lands; all such txs validated.
        # The post-batch sequence wait + final history scan are the
        # real verification that every chunk actually landed.
        results[k] = {"chunk": ci, "fee": fee,
                      "engine_result": eng,
                      "hash": r.get("tx_json", {}).get("hash"),
                      "ok": eng in ("tesSUCCESS", "terQUEUED", "terPRE_SEQ")}
    threads = []
    sem = threading.Semaphore(WORKERS)
    def guarded(k):
        with sem:
            try:
                work(k)
            except Exception as e:
                results[k] = {"chunk": batch[k], "fee": fee_map[batch[k]],
                              "engine_result": f"EXCEPTION:{str(e)[:100]}",
                              "hash": None, "ok": False}
    threads = [threading.Thread(target=guarded, args=(k,)) for k in range(len(batch))]
    for t in threads: t.start()
    for t in threads: t.join()
    return results

def _wait_sequence(c, addr, target_seq, timeout=240):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if _account_info(c, addr)["Sequence"] >= target_seq:
            return
        time.sleep(1.5)
    raise Halt(f"sequence did not reach {target_seq} within {timeout}s — "
               f"possible sequence gap; resume will re-scan and retry")
