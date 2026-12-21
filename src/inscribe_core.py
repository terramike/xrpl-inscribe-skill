"""inscribe_core — shared core for the autopilot programs
(inscribe-plan / inscribe-approve / inscribe-run).

v0.2.1 — implements docs/FIX-SPEC-V021.md (SOL audit clearance):
  - fee-BAND plans (inscribe-plan/2): per-tx base + max, worst-case
    total; approval binds the worst case; the cumulative budget is
    enforced BEFORE every signature (H-01)
  - plans commit to the exact ordered memo payloads (chunk hashes);
    strict plan schema validation at execution (audit §2)
  - provenance: resume/fetch accept chunks only from the inscription
    wallet's own validated tesSUCCESS AccountSet txs, compared
    byte-for-byte against the approved payloads (H-02)
  - signed policy + signed go-live authorization under a human-held
    Ed25519 policy key; INSCRIBE_HOME honored only in test mode,
    which hard-refuses mainnet (H-03)
  - one wallet per network; per-tx reconciliation by hash with
    actual-fee accounting; executor lock; per-batch policy/balance/
    reserve rechecks; live reserve math (audit §3)
  - encryption: plaintext hash verified before re-encryption,
    manifest metadata bound as GCM AAD, KDF params validated (§4)
  - executor-level xahau-mainnet refusal (§5a); wallet purity with
    paginated trustlines, fail-closed RPC, NFT check (§5b)

State home: ~/.inscribe/ — the INSCRIBE_HOME override exists ONLY for
isolated test environments (INSCRIBE_TEST_MODE=1) and test mode
hard-refuses all mainnet networks and non-test policy keys.
"""
import hashlib, json, math, os, sys, threading, time
from datetime import datetime, timezone
from decimal import Decimal

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xrpl_inscribe import (build_chunks_v2, unpack_chunk, collect_chunks,
                           validated_fees_for_model, validate_manifest,
                           canonical_json, manifest_sha256, inscription_id,
                           CHUNK_DATA, HEADER_LEN)

# ------------------------------------------------------------------ state
def test_mode():
    return os.environ.get("INSCRIBE_TEST_MODE") == "1"

def home():
    h = os.environ.get("INSCRIBE_HOME")
    if h:
        if not test_mode():
            raise Halt("INSCRIBE_HOME override is honored only with "
                       "INSCRIBE_TEST_MODE=1 (isolated test environments "
                       "only — audit H-03)")
        return h
    return os.path.join(os.path.expanduser("~"), ".inscribe")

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
BATCH_SIZE = 50
WORKERS = 16
MAX_ROUNDS = 4
LEDGER_WINDOW = 200          # LastLedgerSequence = current + this
RECONCILE_TIMEOUT_S = 150

class Halt(Exception):
    """Any condition that must stop a run/plan cleanly."""

# ------------------------------------------------------------------ audit
def audit(event, **fields):
    rec = {"ts": _now(), "event": event}
    rec.update(fields)
    with open(_path("audit.log"), "a") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")

# ------------------------------------------------------------- policy key
def policy_key_path():
    return _path("policy_key.json")

def load_policy_key():
    """The installed policy PUBLIC key record, or None. Test-mode homes
    may only carry test keys; production homes refuse test keys (H-03)."""
    p = policy_key_path()
    if not os.path.exists(p):
        return None
    rec = json.load(open(p))
    kid = rec.get("key_id", "")
    if test_mode() and not kid.startswith("test-"):
        raise Halt(f"policy key '{kid}' is not a test key — test mode "
                   f"refuses production policy keys")
    if not test_mode() and kid.startswith("test-"):
        raise Halt(f"policy key '{kid}' is a TEST key — refused outside "
                   f"test mode")
    return rec

def generate_policy_key(key_id):
    """Generate an Ed25519 policy keypair. Returns (public_record,
    private_key_hex). The private key is shown ONCE by the caller and
    never stored on this machine."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    from cryptography.hazmat.primitives import serialization
    if os.path.exists(policy_key_path()):
        raise Halt("a policy key is already installed in this home — refusing to overwrite")
    if test_mode() and not key_id.startswith("test-"):
        raise Halt("test mode policy keys must use a 'test-' key_id")
    if not test_mode() and key_id.startswith("test-"):
        raise Halt("test keys are refused outside test mode")
    sk = Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw,
                                       serialization.PublicFormat.Raw)
    rec = {"key_id": key_id, "alg": "ed25519", "public_key_hex": pub.hex(),
           "installed_at": _now()}
    with open(policy_key_path(), "w") as f:
        json.dump(rec, f, indent=2)
    priv = sk.private_bytes(serialization.Encoding.Raw,
                            serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())
    audit("policy_key_installed", key_id=key_id)
    return rec, priv.hex()

def _ed25519_verify(pub_hex, msg, sig_hex):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey)
    from cryptography.exceptions import InvalidSignature
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(sig_hex), msg)
        return True
    except (InvalidSignature, ValueError):
        return False

def sign_policy_payload(private_key_hex, policy):
    """Sign a policy dict's canonical form. Used by tests/drills with
    throwaway keys; Mike signs with the offline helper (tools/)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    return sk.sign(canonical_json(policy)).hex()

# ------------------------------------------------------------------ policy
def _policy_path():
    return _path("policy.json")

def load_policy_envelope():
    """Raw on-disk policy envelope. Accepts the legacy v0.2 plain-dict
    file (treated as an unsigned policy)."""
    p = _policy_path()
    if not os.path.exists(p):
        save_policy_envelope(json.loads(json.dumps(DEFAULT_POLICY)))
        return {"policy": json.loads(json.dumps(DEFAULT_POLICY)),
                "signature": None, "key_id": None}
    raw = json.load(open(p))
    if "policy" in raw:      # envelope form
        return {"policy": raw["policy"], "signature": raw.get("signature"),
                "key_id": raw.get("key_id")}
    return {"policy": raw, "signature": None, "key_id": None}  # legacy v0.2

def save_policy_envelope(policy, signature=None, key_id=None):
    p = _policy_path()
    tmp = p + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"policy": policy, "signature": signature,
                   "key_id": key_id}, f, indent=2, sort_keys=True)
    os.replace(tmp, p)

def _clamp_caps(policy):
    """An UNSIGNED policy under an installed policy key can only tighten
    caps relative to the built-in defaults — never loosen them."""
    pol = json.loads(json.dumps(policy))
    d = DEFAULT_POLICY
    pol["max_file_bytes"] = min(int(pol["max_file_bytes"]), d["max_file_bytes"])
    for fam in d["fee_cap_drops"]:
        pol["fee_cap_drops"][fam] = min(int(pol["fee_cap_drops"][fam]),
                                        d["fee_cap_drops"][fam])
    for asset in d["plan_total_cap"]:
        if Decimal(str(pol["plan_total_cap"][asset])) > Decimal(d["plan_total_cap"][asset]):
            pol["plan_total_cap"][asset] = d["plan_total_cap"][asset]
    return pol

def effective_policy():
    """Load policy and enforce the trust boundary (H-03). Returns
    (policy_dict, info). Rules:
      - a signature, when present, must verify against the installed
        policy key — invalid signature = refuse everything;
      - network_lock == 'mainnet' is honored ONLY under a valid
        signature from the installed key;
      - unsigned policy + installed key: caps clamped to defaults;
      - unsigned policy + no key: legacy mode (testnet only)."""
    env = load_policy_envelope()
    policy = env["policy"]
    key = load_policy_key()
    if env["signature"]:
        if key is None:
            if policy.get("network_lock") == "mainnet":
                raise Halt("policy carries a signature and a mainnet lock, "
                           "but no policy key is installed to verify it — refusing")
            return policy, {"signed": False, "unverifiable_signature": True}
        if env["key_id"] != key["key_id"]:
            raise Halt(f"policy was signed by key '{env['key_id']}' but the "
                       f"installed policy key is '{key['key_id']}' — refusing")
        if not _ed25519_verify(key["public_key_hex"], canonical_json(policy),
                                env["signature"]):
            raise Halt("POLICY SIGNATURE INVALID — the policy file was "
                       "altered after signing; refusing everything")
        return policy, {"signed": True, "key_id": key["key_id"]}
    # unsigned policy
    if policy.get("network_lock") == "mainnet":
        raise Halt("policy claims a mainnet lock WITHOUT a policy-key "
                   "signature — mainnet authorization requires Mike's "
                   "signature (H-03); refusing")
    if key is not None:
        return _clamp_caps(policy), {"signed": False, "clamped": True}
    return policy, {"signed": False, "legacy": True}

def load_policy():
    return effective_policy()[0]

def propose_policy(new_policy):
    """Write a pending policy proposal (agent may propose; only Mike's
    signature makes it effective). Returns (proposal_path, hash)."""
    pp = _path("policy.proposal.json")
    with open(pp, "w") as f:
        json.dump({"policy": new_policy}, f, indent=2, sort_keys=True)
    h = hashlib.sha256(canonical_json(new_policy)).hexdigest()
    audit("policy_proposed", proposal_hash=h,
          network_lock=new_policy.get("network_lock"))
    return pp, h

def install_proposal(signature_hex):
    """Verify Mike's signature over the pending proposal and install it
    as the policy. This is the ONLY path that can make a mainnet lock
    or raised caps effective."""
    key = load_policy_key()
    if key is None:
        raise Halt("no policy key installed — a signed policy cannot be "
                   "verified; run the policy-key ceremony first")
    pp = _path("policy.proposal.json")
    if not os.path.exists(pp):
        raise Halt("no pending policy proposal — run policy-propose / live first")
    new_policy = json.load(open(pp))["policy"]
    if not _ed25519_verify(key["public_key_hex"], canonical_json(new_policy),
                            signature_hex):
        raise Halt("signature does not verify against the installed policy "
                   "key for this proposal — NOT installed")
    save_policy_envelope(new_policy, signature=signature_hex,
                         key_id=key["key_id"])
    os.remove(pp)
    audit("policy_installed", key_id=key["key_id"],
          network_lock=new_policy.get("network_lock"))
    return new_policy

def relock():
    """Instant relock to testnet (safe direction — no signature needed;
    an unsigned testnet policy can never authorize mainnet)."""
    env = load_policy_envelope()
    policy = env["policy"]
    policy["network_lock"] = "testnet"
    save_policy_envelope(policy)   # signature dropped: lock is testnet
    audit("network_read_only")
    return policy

def check_network_allowed(network, policy):
    if network not in NETWORKS:
        raise Halt(f"unknown network: {network}")
    if test_mode() and NETWORKS[network]["mainnet"]:
        raise Halt(f"TEST MODE: mainnet network {network} is hard-refused")
    if NETWORKS[network]["mainnet"] and policy.get("network_lock") != "mainnet":
        raise Halt(f"network {network} is MAINNET and the network lock is "
                   f"'{policy.get('network_lock')}' — a signed go-live "
                   f"authorization is required before mainnet work")

# ------------------------------------------------------------------ wallet
def wallet_path(network):
    return _path(f"wallet-{network}.json")

def _migrate_legacy_wallet(network):
    """v0.2 kept a single wallet.json (used on both testnets). It becomes
    the xrpl-testnet wallet file; other networks get fresh wallets."""
    legacy = _path("wallet.json")
    if network == "xrpl-testnet" and os.path.exists(legacy) \
            and not os.path.exists(wallet_path(network)):
        data = open(legacy, "rb").read()
        fd = os.open(wallet_path(network), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(wallet_path(network), 0o600)
        audit("wallet_migrated", network=network,
              address=json.loads(data)["address"])

def wallet_address(network):
    _migrate_legacy_wallet(network)
    p = wallet_path(network)
    if not os.path.exists(p):
        raise Halt(f"no wallet for {network} — run "
                   f"`inscribe-run wallet-create --network {network}` first")
    return json.load(open(p))["address"]

def create_wallet(network):
    if test_mode() and NETWORKS[network]["mainnet"]:
        raise Halt("TEST MODE: mainnet wallet creation is refused")
    _migrate_legacy_wallet(network)
    p = wallet_path(network)
    if os.path.exists(p):
        raise Halt(f"wallet for {network} already exists at {p} — refusing to overwrite")
    from xrpl.wallet import Wallet
    w = Wallet.create()
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"address": w.classic_address, "seed": w.seed,
                   "network": network, "created_at": _now(),
                   "purpose": "xrpl-inscribe dedicated wallet"}, f)
    os.chmod(p, 0o600)
    audit("wallet_created", network=network, address=w.classic_address)
    return w

def load_wallet(network):
    _migrate_legacy_wallet(network)
    p = wallet_path(network)
    if not os.path.exists(p):
        raise Halt(f"no wallet for {network} — run "
                   f"`inscribe-run wallet-create --network {network}` first")
    mode = oct(os.stat(p).st_mode)[-3:]
    if mode != "600":
        raise Halt(f"wallet file mode is {mode}, must be 600 — refusing to load seed")
    from xrpl.wallet import Wallet
    d = json.load(open(p))
    w = Wallet.from_seed(d["seed"])
    if w.classic_address != d["address"]:
        raise Halt("wallet seed does not derive the stored address — refusing")
    return w

# ------------------------------------------------------------------ fees
def fee_band_compute(network, cap_drops, memo_lengths,
                     base_override=None, max_override=None):
    """The fee band for a set of memo payloads (FIX-SPEC H-01 ruling).

    XRPL: flat base 12 drops. Xahau: size-aware base
    ceil(30 + 3.6 x memo_bytes) (measured, never median_fee).
    Band max: flat -> base x4; size-aware -> base x1.25; both bounded
    by the policy per-tx cap. Overrides exist for drills and are
    recorded verbatim in the plan."""
    fam = NETWORKS[network]["family"]
    bases = []
    for ln in memo_lengths:
        if base_override is not None:
            b = int(base_override)
        elif fam == "xrpl":
            b = 12
        else:
            b = math.ceil(30 + 3.6 * ln)
        if b > cap_drops:
            raise Halt(f"fee schedule requires {b} drops for a {ln}-byte memo "
                       f"but the policy cap is {cap_drops} drops — refusing "
                       f"rather than guessing")
        bases.append(b)
    maxes = []
    for b in bases:
        if max_override is not None:
            m = int(max_override)
        elif fam == "xrpl":
            m = min(cap_drops, b * 4)
        else:
            m = min(cap_drops, math.ceil(b * 1.25))
        if m > cap_drops:
            raise Halt(f"band max {m} drops exceeds the policy fee cap "
                       f"{cap_drops} drops")
        maxes.append(m)
    return {"model": "flat" if fam == "xrpl" else "size-aware",
            "base_drops": 12 if fam == "xrpl" else None,
            "per_byte": None if fam == "xrpl" else 3.6,
            "base_override": base_override, "max_override": max_override,
            "cap_drops": int(cap_drops),
            "per_chunk_base_fees": bases, "per_chunk_max_fees": maxes,
            "band_max_drops": max(maxes) if maxes else 0,
            "worst_case_total_drops": sum(maxes)}

def fee_band_for(network, policy, memo_lengths, **kw):
    fam = NETWORKS[network]["family"]
    return fee_band_compute(network, int(policy["fee_cap_drops"][fam]),
                            memo_lengths, **kw)

# ------------------------------------------------------------------ encryption
SCRYPT = {"n": 2 ** 17, "r": 8, "p": 1, "dklen": 32}
ACCEPTED_KDF = {"name": "scrypt", "n": SCRYPT["n"], "r": SCRYPT["r"],
                "p": SCRYPT["p"], "dklen": SCRYPT["dklen"]}

def _derive_key(passphrase, salt, kdf=SCRYPT):
    return hashlib.scrypt(passphrase.encode(), salt=salt,
                          n=kdf["n"], r=kdf["r"], p=kdf["p"],
                          dklen=kdf["dklen"], maxmem=1024 * 1024 * 1024)

def _enc_aad(fmt, enc):
    """Canonical associated data binding the manifest's encryption
    metadata into the GCM tag (audit §4.2)."""
    return canonical_json({"aad": "xrpl-inscribe-enc/1", "format": fmt,
                           "kdf": enc["kdf"], "salt": enc["salt"],
                           "nonce": enc["nonce"],
                           "plaintext_sha256": enc["plaintext_sha256"]})

def encrypt_inscription(blob, passphrase, salt=None, nonce=None):
    """Encrypt a whole file for an XMDL/2 inscription. Returns
    (ciphertext, enc_info-for-manifest). Deterministic when salt and
    nonce are supplied (executor re-derivation) — callers MUST have
    verified the plaintext hash first (audit §4.1)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = salt or os.urandom(16)
    nonce = nonce or os.urandom(12)
    enc = {"encrypted": True, "kdf": dict(ACCEPTED_KDF),
           "salt": salt.hex(), "nonce": nonce.hex(),
           "plaintext_sha256": hashlib.sha256(blob).hexdigest()}
    ct = AESGCM(_derive_key(passphrase, salt)).encrypt(
        nonce, blob, _enc_aad("XMDL/2", enc))
    return ct, enc

def decrypt_inscription(ct, manifest, passphrase):
    """Decrypt an inscription blob using its manifest. Validates the
    declared KDF parameters against the accepted set BEFORE deriving
    (audit §4.2), authenticates manifest metadata via AAD (XMDL/2),
    and verifies the plaintext hash. XMDL/1 inscriptions (v0.2) used
    no AAD and remain decryptable."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    kdf = manifest.get("kdf")
    if kdf != ACCEPTED_KDF:
        raise Halt(f"manifest declares KDF parameters outside the accepted "
                   f"set ({kdf!r}) — refusing to derive a key")
    salt = bytes.fromhex(manifest["salt"]); nonce = bytes.fromhex(manifest["nonce"])
    if len(salt) != 16 or len(nonce) != 12:
        raise Halt("manifest salt/nonce have unexpected lengths — refusing")
    fmt = manifest.get("format")
    aad = None if fmt == "XMDL/1" else _enc_aad(fmt, manifest)
    key = _derive_key(passphrase, salt, kdf)
    blob = AESGCM(key).decrypt(nonce, ct, aad)  # raises on wrong passphrase/tamper
    if hashlib.sha256(blob).hexdigest() != manifest["plaintext_sha256"]:
        raise Halt("decrypted plaintext hash does not match manifest plaintext_sha256")
    return blob

def get_passphrase():
    pw = os.environ.get("INSCRIBE_PASSPHRASE")
    if pw:
        return pw
    import getpass
    return getpass.getpass("Inscription passphrase: ")

# ------------------------------------------------------------------ plans
def canonical(obj):
    return canonical_json(obj)

def plan_hash(plan):
    return hashlib.sha256(canonical_json(plan)).hexdigest()

def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)

def validate_plan_schema(plan):
    """Strict schema validation of an inscribe-plan/2 (audit §2):
    exact field types, integer-denominated fees, internal consistency
    of the fee band and payload binding."""
    def bad(msg):
        raise Halt(f"plan schema invalid: {msg}")
    if not isinstance(plan, dict):
        bad("plan is not an object")
    if plan.get("format") != "inscribe-plan/2":
        bad(f"format is {plan.get('format')!r}, expected 'inscribe-plan/2' "
            f"(legacy v0.2 plans must be rebuilt)")
    for k in ("file", "file_path", "network", "wallet", "created_at"):
        if not isinstance(plan.get(k), str) or not plan[k]:
            bad(f"{k} must be a non-empty string")
    if plan["network"] not in NETWORKS:
        bad(f"unknown network {plan['network']!r}")
    for k in ("file_sha256", "plaintext_sha256", "manifest_sha256"):
        v = plan.get(k)
        if not isinstance(v, str) or len(v) != 64:
            bad(f"{k} must be 64 hex chars")
        try:
            bytes.fromhex(v)
        except ValueError:
            bad(f"{k} is not hex")
    if plan.get("inscription_id") != f"{plan['file_sha256']}:{plan['manifest_sha256']}":
        bad("inscription_id does not match file_sha256:manifest_sha256")
    for k in ("size_bytes", "inscribed_size_bytes", "total_chunks"):
        if not _is_int(plan.get(k)) or plan[k] < 0:
            bad(f"{k} must be a non-negative integer")
    if plan["total_chunks"] < 1:
        bad("total_chunks must be >= 1")
    if plan["chunk_data_bytes"] != CHUNK_DATA:
        bad("chunk_data_bytes mismatch")
    if not isinstance(plan.get("encrypted"), bool):
        bad("encrypted must be a boolean")
    if plan["encrypted"] and not isinstance(plan.get("enc"), dict):
        bad("encrypted plan must carry enc metadata")
    if not plan["encrypted"] and plan.get("enc") is not None:
        bad("unencrypted plan must have enc = null")
    if not isinstance(plan.get("description", ""), str):
        bad("description must be a string")
    ch = plan.get("chunk_hashes")
    if not isinstance(ch, list) or len(ch) != plan["total_chunks"]:
        bad("chunk_hashes must list exactly total_chunks payload hashes")
    for x in ch:
        if not isinstance(x, str) or len(x) != 64:
            bad("chunk_hashes entries must be 64 hex chars")
    band = plan.get("fee_band")
    if not isinstance(band, dict):
        bad("fee_band missing")
    for k in ("per_chunk_base_fees", "per_chunk_max_fees"):
        v = band.get(k)
        if not isinstance(v, list) or len(v) != plan["total_chunks"]:
            bad(f"fee_band.{k} must list exactly total_chunks integers")
        if any(not _is_int(x) or x < 0 for x in v):
            bad(f"fee_band.{k} must be non-negative integers (drops)")
    if not _is_int(band.get("band_max_drops")) \
            or band["band_max_drops"] != max(band["per_chunk_max_fees"]):
        bad("fee_band.band_max_drops inconsistent with per_chunk_max_fees")
    if not _is_int(band.get("cap_drops")) or band["cap_drops"] < band["band_max_drops"]:
        bad("fee_band.cap_drops inconsistent")
    if any(m > band["cap_drops"] for m in band["per_chunk_max_fees"]):
        bad("a per-chunk band max exceeds fee_band.cap_drops")
    if not _is_int(plan.get("worst_case_total_drops")) \
            or plan["worst_case_total_drops"] != sum(band["per_chunk_max_fees"]):
        bad("worst_case_total_drops != sum(per_chunk_max_fees)")
    if plan.get("created_ledger_seq") is not None \
            and not _is_int(plan["created_ledger_seq"]):
        bad("created_ledger_seq must be an integer or null")
    return plan

def prepare_blob(file_bytes, encrypt, passphrase=None):
    """Return (blob_to_inscribe, manifest_extra, plaintext_sha256)."""
    pt_hash = hashlib.sha256(file_bytes).hexdigest()
    if encrypt:
        if not passphrase:
            raise Halt("--encrypt requires a passphrase (INSCRIBE_PASSPHRASE or prompt)")
        ct, info = encrypt_inscription(file_bytes, passphrase)
        return ct, info, pt_hash
    return file_bytes, {}, pt_hash

def build_plan(file_path, network, policy, encrypt=False, passphrase=None,
               description="", fee_base_override=None, fee_max_override=None,
               created_ledger_seq=None):
    check_network_allowed(network, policy)
    if network == "xahau-mainnet":
        # AUTOPILOT-SPEC §6 deviation (a): Xahau mainnet pricing needs the
        # live fee-threshold probe, which is separately authorized work.
        raise Halt("xahau-mainnet pricing requires the live fee-threshold "
                   "probe (separately authorized) — refusing to guess a fee")
    file_path = os.path.abspath(file_path)
    if not os.path.exists(file_path):
        raise Halt(f"file not found: {file_path}")
    raw = open(file_path, "rb").read()          # read ONCE; enforce on these bytes
    size = len(raw)
    if size > int(policy["max_file_bytes"]):
        raise Halt(f"file is {size} bytes, policy max_file_bytes is "
                   f"{policy['max_file_bytes']} — plan refused")
    addr = wallet_address(network)
    blob, extra, pt_hash = prepare_blob(raw, encrypt, passphrase)
    payloads, manifest = build_chunks_v2(blob, os.path.basename(file_path),
                                         description, extra=extra)
    band = fee_band_for(network, policy, [len(p) for p in payloads],
                        base_override=fee_base_override,
                        max_override=fee_max_override)
    asset = NETWORKS[network]["asset"]
    plan_cap_drops = int(Decimal(str(policy["plan_total_cap"][asset])) * 1_000_000)
    if band["band_max_drops"] > int(policy["fee_cap_drops"][NETWORKS[network]["family"]]):
        raise Halt("band max exceeds the policy per-tx fee cap — plan refused")
    if band["worst_case_total_drops"] > plan_cap_drops:
        raise Halt(f"plan worst-case total {band['worst_case_total_drops']} drops "
                   f"exceeds policy plan_total_cap {policy['plan_total_cap'][asset]} "
                   f"{asset} ({plan_cap_drops} drops) — plan refused")
    plan = {"format": "inscribe-plan/2",
            "file": os.path.basename(file_path), "file_path": file_path,
            "file_sha256": manifest["sha256"],
            "plaintext_sha256": pt_hash,
            "size_bytes": size,
            "inscribed_size_bytes": len(blob),
            "encrypted": bool(encrypt),
            "enc": extra if encrypt else None,
            "description": description,
            "network": network, "wallet": addr,
            "chunk_data_bytes": CHUNK_DATA, "total_chunks": len(payloads),
            "chunk_hashes": [hashlib.sha256(p).hexdigest() for p in payloads],
            "manifest_sha256": manifest["manifest_sha256"],
            "inscription_id": inscription_id(manifest),
            "fee_band": band,
            "worst_case_total_drops": band["worst_case_total_drops"],
            "created_ledger_seq": created_ledger_seq,
            "created_at": _now()}
    validate_plan_schema(plan)
    h = plan_hash(plan)
    env = {"plan": plan, "plan_hash": h}
    with open(_path("plans", h + ".json"), "w") as f:
        json.dump(env, f, indent=2)
    audit("plan_created", plan_hash=h, network=network,
          total_chunks=len(payloads),
          worst_case_total_drops=band["worst_case_total_drops"],
          file_sha256=plan["file_sha256"])
    return env

def load_plan(h):
    p = _path("plans", h + ".json")
    if not os.path.exists(p):
        raise Halt(f"no such plan: {h}")
    env = json.load(open(p))
    if plan_hash(env["plan"]) != env["plan_hash"] or env["plan_hash"] != h:
        raise Halt("plan envelope hash mismatch — plan file was modified; refusing")
    return env

def load_plan_checked(h):
    env = load_plan(h)
    validate_plan_schema(env["plan"])
    return env

# ------------------------------------------------------------------ approvals
def _approvals_file():
    return _path("approvals.json")

def record_approval(h):
    load_plan_checked(h)  # must exist, verify, and be schema-valid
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

def _rpc(c, req, what):
    """Fail-closed RPC: any transport/RPC error becomes a Halt."""
    try:
        return c.request(req).result
    except Halt:
        raise
    except Exception as e:
        raise Halt(f"RPC failed during {what}: {type(e).__name__}: {str(e)[:160]}")

def scan_history(c, address):
    from xrpl.models.requests import AccountTx
    txs, marker = [], None
    while True:
        req = AccountTx(account=address, ledger_index_min=-1, ledger_index_max=-1,
                        limit=200, forward=True, **({"marker": marker} if marker else {}))
        r = _rpc(c, req, "account_tx scan")
        txs += r["transactions"]; marker = r.get("marker")
        if not marker:
            break
    return txs

def server_info(c):
    from xrpl.models.requests import ServerInfo
    return _rpc(c, ServerInfo(), "server_info")["info"]

def complete_ledgers_range(c):
    raw = server_info(c).get("complete_ledgers", "")
    try:
        lo, hi = raw.split("-")
        return int(lo), int(hi)
    except Exception:
        raise Halt(f"node did not report a parseable complete_ledgers range ({raw!r})")

def check_history_coverage(c, floor_ledger):
    """Resume/fetch refuse when the node cannot prove its validated
    history covers the inscription window (audit §6)."""
    if floor_ledger is None:
        return
    lo, hi = complete_ledgers_range(c)
    if lo > floor_ledger:
        raise Halt(f"node's complete_ledgers starts at {lo}, after the "
                   f"plan's creation ledger {floor_ledger} — history may be "
                   f"truncated; refusing to trust this scan")

def _account_info(c, addr):
    from xrpl.models.requests import AccountInfo
    return _rpc(c, AccountInfo(account=addr, ledger_index="validated"),
                "account_info")["account_data"]

def reserve_drops(c, addr):
    """Live reserve requirement: (base + owner_reserve x OwnerCount),
    read from the network at run time (audit §3)."""
    info = server_info(c)
    led = info["validated_ledger"]
    base = led.get("reserve_base_xrp", led.get("reserve_base_xahau"))
    inc = led.get("reserve_inc_xrp", led.get("reserve_inc_xahau"))
    if base is None or inc is None:
        base, inc = Decimal("1"), Decimal("0.2")   # documented fallback
    owner_count = int(_account_info(c, addr).get("OwnerCount", 0))
    drops = (Decimal(str(base)) + Decimal(str(inc)) * owner_count) * 1_000_000
    return int(drops)

def check_wallet_purity(c, addr, mainnet):
    """Dedicated-wallet purity (audit §5b): paginated trustline scan and
    NFT check, fail-closed on RPC error. Any nonzero IOU balance or held
    NFT refuses MAINNET runs and is reported on testnet runs."""
    from xrpl.models.requests import AccountLines, AccountNFTs
    lines, marker = [], None
    while True:
        req = AccountLines(account=addr, limit=200,
                           **({"marker": marker} if marker else {}))
        r = _rpc(c, req, "account_lines (purity)")
        lines += r.get("lines", []); marker = r.get("marker")
        if not marker:
            break
    nonzero = [l for l in lines if Decimal(str(l["balance"])) != 0]
    nfts, marker, nft_err = [], None, None
    while True:
        req = AccountNFTs(account=addr, limit=100,
                          **({"marker": marker} if marker else {}))
        try:
            r = c.request(req).result
        except Exception as e:
            nft_err = f"{type(e).__name__}: {str(e)[:120]}"
            break
        nfts += r.get("account_nfts", []); marker = r.get("marker")
        if not marker:
            break
    if nft_err and mainnet:
        raise Halt(f"NFT purity check failed on mainnet (fail-closed): {nft_err}")
    report = {"trustlines_total": len(lines),
              "nonzero_trustlines": len(nonzero),
              "nfts_held": len(nfts),
              "nft_check_error": nft_err}
    if mainnet and (nonzero or nfts):
        raise Halt(f"wallet is not pure: {len(nonzero)} nonzero trustline(s), "
                   f"{len(nfts)} NFT(s) — inscription wallets hold native "
                   f"funds only; refusing mainnet run")
    if nonzero or nfts:
        print(f"purity note: wallet holds {len(nonzero)} nonzero trustline(s) "
              f"and {len(nfts)} NFT(s) (reported; testnet run continues)")
    return report

def reconcile_tx(c, tx_hash, lls_hint=None):
    """Reconcile ONE submitted tx by hash against its final validated
    outcome (audit §3). Returns {"state": validated|pending|expired,
    "result": str|None, "fee_drops": int}."""
    from xrpl.models.requests import Tx
    try:
        r = c.request(Tx(transaction=tx_hash)).result
    except Exception:
        r = None
    if r and r.get("validated"):
        meta = r.get("meta") or {}
        txj = r.get("tx_json") or r.get("tx") or {}
        return {"state": "validated",
                "result": meta.get("TransactionResult"),
                "fee_drops": int(txj.get("Fee", "0"))}
    if lls_hint is not None:
        from xrpl.models.requests import ServerInfo
        try:
            seq = c.request(ServerInfo()).result["info"]["validated_ledger"]["seq"]
        except Exception:
            seq = None
        if seq is not None and seq > lls_hint + 5:
            return {"state": "expired", "result": None, "fee_drops": 0}
    return {"state": "pending", "result": None, "fee_drops": 0}

# ------------------------------------------------------------- executor lock
class ExecutorLock:
    """Exclusive executor lock per network (audit §3): one run at a
    time per wallet+network; stale locks (dead pid) are reclaimed."""
    def __init__(self, network, plan_hash_):
        self.network = network
        self.plan_hash = plan_hash_
        self.path = _path("locks", f"{network}.lock")
        self.acquired = False

    def acquire(self):
        rec = {"pid": os.getpid(), "plan_hash": self.plan_hash,
               "network": self.network, "acquired_at": _now()}
        for _attempt in range(2):
            try:
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as f:
                    json.dump(rec, f)
                self.acquired = True
                return
            except FileExistsError:
                try:
                    old = json.load(open(self.path))
                    pid = int(old["pid"])
                    os.kill(pid, 0)     # raises if the pid is dead
                    raise Halt(f"an executor is already running for "
                               f"{self.network} (pid {pid}, plan "
                               f"{old.get('plan_hash', '?')[:16]}…) — refusing "
                               f"concurrent execution")
                except (ProcessLookupError, PermissionError):
                    os.remove(self.path)   # stale lock — reclaim
                except Halt:
                    raise
                except Exception:
                    raise Halt(f"unreadable executor lock at {self.path} — refusing")
        raise Halt("could not acquire the executor lock")

    def release(self):
        if self.acquired and os.path.exists(self.path):
            try:
                if json.load(open(self.path)).get("pid") == os.getpid():
                    os.remove(self.path)
            except Exception:
                pass
        self.acquired = False

# ------------------------------------------------------------------ executor
class SpendLedger:
    """H-01.1 (SOL re-audit): ONE cumulative expenditure figure for a
    run — actual validated fees (from ledger meta / history scans)
    PLUS the fees obligated by unresolved submissions. It is
    established BEFORE any signature in a run (history scan and
    outstanding reconciliation first, signing second) and updated
    atomically at every reconciliation: a transaction leaving the
    in-flight set adds its actual fee to validated spend in the same
    step, and a rescan resets the figure from ground truth in one
    assignment. No path signs while the figure is stale or partial;
    if it cannot be established, the run halts with zero signatures.
    """
    def __init__(self, worst_case_total_drops):
        self.worst = int(worst_case_total_drops)
        self.validated = 0
        self.obligated = {}          # tx hash -> fee drops

    @property
    def committed(self):
        return self.validated + sum(self.obligated.values())

    def assert_can_sign(self, fee, chunk=None, extra=0):
        """The pre-signature budget assertion (H-01): committed +
        extra (fees signed earlier in the current batch) + this fee
        must fit the approved worst-case total."""
        if self.committed + extra + int(fee) > self.worst:
            raise Halt(f"budget assertion failed BEFORE signing chunk "
                       f"{chunk}: committed {self.committed + extra} + fee "
                       f"{fee} > approved worst-case total {self.worst} — "
                       f"halting before signature; a fee increase beyond "
                       f"the approved band requires a fresh plan")

    def obligate(self, tx_hash, fee):
        if tx_hash is not None:
            self.obligated[tx_hash] = int(fee)

    def release(self, tx_hash):
        self.obligated.pop(tx_hash, None)

    def note_validated(self, tx_hash, fee, already_counted=False):
        """Move a resolved tx out of the obligated set and into
        validated spend, atomically. already_counted=True when the
        fee is already inside `validated` (it came from the history
        scan that established the figure) — then only the obligation
        is dropped, never double-counted."""
        self.obligated.pop(tx_hash, None)
        if not already_counted:
            self.validated += int(fee)

    def supersede(self, old_hash, new_hash, new_fee):
        self.obligated.pop(old_hash, None)
        self.obligate(new_hash, new_fee)

    def reset(self, validated, obligated):
        """Atomic refresh from a fresh history scan + checkpoint:
        validated spend and the outstanding obligation set are
        replaced together, so a just-validated tx is never counted
        in neither (the v0.2.1 H-01.1 double-window) nor both."""
        self.validated = int(validated)
        self.obligated = dict(obligated)

def _entry_hash(entry):
    tx = entry.get("tx_json") or entry.get("tx") or {}
    return tx.get("hash") or entry.get("hash")

def _save_ckpt(path, ckpt):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(ckpt, f, indent=2)
    os.replace(tmp, path)

def _analyze(entries, plan, payloads):
    """(landed_indices, spent_actual_drops) from a history scan.
    A chunk counts as landed ONLY on byte-exact equality with the
    approved plan's payload for that index, from a provenance-valid
    tx (H-02). spent_actual counts the real fees of every validated
    tx from this wallet carrying the plan's model_id — successes,
    failures, and duplicates alike (§3)."""
    model_id = bytes.fromhex(plan["file_sha256"])[:16]
    by_model = collect_chunks(entries, plan["wallet"])
    slot = by_model.get(model_id.hex()) or {"manifest": None, "manifests": [],
                                            "chunks": {}, "conflicts": []}
    landed = set()
    # chunk 0 counts only if a collected manifest matches the approved
    # plan's manifest payload byte-for-byte (a sibling XMDL/1 manifest
    # for the same content does NOT satisfy an XMDL/2 plan, or v.v.)
    if any(canonical_json(m) == payloads[0][HEADER_LEN:]
           for m in slot.get("manifests", [])):
        landed.add(0)
    for idx, data in slot["chunks"].items():
        if 0 < idx < len(payloads) and data == payloads[idx][HEADER_LEN:]:
            landed.add(idx)
    spent = validated_fees_for_model(entries, plan["wallet"], model_id)
    return landed, spent, slot.get("conflicts", [])

def execute_plan(h, max_batches=None):
    """Run (or resume) an approved plan. Returns a result dict.
    max_batches: stop cleanly after N reconciled batches (drills)."""
    env = load_plan_checked(h)
    plan = env["plan"]
    if plan["network"] == "xahau-mainnet":
        # audit §5(a): executor-level refusal, not just the planner's
        raise Halt("xahau-mainnet is refused at the EXECUTOR level: its "
                   "live fee-threshold probe does not exist yet and needs "
                   "its own per-plan authorization")
    if not is_approved(h):
        raise Halt(f"plan {h} has no recorded approval — inscribe-approve it first")
    policy, pinfo = effective_policy()
    check_network_allowed(plan["network"], policy)
    # --- re-derive everything from the actual file bytes (audit §2)
    if not os.path.exists(plan["file_path"]):
        raise Halt(f"plan file is gone: {plan['file_path']}")
    raw = open(plan["file_path"], "rb").read()      # read ONCE
    if len(raw) != plan["size_bytes"]:
        raise Halt(f"file size changed since planning ({len(raw)} != "
                   f"{plan['size_bytes']}) — new plan required")
    if len(raw) > int(policy["max_file_bytes"]):
        raise Halt("file exceeds the current policy max_file_bytes")
    passphrase = None
    if plan["encrypted"]:
        # §4.1: verify the plaintext hash BEFORE any re-encryption
        if hashlib.sha256(raw).hexdigest() != plan["plaintext_sha256"]:
            raise Halt("plaintext changed under the plan's existing "
                       "salt/nonce — re-encryption would reuse a GCM "
                       "key/nonce pair on different plaintext; build a "
                       "NEW plan (fresh salt/nonce) instead")
        passphrase = get_passphrase()
        blob, _info = encrypt_inscription(
            raw, passphrase, salt=bytes.fromhex(plan["enc"]["salt"]),
            nonce=bytes.fromhex(plan["enc"]["nonce"]))
    else:
        if hashlib.sha256(raw).hexdigest() != plan["file_sha256"]:
            raise Halt("file hash no longer matches the approved plan — new plan required")
        blob = raw
    payloads, manifest = build_chunks_v2(blob, plan["file"],
                                         plan.get("description", ""),
                                         extra=plan["enc"] or {})
    if manifest["sha256"] != plan["file_sha256"] \
            or manifest["manifest_sha256"] != plan["manifest_sha256"] \
            or len(payloads) != plan["total_chunks"]:
        raise Halt("rebuilt inscription does not match the approved plan")
    payload_hashes = [hashlib.sha256(p).hexdigest() for p in payloads]
    if payload_hashes != plan["chunk_hashes"]:
        raise Halt("rebuilt chunk payloads differ from the approved plan's "
                   "payload binding — new plan required")
    band = fee_band_compute(plan["network"], plan["fee_band"]["cap_drops"],
                            [len(p) for p in payloads],
                            base_override=plan["fee_band"]["base_override"],
                            max_override=plan["fee_band"]["max_override"])
    if band["per_chunk_base_fees"] != plan["fee_band"]["per_chunk_base_fees"] \
            or band["per_chunk_max_fees"] != plan["fee_band"]["per_chunk_max_fees"]:
        raise Halt("re-derived fee band differs from the approved plan — new plan required")
    # pre-flight: the band must at least cover its own base fees, checked
    # before ANY signature (a below-requirement band halts with zero
    # submissions — FIX-SPEC band drill)
    for i, (b, m) in enumerate(zip(band["per_chunk_base_fees"],
                                   band["per_chunk_max_fees"])):
        if b > m:
            raise Halt(f"fee band for chunk {i} is unusable: base {b} drops "
                       f"> band max {m} drops — halting pre-signature; "
                       f"a fresh plan with an adequate band is required")
    # --- policy re-check against the CURRENT (verified) policy
    fam = NETWORKS[plan["network"]]["family"]
    if band["band_max_drops"] > int(policy["fee_cap_drops"][fam]):
        raise Halt("plan band max exceeds the current policy per-tx fee cap")
    asset = NETWORKS[plan["network"]]["asset"]
    if plan["worst_case_total_drops"] > int(Decimal(str(policy["plan_total_cap"][asset])) * 1_000_000):
        raise Halt("plan worst-case total exceeds the current policy plan_total_cap")
    # --- wallet
    wallet = load_wallet(plan["network"])
    if wallet.classic_address != plan["wallet"]:
        raise Halt("loaded wallet does not match the plan's wallet")
    net = NETWORKS[plan["network"]]
    c = client_for(plan["network"])
    lock = ExecutorLock(plan["network"], h)
    lock.acquire()
    ckpt_path = _path("runs", h + ".json")
    ckpt = {"plan_hash": h, "submitted": [], "reconciled": {}, "batches": []}
    if os.path.exists(ckpt_path):
        ckpt = json.load(open(ckpt_path))
    # fee-bump escalation for stuck submissions (drill B1 finding):
    # a queued under-priced tx is replaced at the same sequence with a
    # higher fee, inside the chunk's band and the plan's worst case.
    # H-01.1: the bump REPLACES the stuck tx's obligation inside the
    # ONE cumulative SpendLedger — the budget check runs against
    # validated + obligated, never against a zeroed counter.
    ledger = SpendLedger(plan["worst_case_total_drops"])
    def _escalate(s):
        ci = s["chunk"]
        cap_i = band["per_chunk_max_fees"][ci]
        if s["fee"] >= cap_i:
            return None
        from xrpl.models.transactions import AccountSet, Memo
        from xrpl.transaction import sign, submit
        from xrpl.utils import str_to_hex
        fee = s["fee"]
        while True:
            fee2 = min(cap_i, max(fee * 2, fee + 5))
            if fee2 <= fee:
                return None
            ledger.assert_can_sign(fee2, chunk=ci, extra=-int(s["fee"]))
            lls2 = server_info(c)["validated_ledger"]["seq"] + LEDGER_WINDOW
            kw = {"account": plan["wallet"], "sequence": s["seq"],
                  "fee": str(fee2), "last_ledger_sequence": lls2,
                  "memos": [Memo(memo_type=str_to_hex("M1"),
                                 memo_data=payloads[ci].hex().upper())]}
            if net["network_id"]:
                kw["network_id"] = net["network_id"]
            r = submit(sign(AccountSet(**kw), wallet), c).result
            eng = r.get("engine_result")
            if eng == "telINSUF_FEE_P":
                fee = fee2
                continue
            if eng in ("tesSUCCESS", "terQUEUED", "terPRE_SEQ"):
                new_entry = {"hash": r.get("tx_json", {}).get("hash"),
                             "chunk": ci, "fee": fee2, "seq": s["seq"],
                             "lls": lls2, "escalated": True}
                if not new_entry["hash"]:
                    return None
                ckpt["submitted"].append(new_entry)
                _save_ckpt(ckpt_path, ckpt)
                audit("fee_bump_replacement", plan_hash=h, chunk=ci,
                      old_fee=s["fee"], new_fee=fee2)
                return new_entry
            return None   # tef/other: the original's reconcile decides

    def _outstanding_fees():
        rec = ckpt.get("reconciled", {})
        return {s["hash"]: int(s["fee"]) for s in ckpt.get("submitted", [])
                if s["hash"] not in rec}

    try:
        purity = check_wallet_purity(c, plan["wallet"], net["mainnet"])
        # H-01.1: establish the cumulative expenditure figure BEFORE
        # any signature in this run — history scan first (validated
        # spend), outstanding reconciliation second, signing last.
        # The v0.2.1 order (reconcile/escalate against a zeroed
        # counter, scan afterwards) is exactly the defect SOL found.
        entries = scan_history(c, plan["wallet"])
        check_history_coverage(c, plan["created_ledger_seq"])
        landed, spent_actual, conflicts = _analyze(entries, plan, payloads)
        scan_hashes = {_entry_hash(e) for e in entries}
        ledger.reset(spent_actual, _outstanding_fees())
        _reconcile_outstanding(c, ckpt, ckpt_path, wait=False,
                               escalate=_escalate, address=plan["wallet"],
                               ledger=ledger, counted_hashes=scan_hashes)
        # reconciliation may have landed chunks (fee-bump replacements):
        # rescan and reset the figure from ground truth, atomically
        entries = scan_history(c, plan["wallet"])
        landed, spent_actual, conflicts = _analyze(entries, plan, payloads)
        scan_hashes = {_entry_hash(e) for e in entries}
        ledger.reset(spent_actual, _outstanding_fees())
        if conflicts:
            audit("chunk_conflicts_ignored", plan_hash=h, indices=conflicts[:20])
        missing = [i for i in range(plan["total_chunks"]) if i not in landed]
        resumed = 0 < len(landed) < plan["total_chunks"]
        audit("run_resumed" if resumed else "run_started", plan_hash=h,
              chunks_landed=len(landed), chunks_remaining=len(missing),
              fees_spent_actual_drops=spent_actual)
        print(f"plan {h[:16]}… network={plan['network']} landed={len(landed)} "
              f"remaining={len(missing)} fees_spent_actual={spent_actual} drops")
        if not missing:
            audit("run_complete", plan_hash=h, total_chunks=plan["total_chunks"],
                  total_fee_drops=spent_actual, note="already fully on-ledger")
            return {"plan_hash": h, "status": "already_complete",
                    "chunks_total": plan["total_chunks"],
                    "chunks_landed": len(landed),
                    "total_fee_drops": spent_actual,
                    "fees_spent_actual_drops": spent_actual,
                    "purity": purity,
                    "first_tx": None, "last_tx": None}
        batches_done = 0
        rounds = 0
        while missing:
            if max_batches is not None and batches_done >= max_batches:
                audit("run_interrupted", plan_hash=h, reason="max_batches_reached",
                      chunks_landed=plan["total_chunks"] - len(missing))
                _save_ckpt(ckpt_path, ckpt)
                return {"plan_hash": h, "status": "interrupted",
                        "chunks_total": plan["total_chunks"],
                        "chunks_landed": plan["total_chunks"] - len(missing),
                        "total_fee_drops": spent_actual,
                        "fees_spent_actual_drops": spent_actual,
                        "first_tx": ckpt["batches"][0]["tx_hashes"][0] if ckpt["batches"] else None,
                        "last_tx": ckpt["batches"][-1]["tx_hashes"][-1] if ckpt["batches"] else None}
            # ---- per-batch re-verification (audit §3): policy signature,
            # lock state, balance and live reserves are re-read before
            # EVERY batch; a mid-run relock or policy change stops the
            # run at this batch boundary.
            policy, _pi = effective_policy()
            check_network_allowed(plan["network"], policy)
            if band["band_max_drops"] > int(policy["fee_cap_drops"][fam]):
                raise Halt("policy per-tx fee cap changed mid-run below the "
                           "plan's band max — halting at batch boundary")
            info = _account_info(c, plan["wallet"])
            balance = int(info["Balance"])
            reserve = reserve_drops(c, plan["wallet"])
            remaining_worst = sum(band["per_chunk_max_fees"][i] for i in missing)
            if balance - reserve < remaining_worst:
                raise Halt(f"balance {balance} − live reserve {reserve} cannot "
                           f"cover the remaining worst-case fees "
                           f"{remaining_worst} — fund the wallet")
            batch = missing[:BATCH_SIZE]
            seq0 = int(info["Sequence"])
            lls = server_info(c)["validated_ledger"]["seq"] + LEDGER_WINDOW
            results = _submit_batch(c, wallet, plan, batch, payloads, band,
                                    seq0, lls, ledger, ckpt, ckpt_path)
            _save_ckpt(ckpt_path, ckpt)
            _reconcile_outstanding(c, ckpt, ckpt_path, wait=True,
                                    escalate=_escalate, address=plan["wallet"],
                                    ledger=ledger, counted_hashes=scan_hashes)
            batches_done += 1
            rounds += 1
            entries = scan_history(c, plan["wallet"])
            new_landed, spent_actual, _cf = _analyze(entries, plan, payloads)
            scan_hashes = {_entry_hash(e) for e in entries}
            ledger.reset(spent_actual, _outstanding_fees())
            progress = len(new_landed) - len(landed)
            landed = new_landed
            missing = [i for i in range(plan["total_chunks"]) if i not in landed]
            ckpt["batches"].append(
                {"chunks": batch,
                 "tx_hashes": [r["hash"] for r in results if r.get("hash")],
                 "at": _now()})
            _save_ckpt(ckpt_path, ckpt)
            audit("batch_reconciled", plan_hash=h, count=len(batch),
                  progress=progress, fees_spent_actual_drops=spent_actual)
            print(f"batch reconciled: {len(batch)} submitted, {progress} newly "
                  f"landed, spent_actual={spent_actual} (landed "
                  f"{len(landed)}/{plan['total_chunks']})")
            if progress <= 0 and missing:
                raise Halt("batch made no progress — halting; resume re-scans "
                           "and retries what is actually missing")
        audit("run_complete", plan_hash=h, total_chunks=plan["total_chunks"],
              total_fee_drops=spent_actual)
        return {"plan_hash": h, "status": "complete",
                "chunks_total": plan["total_chunks"],
                "chunks_landed": len(landed),
                "total_fee_drops": spent_actual,
                "fees_spent_actual_drops": spent_actual,
                "purity": purity,
                "first_tx": ckpt["batches"][0]["tx_hashes"][0] if ckpt["batches"] else None,
                "last_tx": ckpt["batches"][-1]["tx_hashes"][-1] if ckpt["batches"] else None}
    finally:
        lock.release()

RECONCILE_GRACE_S = 30     # poll a pending tx this long before escalating

def _reconcile_outstanding(c, ckpt, ckpt_path, wait, escalate=None,
                           address=None, ledger=None, counted_hashes=()):
    """Reconcile every submitted-but-unreconciled tx BY HASH (§3).

    A pending tx whose fee can still rise within its band is escalated
    by fee-bump REPLACEMENT (same sequence, higher fee) — live drill
    B1 showed rippled QUEUES an under-priced tx (terQUEUED) instead of
    rejecting it, leaving it stuck below the fee basis until its
    LastLedgerSequence; replacement is the remedy. `escalate(s)` must
    append the replacement to ckpt['submitted'] and return the new
    entry, or return None when no band headroom remains.

    H-01.1: every state transition updates the SpendLedger in the
    same step — validated fees move from obligated to validated
    atomically (note_validated), expiries release their obligation,
    and a fee-bump supersedes the old obligation with the new one.
    `counted_hashes` are the tx hashes present in the history scan
    that established the ledger, so their fees are never counted
    twice.

    Anything still unresolved after that blocks new signing until it
    validates or expires."""
    deadline = time.time() + (RECONCILE_TIMEOUT_S if wait else 6)
    grace = RECONCILE_GRACE_S if wait else 0
    first_seen = {}
    bumped = set()          # hashes already fee-bumped in THIS call
    while True:
        pending = [s for s in ckpt.get("submitted", [])
                   if s["hash"] not in ckpt.get("reconciled", {})]
        if not pending:
            _save_ckpt(ckpt_path, ckpt)
            return
        acct_seq = None
        if address is not None:
            try:
                acct_seq = int(_account_info(c, address)["Sequence"])
            except Exception:
                acct_seq = None
        acted = False
        for s in pending:
            out = reconcile_tx(c, s["hash"], lls_hint=s.get("lls"))
            if out["state"] != "validated" and acct_seq is not None \
                    and s.get("seq") is not None and s["seq"] < acct_seq:
                # the sequence was consumed by another tx — this hash
                # can never validate (e.g. a fee-bump race)
                out = {"state": "expired", "result": "sequence_consumed",
                       "fee_drops": 0}
            if out["state"] == "validated":
                ckpt["reconciled"][s["hash"]] = {
                    "result": out["result"], "fee_drops": out["fee_drops"],
                    "chunk": s["chunk"]}
                if ledger is not None:
                    ledger.note_validated(
                        s["hash"], out["fee_drops"],
                        already_counted=s["hash"] in counted_hashes)
                acted = True
                continue
            if out["state"] == "expired":
                ckpt["reconciled"][s["hash"]] = {
                    "result": out.get("result") or "expired_unvalidated",
                    "fee_drops": 0,
                    "chunk": s["chunk"]}
                if ledger is not None:
                    ledger.release(s["hash"])
                acted = True
                continue
            # still pending
            first_seen.setdefault(s["hash"], time.time())
            if escalate is not None and s["hash"] not in bumped \
                    and time.time() - first_seen[s["hash"]] >= grace:
                bumped.add(s["hash"])
                new_entry = escalate(s)
                if new_entry:
                    ckpt["reconciled"][s["hash"]] = {
                        "result": "superseded_by_fee_bump", "fee_drops": 0,
                        "chunk": s["chunk"]}
                    if ledger is not None:
                        ledger.supersede(s["hash"], new_entry["hash"],
                                         new_entry["fee"])
                    acted = True
        if acted:
            _save_ckpt(ckpt_path, ckpt)
            continue
        if time.time() > deadline:
            _save_ckpt(ckpt_path, ckpt)
            s = pending[0]
            raise Halt(f"unresolved submission {s['hash']} (chunk "
                       f"{s['chunk']}) blocks new signing until it "
                       f"validates or expires by LastLedgerSequence — "
                       f"re-run to reconcile")
        time.sleep(2)

def _submit_batch(c, wallet, plan, batch, payloads, band, seq0, lls,
                  ledger, ckpt, ckpt_path):
    """Sign a batch with contiguous sequences, submit in parallel.

    H-01/H-01.1: before EVERY signature, the SpendLedger asserts the
    tx fee is within its band max AND committed (validated +
    obligated) + fees signed earlier in this batch + this fee <= the
    approved worst-case total. On telINSUF_FEE_P, escalate that tx
    within its band (doubling); needing more than the band max halts
    the run — a fee increase beyond the band requires a fresh plan."""
    from xrpl.models.transactions import AccountSet, Memo
    from xrpl.transaction import sign, submit
    from xrpl.utils import str_to_hex
    net = NETWORKS[plan["network"]]

    def build(ci, fee, seq):
        kw = {"account": plan["wallet"], "sequence": seq, "fee": str(fee),
              "last_ledger_sequence": lls,
              "memos": [Memo(memo_type=str_to_hex("M1"),
                             memo_data=payloads[ci].hex().upper())]}
        if net["network_id"]:
            kw["network_id"] = net["network_id"]
        return sign(AccountSet(**kw), wallet)

    # ---- sign sequentially in the main thread; the ledger asserts
    # the budget per signature. `batch_signed` tracks everything
    # signed so far in this batch (conservative: a signed tx counts
    # against the budget even if submission later fails locally);
    # the ledger itself is refreshed from ground truth after the
    # batch reconciles.
    signed = []          # (chunk_index, fee, signed_tx)
    batch_signed = 0
    for k, ci in enumerate(batch):
        fee = band["per_chunk_base_fees"][ci]
        cap_i = band["per_chunk_max_fees"][ci]
        if fee > cap_i:
            raise Halt(f"chunk {ci}: base fee {fee} exceeds its band max {cap_i}")
        ledger.assert_can_sign(fee, chunk=ci, extra=batch_signed)
        signed.append((ci, fee, build(ci, fee, seq0 + k)))
        batch_signed += fee
    # ---- submit in parallel
    results = [None] * len(batch)
    def work(k):
        ci, fee, stx = signed[k]
        r = submit(stx, c).result
        eng = r.get("engine_result")
        tx_hash = r.get("tx_json", {}).get("hash")
        if eng == "telINSUF_FEE_P":
            results[k] = {"chunk": ci, "fee": fee, "engine_result": eng,
                          "hash": None, "needs_escalation": True}
        elif eng in ("tesSUCCESS", "terQUEUED", "terPRE_SEQ"):
            results[k] = {"chunk": ci, "fee": fee, "engine_result": eng,
                          "hash": tx_hash}
        else:
            results[k] = {"chunk": ci, "fee": fee, "engine_result": eng,
                          "hash": None, "submit_failed": True}
    threads = []
    sem = threading.Semaphore(WORKERS)
    def guarded(k):
        with sem:
            try:
                work(k)
            except Exception as e:
                results[k] = {"chunk": batch[k], "fee": signed[k][1],
                              "engine_result": f"EXCEPTION:{str(e)[:100]}",
                              "hash": None, "submit_failed": True}
    threads = [threading.Thread(target=guarded, args=(k,)) for k in range(len(batch))]
    for t in threads: t.start()
    for t in threads: t.join()
    # ---- record accepted submissions in the checkpoint immediately
    for k, r in enumerate(results):
        if r.get("hash"):
            ckpt["submitted"].append({"hash": r["hash"], "chunk": r["chunk"],
                                      "fee": r["fee"], "seq": seq0 + k,
                                      "lls": lls})
    _save_ckpt(ckpt_path, ckpt)
    # ---- escalate telINSUF_FEE_P within the band, sequentially
    seq_by_chunk = {ci: seq0 + k for k, ci in enumerate(batch)}
    for k, r in enumerate(results):
        if not r.get("needs_escalation"):
            continue
        ci = r["chunk"]
        cap_i = band["per_chunk_max_fees"][ci]
        fee = r["fee"]
        while True:
            fee2 = min(cap_i, fee * 2 if fee > 0 else 1)
            if fee2 <= fee:
                raise Halt(f"chunk {ci}: the network requires more than the "
                           f"band max {cap_i} drops (base {band['per_chunk_base_fees'][ci]} "
                           f"already rejected) — a fee increase beyond the "
                           f"approved band requires a fresh plan")
            ledger.assert_can_sign(fee2, chunk=ci, extra=batch_signed)
            stx = build(ci, fee2, seq_by_chunk[ci])
            batch_signed += fee2
            r2 = submit(stx, c).result
            eng2 = r2.get("engine_result")
            if eng2 == "telINSUF_FEE_P":
                fee = fee2
                continue
            if eng2 in ("tesSUCCESS", "terQUEUED", "terPRE_SEQ"):
                tx_hash = r2.get("tx_json", {}).get("hash")
                ckpt["submitted"].append({"hash": tx_hash, "chunk": ci,
                                          "fee": fee2,
                                          "seq": seq_by_chunk[ci], "lls": lls})
                _save_ckpt(ckpt_path, ckpt)
                results[k] = {"chunk": ci, "fee": fee2, "engine_result": eng2,
                              "hash": tx_hash, "escalated": True}
                break
            results[k] = {"chunk": ci, "fee": fee2, "engine_result": eng2,
                          "hash": None, "submit_failed": True}
            break
    return results

# ------------------------------------------------------------------ fetch
def parse_identifier(identifier):
    """Normalize a trusted inscription identifier (H-02):
    32-hex model id, 64-hex content sha256, or
    '<sha256>:<manifest_sha256>'."""
    identifier = identifier.strip().lower()
    if ":" in identifier:
        sha, man = identifier.split(":", 1)
        if len(sha) != 64 or len(man) != 64:
            raise Halt("inscription id must be <64-hex sha256>:<64-hex manifest_sha256>")
        return {"model_id": bytes.fromhex(sha)[:16], "sha256": sha,
                "manifest_sha256": man}
    if len(identifier) == 64:
        return {"model_id": bytes.fromhex(identifier)[:16],
                "sha256": identifier, "manifest_sha256": None}
    if len(identifier) == 32:
        return {"model_id": bytes.fromhex(identifier), "sha256": None,
                "manifest_sha256": None}
    raise Halt("identifier must be a 32-hex model id, a 64-hex sha256, or "
               "an inscription id <sha256>:<manifest_sha256>")

def fetch_inscription(network, account, identifier, outfile,
                      passphrase=None, max_file_bytes=26214400):
    """Reassemble an inscription from the origin account's history with
    provenance checks (H-02) and strict XMDL validation (§6). The
    reconstruction is verified against the trusted identifier; an
    account scan alone is never sufficient evidence."""
    from xrpl_inscribe import join_chunks, select_manifest
    ident = parse_identifier(identifier)
    c = client_for(network)
    entries = scan_history(c, account)
    by_model = collect_chunks(entries, account)
    slot = by_model.get(ident["model_id"].hex())
    if slot is None or not slot.get("manifests"):
        raise Halt("no provenance-valid XMDL manifest from that account for "
                   "that identifier (foreign-account memos are ignored)")
    manifest = select_manifest(slot, sha256=ident["sha256"],
                               manifest_sha256=ident["manifest_sha256"])
    if manifest is None:
        raise Halt("no manifest in that account's history matches the "
                   "trusted identifier")
    validate_manifest(manifest, max_file_bytes=max_file_bytes)
    if ident["sha256"] and manifest["sha256"] != ident["sha256"]:
        raise Halt("manifest content hash does not match the trusted identifier")
    if ident["manifest_sha256"] \
            and manifest.get("manifest_sha256") != ident["manifest_sha256"]:
        raise Halt("manifest_sha256 does not match the trusted inscription id")
    blob = join_chunks(slot["chunks"], manifest)
    out = blob
    if manifest.get("encrypted"):
        if passphrase is None:
            passphrase = get_passphrase()
        out = decrypt_inscription(blob, manifest, passphrase)
    with open(outfile, "wb") as f:
        f.write(out)
    return {"account": account, "network": network,
            "inscription_id": manifest.get("manifest_sha256") and
                f"{manifest['sha256']}:{manifest['manifest_sha256']}",
            "filename": manifest["filename"],
            "size_bytes": len(out), "sha256": manifest["sha256"],
            "chunks_scanned_txs": len(entries),
            "conflicts_ignored": slot.get("conflicts", []),
            "outfile": outfile}
