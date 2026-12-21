"""Adversarial regression tests for the SOL audit of v0.2.0
(FIX-SPEC-V021, clearance condition 8). One or more tests per finding,
named after the finding. The executor runs end-to-end against a fake
in-process ledger: real signing (offline), fake submission."""
import hashlib, json, os, sys, tempfile, unittest
import unittest.mock as mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

_TMP = tempfile.mkdtemp(prefix="inscribe-adv-")
os.environ["INSCRIBE_HOME"] = _TMP
os.environ["INSCRIBE_TEST_MODE"] = "1"
os.environ["INSCRIBE_PASSPHRASE"] = "adv-passphrase"

import inscribe_core as core
import xrpl_inscribe as xi
import xrpl.transaction as xrpl_tx

class _Resp:
    def __init__(self, result):
        self.result = result

class FakeClient:
    """A minimal in-memory XRPL-family node."""
    def __init__(self, address):
        self.address = address
        self.sequence = 0
        self.balance = 100_000 * 1_000_000
        self.owner_count = 0
        self.history = []            # account_tx entries, ledger order
        self.outcomes = {}           # tx hash -> {"result","fee"}
        self.lines = []
        self.nfts = []
        self.lines_error = None
        self.complete_ledgers = "1-999999999"
        self.ledger_seq = 1000
        self.fee_threshold = 0       # submits below this get telINSUF_FEE_P
        self.queue_mode = False      # ...or terQUEUED-and-stuck (drill B1)
        self.stuck = {}              # (account, seq) -> hash of queued tx
        self.submit_calls = 0
        self.submitted_fees = []
        self.on_submit = None        # hook(client) after each accepted submit

    def request(self, req):
        name = type(req).__name__
        if name == "AccountInfo":
            return _Resp({"account_data": {
                "Balance": str(self.balance), "Sequence": self.sequence,
                "OwnerCount": self.owner_count}})
        if name == "ServerInfo":
            return _Resp({"info": {
                "validated_ledger": {"seq": self.ledger_seq,
                                     "reserve_base_xrp": 1.0,
                                     "reserve_inc_xrp": 0.2},
                "complete_ledgers": self.complete_ledgers}})
        if name == "AccountTx":
            return _Resp({"transactions": list(self.history)})
        if name == "AccountLines":
            if self.lines_error:
                raise RuntimeError(self.lines_error)
            return _Resp({"lines": list(self.lines)})
        if name == "AccountNFTs":
            return _Resp({"account_nfts": list(self.nfts)})
        if name == "Tx":
            h = req.transaction
            if h in self.outcomes:
                o = self.outcomes[h]
                return _Resp({"validated": True,
                              "meta": {"TransactionResult": o["result"]},
                              "tx_json": {"Fee": str(o["fee"]), "hash": h}})
            return _Resp({"validated": False})
        raise AssertionError(f"unexpected request {name}")

def fake_submit(stx, client):
    client.submit_calls += 1
    fee = int(stx.fee)
    client.submitted_fees.append(fee)
    d = stx.to_dict()
    h = hashlib.sha256(json.dumps(d, sort_keys=True, default=str)
                       .encode()).hexdigest().upper()
    if fee < client.fee_threshold:
        if client.queue_mode:
            # rippled's queue: accepted, held below the fee basis, and
            # never applied at this fee (live drill B1 behavior)
            client.stuck[(stx.account, int(stx.sequence))] = h
            return _Resp({"engine_result": "terQUEUED",
                          "tx_json": {"hash": h}})
        return _Resp({"engine_result": "telINSUF_FEE_P",
                      "tx_json": {"hash": h}})
    client.outcomes[h] = {"result": "tesSUCCESS", "fee": fee}
    client.sequence = max(client.sequence, int(stx.sequence) + 1)
    client.balance -= fee
    memo = stx.memos[0]
    client.history.append({
        "validated": True, "meta": {"TransactionResult": "tesSUCCESS"},
        "ledger_index": 900 + client.submit_calls,
        "tx_json": {"Account": stx.account, "TransactionType": "AccountSet",
                    "Fee": str(fee), "Sequence": int(stx.sequence),
                    "hash": h,
                    "Memos": [{"Memo": {"MemoType": memo.memo_type.upper(),
                                        "MemoData": memo.memo_data.upper()}}]}})
    if client.on_submit:
        client.on_submit(client)
    return _Resp({"engine_result": "tesSUCCESS", "tx_json": {"hash": h}})

def history_entry(payload, account, fee="12", result="tesSUCCESS",
                  validated=True):
    return {"validated": validated,
            "meta": {"TransactionResult": result},
            "ledger_index": 500,
            "tx_json": {"Account": account, "TransactionType": "AccountSet",
                        "Fee": fee,
                        "Memos": [{"Memo": {
                            "MemoType": xi.MEMO_TYPE.encode().hex().upper(),
                            "MemoData": payload.hex().upper()}}]}}

class ExecutorBase(unittest.TestCase):
    """Shared setup: per-network wallet in the test home + fake client
    wired into core.client_for and xrpl.transaction.submit."""
    def setUp(self):
        os.environ["INSCRIBE_HOME"] = _TMP
        os.environ["INSCRIBE_TEST_MODE"] = "1"
        # per-test run-state isolation (v0.2.2 H-04): the
        # submission journal is wallet-wide by design and stale
        # checkpoints migrate into it, so a previous test's
        # unresolved entry would correctly block this test's plans
        runs = core._path("runs")
        if os.path.isdir(runs):
            for name in os.listdir(runs):
                os.remove(os.path.join(runs, name))
        if not os.path.exists(core.wallet_path("xrpl-testnet")):
            self.wallet = core.create_wallet("xrpl-testnet")
        else:
            self.wallet = core.load_wallet("xrpl-testnet")
        self.addr = self.wallet.classic_address
        self.fake = FakeClient(self.addr)
        p1 = mock.patch.object(core, "client_for", lambda net: self.fake)
        p2 = mock.patch.object(xrpl_tx, "submit", fake_submit)
        self._patches = [p1, p2]
        for p in self._patches:
            p.start()
        self.addCleanup(lambda: [p.stop() for p in self._patches])

    def _tmpfile(self, data):
        fd, path = tempfile.mkstemp()
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        self.addCleanup(lambda: os.path.exists(path) and os.remove(path))
        return path

    def _plan(self, data, network="xrpl-testnet", approve=True, **kw):
        path = self._tmpfile(data)
        policy = core.load_policy()
        if kw.get("encrypt"):
            kw.setdefault("passphrase", os.environ["INSCRIBE_PASSPHRASE"])
        env = core.build_plan(path, network, policy, created_ledger_seq=500,
                              **kw)
        if approve:
            core.record_approval(env["plan_hash"])
        return env, path

class TestH01FeeBand(ExecutorBase):
    def test_H01_escalation_within_band_completes(self):
        # network rejects fees < 20; base is 12 -> must escalate to 24
        # (<= band max 48) and complete; approval binds the worst case
        self.fake.fee_threshold = 20
        env, _ = self._plan(os.urandom(3000))       # 5 chunks
        res = core.execute_plan(env["plan_hash"])
        self.assertEqual(res["status"], "complete")
        self.assertTrue(all(f <= 48 for f in self.fake.submitted_fees))
        self.assertIn(12, self.fake.submitted_fees)     # tried base first
        self.assertIn(24, self.fake.submitted_fees)     # escalated x2
        self.assertEqual(res["fees_spent_actual_drops"], 5 * 24)

    def test_H01_band_max_below_base_halts_pre_signature(self):
        env, _ = self._plan(os.urandom(3000),
                            fee_base_override=12, fee_max_override=8)
        with self.assertRaises(core.Halt):
            core.execute_plan(env["plan_hash"])
        self.assertEqual(self.fake.submit_calls, 0)     # zero submissions
        self.assertEqual(self.fake.outcomes, {})

    def test_H01_queued_low_fee_replaced_within_band(self):
        # live drill B1: rippled QUEUES an under-priced tx instead of
        # rejecting it; the executor must fee-bump REPLACE it at the
        # same sequence, inside the band, and complete
        self.fake.queue_mode = True
        self.fake.fee_threshold = 20
        env, _ = self._plan(os.urandom(3000))       # 5 chunks, band 12..48
        with mock.patch.object(core, "RECONCILE_GRACE_S", 0):
            res = core.execute_plan(env["plan_hash"])
        self.assertEqual(res["status"], "complete")
        self.assertTrue(all(f <= 48 for f in self.fake.submitted_fees))
        self.assertIn(24, self.fake.submitted_fees)     # bumped 12 -> 24
        self.assertEqual(res["fees_spent_actual_drops"], 5 * 24)

    def test_H01_requirement_above_band_halts(self):
        # network demands >= 100; band max is 48 -> halt, nothing lands
        self.fake.fee_threshold = 100
        env, _ = self._plan(os.urandom(3000))
        with self.assertRaises(core.Halt):
            core.execute_plan(env["plan_hash"])
        self.assertEqual(self.fake.outcomes, {})
        self.assertTrue(all(f <= 48 for f in self.fake.submitted_fees))

    def test_H01_budget_assertion_before_signing(self):
        # history already burned 235 of the 240-drop worst case on this
        # model_id (fees of validated txs count, even junk chunks) ->
        # the first new signature must be refused, zero submissions
        data = os.urandom(3000)
        env, _ = self._plan(data)
        payloads, manifest = xi.build_chunks_v2(data, "x.bin")
        junk = xi.pack_chunk(1, len(payloads),
                             bytes.fromhex(manifest["sha256"])[:16],
                             b"junk-data-not-the-plan-payload")
        self.fake.history.append(history_entry(junk, self.addr, fee="235"))
        with self.assertRaises(core.Halt) as cm:
            core.execute_plan(env["plan_hash"])
        self.assertIn("budget assertion", str(cm.exception))
        self.assertEqual(self.fake.submit_calls, 0)

class TestH02Provenance(ExecutorBase):
    def test_H02_foreign_chunk_ignored_by_resume_and_fetch(self):
        data = os.urandom(3000)
        env, _ = self._plan(data)
        payloads, manifest = xi.build_chunks_v2(data, "x.bin")
        # attacker sends the GENUINE manifest + chunk bytes from a
        # foreign account — provenance must still reject them
        for p in payloads:
            self.fake.history.append(history_entry(p, "rAttackerAccount"))
        with self.assertRaises(core.Halt):
            core.fetch_inscription("xrpl-testnet", self.addr,
                                   manifest["sha256"], "/tmp/never.bin")
        res = core.execute_plan(env["plan_hash"])
        self.assertEqual(res["status"], "complete")
        self.assertEqual(res["chunks_landed"], len(payloads))
        out = self._tmpfile(b"")
        info = core.fetch_inscription("xrpl-testnet", self.addr,
                                      manifest["sha256"], out)
        self.assertEqual(open(out, "rb").read(), data)
        self.assertEqual(info["sha256"], manifest["sha256"])

    def test_H02_conflicting_duplicate_first_validated_wins(self):
        payloads, manifest = xi.build_chunks_v2(os.urandom(2000), "x.bin")
        mid = bytes.fromhex(manifest["sha256"])[:16]
        good = xi.pack_chunk(1, len(payloads), mid, b"A" * 100)
        evil = xi.pack_chunk(1, len(payloads), mid, b"B" * 100)
        entries = [history_entry(good, "rOrigin"),
                   history_entry(evil, "rOrigin")]
        by = xi.collect_chunks(entries, "rOrigin")
        slot = by[mid.hex()]
        self.assertEqual(slot["chunks"][1], b"A" * 100)   # first wins
        self.assertEqual(slot["conflicts"], [1])          # conflict logged

def _install_test_key(key_id="test-audit"):
    """v0.2.2: the executor no longer generates policy keys — tests
    generate a throwaway keypair locally (cryptography) and install
    the PUBLIC half through the real ceremony function, exactly as
    the offline signing page flow does."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    from cryptography.hazmat.primitives import serialization
    sk = Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw,
                                       serialization.PublicFormat.Raw)
    priv = sk.private_bytes(serialization.Encoding.Raw,
                            serialization.PrivateFormat.Raw,
                            serialization.NoEncryption())
    if os.path.exists(core.policy_key_path()):
        os.remove(core.policy_key_path())
    rec = core.install_policy_key(pub.hex(), key_id,
                                  core.key_fingerprint(pub.hex()))
    return rec, priv.hex()

def _sign(priv_hex, payload_bytes):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    return Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(priv_hex)).sign(payload_bytes).hex()

class TestH03TrustBoundary(ExecutorBase):
    def test_H03_tampered_signed_policy_refused(self):
        rec, priv = _install_test_key("test-audit")
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        sig = _sign(priv, core.canonical_json(pol))
        core.save_policy_envelope(pol, signature=sig, key_id=rec["key_id"])
        eff, info = core.effective_policy()
        self.assertTrue(info["signed"])
        # tamper: raise a cap, keep the old signature
        tampered = json.loads(json.dumps(pol))
        tampered["fee_cap_drops"]["xrpl"] = 99999
        core.save_policy_envelope(tampered, signature=sig, key_id=rec["key_id"])
        with self.assertRaises(core.Halt) as cm:
            core.effective_policy()
        self.assertIn("SIGNATURE INVALID", str(cm.exception))
        # restore a clean unsigned testnet policy for other tests
        core.save_policy_envelope(json.loads(json.dumps(core.DEFAULT_POLICY)))

    def test_H03_unsigned_mainnet_lock_refused(self):
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        pol["network_lock"] = "mainnet"
        core.save_policy_envelope(pol)      # no signature
        try:
            with self.assertRaises(core.Halt):
                core.effective_policy()
        finally:
            core.save_policy_envelope(
                json.loads(json.dumps(core.DEFAULT_POLICY)))

    def test_H03_unsigned_caps_clamped_when_key_installed(self):
        # a policy key is installed (previous test); an unsigned policy
        # may only tighten caps relative to the defaults
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        pol["fee_cap_drops"]["xrpl"] = 99999
        pol["max_file_bytes"] = 10 ** 12
        core.save_policy_envelope(pol)
        try:
            eff, info = core.effective_policy()
            self.assertTrue(info["clamped"])
            self.assertEqual(eff["fee_cap_drops"]["xrpl"], 100)
            self.assertEqual(eff["max_file_bytes"], 26214400)
        finally:
            core.save_policy_envelope(
                json.loads(json.dumps(core.DEFAULT_POLICY)))

    def test_H03_wrong_signature_install_refused(self):
        rec = core.load_policy_key()
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        core.propose_policy(pol)
        with self.assertRaises(core.Halt):
            core.install_proposal("00" * 64)
        _pp, _h = core.propose_policy(pol)   # leave a clean proposal state
        os.remove(core._path("policy.proposal.json"))

    def test_H03_home_override_requires_test_mode(self):
        with mock.patch.dict(os.environ, {"INSCRIBE_TEST_MODE": "0"}):
            with self.assertRaises(core.Halt):
                core.home()

    def test_H03_test_mode_refuses_production_key(self):
        kp = core.policy_key_path()
        saved = open(kp).read() if os.path.exists(kp) else None
        try:
            with open(kp, "w") as f:
                json.dump({"key_id": "mike-policy-1", "alg": "ed25519",
                           "public_key_hex": "00" * 32}, f)
            with self.assertRaises(core.Halt):
                core.load_policy_key()
        finally:
            if saved is not None:
                with open(kp, "w") as f:
                    f.write(saved)

class TestExecutionIntegrity(ExecutorBase):
    def test_concurrent_executor_refused(self):
        env, _ = self._plan(os.urandom(1000))
        lock = core.ExecutorLock("xrpl-testnet", "other-plan")
        lock.acquire()
        try:
            with self.assertRaises(core.Halt) as cm:
                core.execute_plan(env["plan_hash"])
            self.assertIn("already running", str(cm.exception))
        finally:
            lock.release()

    def test_midrun_policy_change_stops_at_batch_boundary(self):
        env, _ = self._plan(os.urandom(60_000))     # 64 chunks -> 2 batches
        def tighten(client):
            if client.submit_calls >= 50:
                pol = json.loads(json.dumps(core.DEFAULT_POLICY))
                pol["fee_cap_drops"]["xrpl"] = 10   # below band max 48
                with open(core._path("policy.json"), "w") as f:
                    json.dump(pol, f)
                client.on_submit = None
        self.fake.on_submit = tighten
        try:
            with self.assertRaises(core.Halt) as cm:
                core.execute_plan(env["plan_hash"])
            self.assertIn("mid-run", str(cm.exception))
            landed = [e for e in self.fake.history
                      if e["tx_json"]["Account"] == self.addr]
            self.assertEqual(len(landed), 50)       # batch 1 only
        finally:
            core.save_policy_envelope(
                json.loads(json.dumps(core.DEFAULT_POLICY)))

    def test_failed_tx_fees_counted_on_resume(self):
        data = os.urandom(3000)                     # 5 chunks
        env, _ = self._plan(data)
        payloads, manifest = xi.build_chunks_v2(data, "x.bin")
        # chunk 1 landed (12 drops); a FAILED validated tx carrying
        # chunk 2's memo burned another 12 — resume must count both
        self.fake.history.append(history_entry(payloads[1], self.addr))
        self.fake.history.append(history_entry(
            payloads[2], self.addr, result="tecINSUFFICIENT_FUNDS"))
        res = core.execute_plan(env["plan_hash"])
        self.assertEqual(res["status"], "complete")
        # 24 pre-spent + 4 remaining chunks x 12 = 72 actual
        self.assertEqual(res["fees_spent_actual_drops"], 72)

    def test_unresolved_submission_blocks_resume(self):
        env, _ = self._plan(os.urandom(1000))
        # the stuck tx already sits AT its band max (48) — no escalation
        # headroom remains, so it must block rather than be replaced
        ckpt = {"plan_hash": env["plan_hash"],
                "submitted": [{"hash": "AB" * 32, "chunk": 0, "fee": 48,
                               "seq": 0, "lls": 10 ** 9}],
                "reconciled": {}, "batches": []}
        with open(core._path("runs", env["plan_hash"] + ".json"), "w") as f:
            json.dump(ckpt, f)
        with self.assertRaises(core.Halt) as cm:
            core.execute_plan(env["plan_hash"])
        self.assertIn("unresolved submission", str(cm.exception))
        self.assertEqual(self.fake.submit_calls, 0)

    def test_history_coverage_refusal(self):
        env, _ = self._plan(os.urandom(1000))       # floor ledger 500
        self.fake.complete_ledgers = "6000-999999999"
        with self.assertRaises(core.Halt) as cm:
            core.execute_plan(env["plan_hash"])
        self.assertIn("complete_ledgers", str(cm.exception))

    def test_xahau_mainnet_executor_refusal(self):
        env, _ = self._plan(os.urandom(1000))
        plan = json.loads(json.dumps(env["plan"]))
        plan["network"] = "xahau-mainnet"
        h = core.plan_hash(plan)
        with open(core._path("plans", h + ".json"), "w") as f:
            json.dump({"plan": plan, "plan_hash": h}, f)
        # v0.2.2: a mainnet plan's approval needs a policy-key
        # signature over the plan hash — install a throwaway test
        # key and sign (the executor-level refusal must STILL fire
        # before any of this matters at run time)
        _rec, priv = _install_test_key()
        core.record_approval(h, signature=_sign(priv, bytes.fromhex(h)))
        with mock.patch.object(core, "client_for",
                               side_effect=AssertionError("no RPC allowed")):
            with self.assertRaises(core.Halt) as cm:
                core.execute_plan(h)
        self.assertIn("EXECUTOR level", str(cm.exception))

    def test_tampered_plan_refused(self):
        env, _ = self._plan(os.urandom(1000))
        p = core._path("plans", env["plan_hash"] + ".json")
        raw = json.load(open(p))
        raw["plan"]["worst_case_total_drops"] += 1
        with open(p, "w") as f:
            json.dump(raw, f)
        with self.assertRaises(core.Halt):
            core.load_plan(env["plan_hash"])

    def test_schema_invalid_plan_refused_despite_valid_hash(self):
        env, _ = self._plan(os.urandom(1000))
        plan = json.loads(json.dumps(env["plan"]))
        plan["fee_band"]["per_chunk_base_fees"][0] = "12"   # string fee
        h = core.plan_hash(plan)                            # hash recomputed
        with open(core._path("plans", h + ".json"), "w") as f:
            json.dump({"plan": plan, "plan_hash": h}, f)
        with self.assertRaises(core.Halt) as cm:
            core.record_approval(h)
        self.assertIn("schema", str(cm.exception))

class TestWalletPurity(ExecutorBase):
    def test_purity_nft_refuses_mainnet_reports_testnet(self):
        self.fake.nfts = [{"NFTokenID": "00" * 32}]
        with self.assertRaises(core.Halt):
            core.check_wallet_purity(self.fake, self.addr, mainnet=True)
        rep = core.check_wallet_purity(self.fake, self.addr, mainnet=False)
        self.assertEqual(rep["nfts_held"], 1)

    def test_purity_nonzero_trustline_refuses_mainnet(self):
        self.fake.lines = [{"balance": "5", "currency": "USD",
                            "account": "rIssuer"}]
        with self.assertRaises(core.Halt):
            core.check_wallet_purity(self.fake, self.addr, mainnet=True)

    def test_purity_rpc_failure_is_fail_closed(self):
        self.fake.lines_error = "node exploded"
        with self.assertRaises(core.Halt):
            core.check_wallet_purity(self.fake, self.addr, mainnet=False)

class TestEncryptionFixes(ExecutorBase):
    def test_plaintext_change_under_salt_nonce_aborts(self):
        data = os.urandom(3000)
        env, path = self._plan(data, encrypt=True)
        with open(path, "wb") as f:
            f.write(os.urandom(3000))       # same size, different plaintext
        with self.assertRaises(core.Halt) as cm:
            core.execute_plan(env["plan_hash"])
        self.assertIn("salt/nonce", str(cm.exception))
        self.assertEqual(self.fake.submit_calls, 0)

class TestXMDL2Strict(unittest.TestCase):
    def setUp(self):
        os.environ["INSCRIBE_HOME"] = _TMP
        os.environ["INSCRIBE_TEST_MODE"] = "1"

    def test_malformed_headers_rejected(self):
        payloads, manifest = xi.build_chunks_v2(os.urandom(100), "x.bin")
        good = payloads[1]
        xi.decode_chunk_strict(good)                       # sanity
        cases = []
        cases.append(good[:40])                            # truncated header
        bad = bytearray(good); bad[0] = ord("Z"); cases.append(bytes(bad))
        bad = bytearray(good); bad[4] = 9; cases.append(bytes(bad))  # version
        bad = bytearray(good); bad[5:9] = (99).to_bytes(4, "big")
        cases.append(bytes(bad))                           # index >= total
        bad = bytearray(good); bad[-1] ^= 0xFF; cases.append(bytes(bad))  # hash
        bad = bytearray(good); bad[9:13] = (0).to_bytes(4, "big")
        cases.append(bytes(bad))                           # total 0
        for c in cases:
            with self.assertRaises(ValueError):
                xi.decode_chunk_strict(c)

    def test_oversized_manifest_counts_refused_pre_allocation(self):
        _p, manifest = xi.build_chunks_v2(os.urandom(100), "x.bin")
        evil = dict(manifest, data_chunks=10 ** 9)
        with self.assertRaises(ValueError):
            xi.validate_manifest(evil)
        evil2 = dict(manifest, size_bytes=10 ** 12)
        with self.assertRaises(ValueError):
            xi.validate_manifest(evil2)
        evil3 = dict(manifest, manifest_sha256="00" * 32)
        with self.assertRaises(ValueError):
            xi.validate_manifest(evil3)

    def test_xmdl1_decode_compat(self):
        blob = os.urandom(5000)
        payloads, manifest = xi.build_chunks(blob, "legacy.bin")   # v1
        for p in payloads:
            u = xi.decode_chunk_strict(p)
            self.assertEqual(u["version"], 1)
        by = xi.collect_chunks(
            [history_entry(p, "rOrigin") for p in payloads], "rOrigin")
        slot = by[bytes.fromhex(manifest["sha256"])[:16].hex()]
        rebuilt = xi.join_chunks(slot["chunks"], slot["manifest"])
        self.assertEqual(rebuilt, blob)

if __name__ == "__main__":
    unittest.main()
