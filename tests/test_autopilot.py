"""Unit tests for the autopilot core (AUTOPILOT-SPEC §11 + FIX-SPEC
v0.2.1 plan-shape updates) — no network."""
import hashlib, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

_TMP = tempfile.mkdtemp(prefix="inscribe-test-")
os.environ["INSCRIBE_HOME"] = _TMP
os.environ["INSCRIBE_TEST_MODE"] = "1"
os.environ["INSCRIBE_PASSPHRASE"] = "test-passphrase-123"

import inscribe_core as core

class _Base(unittest.TestCase):
    def setUp(self):
        os.environ["INSCRIBE_HOME"] = _TMP
        os.environ["INSCRIBE_TEST_MODE"] = "1"

class TestPlanHash(_Base):
    def test_hash_stable_under_key_reordering(self):
        plan = {"b": 2, "a": 1, "nested": {"y": [3, 4], "x": "z"}}
        shuffled = {"nested": {"x": "z", "y": [3, 4]}, "a": 1, "b": 2}
        self.assertEqual(core.plan_hash(plan), core.plan_hash(shuffled))
        self.assertEqual(core.plan_hash(plan),
                         hashlib.sha256(core.canonical(plan)).hexdigest())

    def test_any_field_change_changes_hash(self):
        plan = {"file": "a.bin", "total_chunks": 3, "worst_case_total_drops": 144}
        h = core.plan_hash(plan)
        for k in plan:
            changed = dict(plan); changed[k] = "tampered"
            self.assertNotEqual(core.plan_hash(changed), h)

class TestCaps(_Base):
    def setUp(self):
        super().setUp()
        self.policy = json.loads(json.dumps(core.DEFAULT_POLICY))
        # wallets must exist for plan building (address only, no seed use)
        for net in ("xrpl-testnet", "xahau-testnet"):
            p = core.wallet_path(net)
            if not os.path.exists(p):
                with open(p, "w") as f:
                    json.dump({"address": "rTestWalletAddressForUnitTestsOnly111",
                               "seed": "NOT-A-REAL-SEED-unit-tests-only",
                               "network": net,
                               "created_at": "2026-12-21T00:00:00+00:00"}, f)
                os.chmod(p, 0o600)

    def _tmpfile(self, data):
        fd, path = tempfile.mkstemp()
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return path

    def test_max_file_cap_refused(self):
        self.policy["max_file_bytes"] = 100
        path = self._tmpfile(os.urandom(101))
        with self.assertRaises(core.Halt):
            core.build_plan(path, "xrpl-testnet", self.policy, created_ledger_seq=500)

    def test_fee_cap_below_schedule_refused(self):
        self.policy["fee_cap_drops"]["xahau"] = 100   # schedule needs ~3684
        path = self._tmpfile(os.urandom(5000))
        with self.assertRaises(core.Halt):
            core.build_plan(path, "xahau-testnet", self.policy, created_ledger_seq=500)

    def test_plan_total_cap_refused(self):
        self.policy["plan_total_cap"]["XRP"] = "0.000001"  # 1 drop total
        path = self._tmpfile(os.urandom(5000))
        with self.assertRaises(core.Halt):
            core.build_plan(path, "xrpl-testnet", self.policy, created_ledger_seq=500)

    def test_mainnet_refused_while_locked(self):
        path = self._tmpfile(os.urandom(100))
        with self.assertRaises(core.Halt):
            core.build_plan(path, "xrpl-mainnet", self.policy, created_ledger_seq=500)

    def test_good_plan_builds_and_verifies(self):
        path = self._tmpfile(os.urandom(5000))
        env = core.build_plan(path, "xrpl-testnet", self.policy, created_ledger_seq=500)
        self.assertEqual(env["plan_hash"], core.plan_hash(env["plan"]))
        loaded = core.load_plan(env["plan_hash"])
        self.assertEqual(loaded["plan"]["total_chunks"], env["plan"]["total_chunks"])
        plan = env["plan"]
        self.assertEqual(plan["format"], "inscribe-plan/2")
        self.assertEqual(plan["worst_case_total_drops"],
                         sum(plan["fee_band"]["per_chunk_max_fees"]))
        self.assertEqual(len(plan["chunk_hashes"]), plan["total_chunks"])
        core.validate_plan_schema(plan)   # must not raise
        self.assertFalse(core.is_approved(env["plan_hash"]))
        core.record_approval(env["plan_hash"])
        self.assertTrue(core.is_approved(env["plan_hash"]))

class TestFeeBand(_Base):
    def test_xrpl_flat_band(self):
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        band = core.fee_band_for("xrpl-testnet", pol, [1015, 1015, 300])
        self.assertEqual(band["per_chunk_base_fees"], [12, 12, 12])
        self.assertEqual(band["per_chunk_max_fees"], [48, 48, 48])
        self.assertEqual(band["band_max_drops"], 48)

    def test_xahau_size_aware_band(self):
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        band = core.fee_band_for("xahau-testnet", pol, [1015, 100])
        import math
        self.assertEqual(band["per_chunk_base_fees"],
                         [math.ceil(30 + 3.6 * 1015), math.ceil(30 + 3.6 * 100)])
        self.assertEqual(band["per_chunk_max_fees"],
                         [min(5000, math.ceil(3684 * 1.25)), math.ceil(390 * 1.25)])

    def test_fee_over_cap_raises(self):
        with self.assertRaises(core.Halt):
            core.fee_band_compute("xahau-testnet", 100, [1015])

    def test_band_max_override_above_cap_raises(self):
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        with self.assertRaises(core.Halt):
            core.fee_band_for("xrpl-testnet", pol, [1015], max_override=10_000)

    def test_never_median(self):
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        for net in ("xrpl-testnet", "xahau-testnet"):
            band = core.fee_band_for(net, pol, [1015])
            self.assertNotIn("median", json.dumps(band))

class TestEncryption(_Base):
    def _manifest(self, enc):
        return dict(enc, format="XMDL/2")

    def test_round_trip(self):
        blob = os.urandom(100_000)
        ct, info = core.encrypt_inscription(blob, "hunter2-correct")
        self.assertNotEqual(ct, blob)
        out = core.decrypt_inscription(ct, self._manifest(info), "hunter2-correct")
        self.assertEqual(out, blob)
        self.assertEqual(info["plaintext_sha256"], hashlib.sha256(blob).hexdigest())

    def test_wrong_passphrase_fails_loudly(self):
        ct, info = core.encrypt_inscription(b"secret data", "right")
        with self.assertRaises(Exception):
            core.decrypt_inscription(ct, self._manifest(info), "wrong")

    def test_deterministic_with_fixed_salt_nonce(self):
        # executor re-derives the ciphertext from the plan's salt/nonce
        salt, nonce = os.urandom(16), os.urandom(12)
        a, _ = core.encrypt_inscription(b"data", "pw", salt=salt, nonce=nonce)
        b, _ = core.encrypt_inscription(b"data", "pw", salt=salt, nonce=nonce)
        self.assertEqual(a, b)

    def test_tampered_manifest_metadata_fails_aad(self):
        ct, info = core.encrypt_inscription(b"data", "pw")
        man = self._manifest(info)
        man["plaintext_sha256"] = hashlib.sha256(b"other").hexdigest()
        with self.assertRaises(Exception):
            core.decrypt_inscription(ct, man, "pw")

    def test_kdf_params_validated(self):
        ct, info = core.encrypt_inscription(b"data", "pw")
        man = self._manifest(info)
        man["kdf"] = dict(man["kdf"], n=2 ** 18)   # outside the accepted set
        with self.assertRaises(core.Halt):
            core.decrypt_inscription(ct, man, "pw")

class TestResumeDiff(_Base):
    def test_analyze_byte_exact_and_provenance(self):
        from xrpl_inscribe import build_chunks_v2, MEMO_TYPE
        blob = os.urandom(3000)
        payloads, manifest = build_chunks_v2(blob, "f.bin")
        plan = {"file_sha256": manifest["sha256"], "wallet": "rOrigin"}
        def entry(payload, account="rOrigin", result="tesSUCCESS", fee="12"):
            return {"validated": True,
                    "meta": {"TransactionResult": result},
                    "tx_json": {"Account": account,
                                "TransactionType": "AccountSet", "Fee": fee,
                                "Memos": [{"Memo": {
                                    "MemoType": MEMO_TYPE.encode().hex().upper(),
                                    "MemoData": payload.hex().upper()}}]}}
        txs = [entry(payloads[0]), entry(payloads[1]), entry(payloads[3])]
        landed, spent, _ = core._analyze(txs, plan, payloads)
        self.assertEqual(landed, {0, 1, 3})         # chunk 2 + 4 missing
        self.assertEqual(spent, 36)
        # a foreign-account copy of chunk 2 must NOT count as landed
        txs2 = txs + [entry(payloads[2], account="rAttacker")]
        landed2, _, _ = core._analyze(txs2, plan, payloads)
        self.assertEqual(landed2, {0, 1, 3})
        # a byte-corrupted own-account chunk 2 must NOT count either
        bad = bytearray(payloads[2]); bad[-1] ^= 0xFF
        from xrpl_inscribe import pack_chunk
        bad_payload = pack_chunk(2, len(payloads),
                                 bytes.fromhex(manifest["sha256"])[:16],
                                 bytes(bad[61:]))
        txs3 = txs + [entry(bad_payload)]
        landed3, _, _ = core._analyze(txs3, plan, payloads)
        self.assertEqual(landed3, {0, 1, 3})

    def test_mixed_version_manifests(self):
        # live-drill finding (v0.2.1 drill A): an XMDL/1 and an XMDL/2
        # inscription of the SAME content share model_id + data chunks;
        # the v1 manifest must not satisfy a v2 plan's chunk 0 (or v.v.)
        from xrpl_inscribe import build_chunks, build_chunks_v2, MEMO_TYPE
        blob = os.urandom(2000)
        p1, m1 = build_chunks(blob, "f.bin")
        p2, m2 = build_chunks_v2(blob, "f.bin")
        self.assertEqual(m1["sha256"], m2["sha256"])
        plan = {"file_sha256": m2["sha256"], "wallet": "rOrigin"}
        def entry(payload):
            return {"validated": True,
                    "meta": {"TransactionResult": "tesSUCCESS"},
                    "tx_json": {"Account": "rOrigin",
                                "TransactionType": "AccountSet", "Fee": "12",
                                "Memos": [{"Memo": {
                                    "MemoType": MEMO_TYPE.encode().hex().upper(),
                                    "MemoData": payload.hex().upper()}}]}}
        txs = [entry(p1[0])] + [entry(p) for p in p2[1:]]
        landed, _, _ = core._analyze(txs, plan, p2)
        self.assertEqual(landed, set(range(1, len(p2))))   # no chunk 0 yet
        txs.append(entry(p2[0]))
        landed, _, _ = core._analyze(txs, plan, p2)
        self.assertEqual(landed, set(range(len(p2))))      # now complete

class TestNetworkLock(_Base):
    def test_lock_gate(self):
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        core.check_network_allowed("xrpl-testnet", pol)   # no raise
        with self.assertRaises(core.Halt):
            core.check_network_allowed("xrpl-mainnet", pol)   # locked
        pol["network_lock"] = "mainnet"
        with self.assertRaises(core.Halt):
            core.check_network_allowed("xrpl-mainnet", pol)   # test mode refuses

    def test_lock_gate_without_test_mode(self):
        import unittest.mock as mock
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        pol["network_lock"] = "mainnet"
        with mock.patch.dict(os.environ, {"INSCRIBE_TEST_MODE": "0"}):
            core.check_network_allowed("xrpl-mainnet", pol)   # no raise

if __name__ == "__main__":
    unittest.main()
