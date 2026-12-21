"""Unit tests for the v0.2 autopilot core (AUTOPILOT-SPEC §11) — no network."""
import hashlib, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

_TMP = tempfile.mkdtemp(prefix="inscribe-test-")
os.environ["INSCRIBE_HOME"] = _TMP
os.environ["INSCRIBE_PASSPHRASE"] = "test-passphrase-123"

import inscribe_core as core

class TestPlanHash(unittest.TestCase):
    def test_hash_stable_under_key_reordering(self):
        plan = {"b": 2, "a": 1, "nested": {"y": [3, 4], "x": "z"}}
        shuffled = {"nested": {"x": "z", "y": [3, 4]}, "a": 1, "b": 2}
        self.assertEqual(core.plan_hash(plan), core.plan_hash(shuffled))
        self.assertEqual(core.plan_hash(plan),
                         hashlib.sha256(core.canonical(plan)).hexdigest())

    def test_any_field_change_changes_hash(self):
        plan = {"file": "a.bin", "total_chunks": 3, "total_fee_cap_drops": 36}
        h = core.plan_hash(plan)
        for k in plan:
            changed = dict(plan); changed[k] = "tampered"
            self.assertNotEqual(core.plan_hash(changed), h)

class TestCaps(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads(json.dumps(core.DEFAULT_POLICY))
        # a wallet must exist for plan building (address only, no seed use)
        if not os.path.exists(core.wallet_path()):
            with open(core.wallet_path(), "w") as f:
                json.dump({"address": "rTestWalletAddressForUnitTestsOnly111",
                           "seed": "sEdUnitTestSeedNotRealxxxxxxxxxx",
                           "created_at": "2026-12-21T00:00:00+00:00"}, f)
            os.chmod(core.wallet_path(), 0o600)

    def _tmpfile(self, data):
        fd, path = tempfile.mkstemp()
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return path

    def test_max_file_cap_refused(self):
        self.policy["max_file_bytes"] = 100
        path = self._tmpfile(os.urandom(101))
        with self.assertRaises(core.Halt):
            core.build_plan(path, "xrpl-testnet", self.policy)

    def test_fee_cap_below_schedule_refused(self):
        self.policy["fee_cap_drops"]["xahau"] = 100   # schedule needs ~3684
        path = self._tmpfile(os.urandom(5000))
        with self.assertRaises(core.Halt):
            core.build_plan(path, "xahau-testnet", self.policy)

    def test_plan_total_cap_refused(self):
        self.policy["plan_total_cap"]["XRP"] = "0.000001"  # 1 drop total
        path = self._tmpfile(os.urandom(5000))
        with self.assertRaises(core.Halt):
            core.build_plan(path, "xrpl-testnet", self.policy)

    def test_mainnet_refused_while_locked(self):
        path = self._tmpfile(os.urandom(100))
        with self.assertRaises(core.Halt):
            core.build_plan(path, "xrpl-mainnet", self.policy)

    def test_good_plan_builds_and_verifies(self):
        path = self._tmpfile(os.urandom(5000))
        env = core.build_plan(path, "xrpl-testnet", self.policy)
        self.assertEqual(env["plan_hash"], core.plan_hash(env["plan"]))
        loaded = core.load_plan(env["plan_hash"])
        self.assertEqual(loaded["plan"]["total_chunks"], env["plan"]["total_chunks"])
        self.assertFalse(core.is_approved(env["plan_hash"]))
        core.record_approval(env["plan_hash"])
        self.assertTrue(core.is_approved(env["plan_hash"]))

class TestFeeSchedule(unittest.TestCase):
    def test_xrpl_flat_12(self):
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        s = core.fee_schedule_for("xrpl-testnet", pol)
        self.assertEqual(core.fee_for_chunk(s, 1015), 12)
        self.assertEqual(core.fee_for_chunk(s, 100), 12)

    def test_xahau_size_aware_math(self):
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        s = core.fee_schedule_for("xahau-testnet", pol)
        import math
        self.assertEqual(core.fee_for_chunk(s, 1015), math.ceil(30 + 3.6 * 1015))  # 3684
        self.assertEqual(core.fee_for_chunk(s, 100), math.ceil(30 + 3.6 * 100))    # 390
        self.assertGreater(core.fee_for_chunk(s, 1015), core.fee_for_chunk(s, 100))

    def test_fee_over_cap_raises(self):
        s = {"model": "size-aware", "base_drops": 30, "per_byte": 3.6, "cap_drops": 100}
        with self.assertRaises(core.Halt):
            core.fee_for_chunk(s, 1015)

    def test_never_median(self):
        # the schedule is derived from constants only — no RPC, no median_fee
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        for net in ("xrpl-testnet", "xahau-testnet"):
            s = core.fee_schedule_for(net, pol)
            self.assertNotIn("median", json.dumps(s))

class TestEncryption(unittest.TestCase):
    def test_round_trip(self):
        blob = os.urandom(100_000)
        ct, info = core.encrypt_blob(blob, "hunter2-correct")
        self.assertNotEqual(ct, blob)
        out = core.decrypt_blob(ct, info, "hunter2-correct")
        self.assertEqual(out, blob)
        self.assertEqual(info["plaintext_sha256"], hashlib.sha256(blob).hexdigest())

    def test_wrong_passphrase_fails_loudly(self):
        ct, info = core.encrypt_blob(b"secret data", "right")
        with self.assertRaises(Exception):
            core.decrypt_blob(ct, info, "wrong")

    def test_deterministic_with_fixed_salt_nonce(self):
        # executor re-derives the ciphertext from the plan's salt/nonce
        salt, nonce = os.urandom(16), os.urandom(12)
        a, _ = core.encrypt_blob(b"data", "pw", salt=salt, nonce=nonce)
        b, _ = core.encrypt_blob(b"data", "pw", salt=salt, nonce=nonce)
        self.assertEqual(a, b)

class TestResumeDiff(unittest.TestCase):
    def test_missing_indices(self):
        landed = {0: b"m", 1: b"a", 2: b"b", 5: b"c"}
        self.assertEqual(core.missing_indices(8, landed), [3, 4, 6, 7])
        self.assertEqual(core.missing_indices(3, {0: b"", 1: b"", 2: b""}), [])
        self.assertEqual(core.missing_indices(2, {}), [0, 1])

    def test_landed_chunks_from_fixture(self):
        # recorded-history-style fixture: build tx_json dicts like account_tx returns
        from xrpl_inscribe import build_chunks, MEMO_TYPE
        blob = os.urandom(3000)
        payloads, manifest = build_chunks(blob, "f.bin")
        model_id = bytes.fromhex(manifest["sha256"])[:16]
        txs = []
        for i in (0, 1, 3):   # chunk 2 deliberately absent
            txs.append({"tx_json": {"Account": "rX", "Memos": [
                {"Memo": {"MemoType": MEMO_TYPE.encode().hex().upper(),
                          "MemoData": payloads[i].hex().upper()}}]}})
        landed = core.landed_chunks(txs, model_id)
        self.assertEqual(sorted(landed), [0, 1, 3])
        self.assertEqual(len(payloads), 5)  # manifest + 4 data chunks for 3000 B
        self.assertEqual(core.missing_indices(len(payloads), landed), [2, 4])

class TestNetworkLock(unittest.TestCase):
    def test_lock_gate(self):
        pol = json.loads(json.dumps(core.DEFAULT_POLICY))
        core.check_network_allowed("xrpl-testnet", pol)   # no raise
        with self.assertRaises(core.Halt):
            core.check_network_allowed("xrpl-mainnet", pol)
        pol["network_lock"] = "mainnet"
        core.check_network_allowed("xrpl-mainnet", pol)   # no raise

if __name__ == "__main__":
    unittest.main()
