"""Decisive regression tests for the SOL re-audit of v0.2.1
(FIX-SPEC-V022). Classes map to the re-audit's seven scenarios plus
the trust-anchor tests. The executor runs end-to-end against a fake
in-process ledger: real signing (offline), fake submission."""
import hashlib, json, os, sys, tempfile, unittest
import unittest.mock as mock
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

_TMP = tempfile.mkdtemp(prefix="inscribe-v022-")
os.environ["INSCRIBE_HOME"] = _TMP
os.environ["INSCRIBE_TEST_MODE"] = "1"
os.environ["INSCRIBE_PASSPHRASE"] = "v022-passphrase"

import inscribe_core as core
import xrpl_inscribe as xi
import xrpl.transaction as xrpl_tx

class _Resp:
    def __init__(self, result, successful=True):
        self.result = result
        self._successful = successful
    def is_successful(self):
        return self._successful

class FakeClient:
    """A minimal in-memory XRPL-family node (v0.2.2 harness)."""
    def __init__(self, address):
        self.address = address
        self.sequence = 0
        self.balance = 100_000 * 1_000_000
        self.owner_count = 0
        self.history = []            # account_tx entries, ledger order
        self.outcomes = {}           # tx hash -> {"result","fee"}
        self.lines = []
        self.nfts = []
        self.lines_error = None      # AccountLines raises
        self.nfts_error = None       # AccountNFTs raises
        self.lines_missing = False   # AccountLines result lacks "lines"
        self.nfts_missing = False    # AccountNFTs result lacks the field
        self.omit_reserves = False   # ServerInfo lacks reserve fields
        self.rpc_error_types = set() # request types answered with an error response
        self.complete_ledgers = "1-999999999"
        self.ledger_seq = 1000
        self.fee_threshold = 0
        self.queue_mode = False
        self.stuck = {}
        self.submit_calls = 0
        self.submitted_fees = []
        self.on_submit = None

    def request(self, req):
        name = type(req).__name__
        if name in self.rpc_error_types:
            return _Resp({"error": "actNotFound",
                          "error_message": "synthetic RPC error"},
                         successful=False)
        if name == "AccountInfo":
            return _Resp({"account_data": {
                "Balance": str(self.balance), "Sequence": self.sequence,
                "OwnerCount": self.owner_count}})
        if name == "ServerInfo":
            led = {"seq": self.ledger_seq}
            if not self.omit_reserves:
                led["reserve_base_xrp"] = 1.0
                led["reserve_inc_xrp"] = 0.2
            return _Resp({"info": {"validated_ledger": led,
                                   "complete_ledgers": self.complete_ledgers}})
        if name == "AccountTx":
            return _Resp({"transactions": list(self.history)})
        if name == "AccountLines":
            if self.lines_error:
                raise RuntimeError(self.lines_error)
            if self.lines_missing:
                return _Resp({"account": self.address})
            return _Resp({"lines": list(self.lines)})
        if name == "AccountNFTs":
            if self.nfts_error:
                raise RuntimeError(self.nfts_error)
            if self.nfts_missing:
                return _Resp({"account": self.address})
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
                  validated=True, seq=0):
    pseudo_hash = hashlib.sha256(
        payload + fee.encode() + str(seq).encode()).hexdigest().upper()
    return {"validated": validated,
            "meta": {"TransactionResult": result},
            "ledger_index": 500,
            "tx_json": {"Account": account, "TransactionType": "AccountSet",
                        "Fee": fee, "Sequence": seq, "hash": pseudo_hash,
                        "Memos": [{"Memo": {
                            "MemoType": xi.MEMO_TYPE.encode().hex().upper(),
                            "MemoData": payload.hex().upper()}}]}}

class ExecutorBase(unittest.TestCase):
    def setUp(self):
        os.environ["INSCRIBE_HOME"] = _TMP
        os.environ["INSCRIBE_TEST_MODE"] = "1"
        # per-test run-state isolation: the journal is wallet-wide
        # by design (H-04) and stale checkpoints migrate into it, so
        # a previous test's unresolved entry would correctly block
        # this test's plans — clear run state between tests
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
        env = core.build_plan(path, network, policy, created_ledger_seq=500,
                              **kw)
        if approve:
            core.record_approval(env["plan_hash"])
        return env, path

    def _write_ckpt(self, plan_hash, submitted, reconciled=None):
        ckpt = {"plan_hash": plan_hash, "submitted": submitted,
                "reconciled": reconciled or {}, "batches": []}
        p = core._path("runs", plan_hash + ".json")
        with open(p, "w") as f:
            json.dump(ckpt, f)
        return p

class TestH011CumulativeLedger(ExecutorBase):
    """SOL scenario 1 + 2: resume fee accounting (H-01.1)."""

    def _near_ceiling_setup(self, junk_fee):
        """A 5-chunk plan (worst case 240) with `junk_fee` drops of
        historical spend already burned on its model_id by a FAILED
        validated tx (fees count, chunks don't land — the audit's
        accounting point) and one chunk's tx stuck pending at
        12 drops (band max 48)."""
        data = os.urandom(3000)
        env, _ = self._plan(data)
        payloads, manifest = xi.build_chunks_v2(data, "x.bin")
        self.fake.history.append(history_entry(
            payloads[2], self.addr, fee=str(junk_fee),
            result="tecINSUFFICIENT_FUNDS", seq=7))
        stuck_hash = "CD" * 32
        self._write_ckpt(env["plan_hash"], [
            {"hash": stuck_hash, "chunk": 1, "fee": 12, "seq": 0,
             "lls": 10 ** 9}])
        return env

    def test_H011_resume_bump_near_ceiling_halts_pre_signature(self):
        # 228 already spent + 12 obligated = 240 = the worst case.
        # The stuck tx's bump to 24 would take the total to 252 —
        # the v0.2.1 executor signed it (its counter read 0); the
        # cumulative ledger must refuse BEFORE any signature.
        env = self._near_ceiling_setup(228)
        with mock.patch.object(core, "RECONCILE_GRACE_S", 0):
            with self.assertRaises(core.Halt) as cm:
                core.execute_plan(env["plan_hash"])
        self.assertIn("budget assertion", str(cm.exception))
        self.assertEqual(self.fake.submit_calls, 0)      # zero signatures
        self.assertEqual(self.fake.outcomes, {})

    def test_H011_resume_bump_within_budget_completes(self):
        # twin: 150 spent + 12 obligated; the bump to 24 fits
        # (150 + 24 <= 240) and the run completes; the receipt shows
        # ACTUAL fees: 150 junk + 24 bump + 4 x 12 = 222.
        env = self._near_ceiling_setup(150)
        with mock.patch.object(core, "RECONCILE_GRACE_S", 0):
            res = core.execute_plan(env["plan_hash"])
        self.assertEqual(res["status"], "complete")
        self.assertEqual(res["fees_spent_actual_drops"], 222)
        self.assertIn(24, self.fake.submitted_fees)

    def _journal_with_entry(self, plan_hash, tx_hash, fee=12):
        journal = core.Journal("xrpl-testnet")
        e = journal.add({"plan_hash": plan_hash, "chunk": 0, "seq": 0,
                         "fee": fee, "lls": 10 ** 9,
                         "ledger_seq_at_submit": 900,
                         "local_hash": None, "hash": tx_hash,
                         "supersedes": None})
        return journal, e

    def test_H011_validated_fee_moves_atomically(self):
        # SOL scenario 2: a tx that validates DURING reconciliation
        # must enter validated spend in the same step that removes
        # its obligation — committed must never dip (112 -> 112).
        h = "EE" * 32
        self.fake.outcomes[h] = {"result": "tesSUCCESS", "fee": 12}
        journal, e = self._journal_with_entry("atomic-plan-1", h)
        ledger = core.SpendLedger(1000)
        ledger.reset(100, {e["id"]: 12})
        self.assertEqual(ledger.committed, 112)
        plan = {"wallet": self.addr, "network": "xrpl-testnet"}
        core._reconcile_journal(self.fake, journal, ledger, plan,
                                "atomic-plan-1", [], None, None,
                                wait=False, counted_hashes=set())
        self.assertEqual(ledger.validated, 112)
        self.assertEqual(ledger.obligated, {})
        self.assertEqual(ledger.committed, 112)
        self.assertEqual(journal.unresolved("atomic-plan-1"), [])

    def test_H011_scan_counted_fee_never_double_counted(self):
        # the same, but the fee was already inside the scan figure:
        # resolving the obligation must NOT add it a second time
        h = "EE" * 32
        self.fake.outcomes[h] = {"result": "tesSUCCESS", "fee": 12}
        journal, e = self._journal_with_entry("atomic-plan-2", h)
        ledger = core.SpendLedger(1000)
        ledger.reset(112, {e["id"]: 12})
        plan = {"wallet": self.addr, "network": "xrpl-testnet"}
        core._reconcile_journal(self.fake, journal, ledger, plan,
                                "atomic-plan-2", [], None, None,
                                wait=False, counted_hashes={h})
        self.assertEqual(ledger.validated, 112)
        self.assertEqual(ledger.obligated, {})

class TestH04Journal(ExecutorBase):
    """SOL scenario 4: journal-before-submit (H-04)."""

    def test_H04_crash_after_submit_resolved_by_sequence_scan(self):
        # a tx was signed, journaled, and ACCEPTED by the network,
        # but the process died before the response hash was recorded
        # (journal hash is None; only the locally computed hash and
        # the sequence survive). The next run must resolve it by
        # sequence scan — not resubmit the chunk, not halt.
        data = os.urandom(3000)
        env, _ = self._plan(data)
        plan = env["plan"]
        payloads, _m = xi.build_chunks_v2(data, plan["file"])
        stx = core._build_chunk_tx(self.wallet, plan, payloads[0], 12,
                                   0, 10 ** 9)
        local_hash = core._local_tx_hash(stx)
        self.assertTrue(local_hash and len(local_hash) == 64)
        fake_submit(stx, self.fake)          # network accepted it
        journal = core.Journal("xrpl-testnet")
        e = journal.add({"plan_hash": env["plan_hash"], "chunk": 0,
                         "seq": 0, "fee": 12, "lls": 10 ** 9,
                         "ledger_seq_at_submit": 900,
                         "local_hash": local_hash, "hash": None,
                         "supersedes": None})
        res = core.execute_plan(env["plan_hash"])
        self.assertEqual(res["status"], "complete")
        after = [x for x in core.Journal("xrpl-testnet").entries
                 if x["id"] == e["id"]][0]
        self.assertEqual(after["state"], "reconciled")
        self.assertEqual(after["result"], "tesSUCCESS")
        # chunk 0 was NOT resubmitted: 1 (crashed) + 4 (rest) submits
        self.assertEqual(self.fake.submit_calls, 5)

    def test_H04_unresolvable_journal_entry_halts(self):
        # an entry that can neither validate, be proven consumed,
        # nor provably expire — and whose fee is already AT the band
        # max, so no fee-bump remedy exists — blocks ALL new signing
        data = os.urandom(3000)
        env, _ = self._plan(data)
        journal = core.Journal("xrpl-testnet")
        journal.add({"plan_hash": env["plan_hash"], "chunk": 0,
                     "seq": 0, "fee": 48, "lls": 10 ** 9,
                     "ledger_seq_at_submit": 900,
                     "local_hash": None, "hash": "FF" * 32,
                     "supersedes": None})
        with self.assertRaises(core.Halt) as cm:
            core.execute_plan(env["plan_hash"])
        self.assertIn("unresolved submission", str(cm.exception))
        self.assertEqual(self.fake.submit_calls, 0)

    def test_H04_other_plan_outstanding_blocks_new_plan(self):
        # wallet-wide reconciliation: another plan's unresolved
        # entry blocks this plan before its first signature
        data = os.urandom(100)
        env, _ = self._plan(data)
        journal = core.Journal("xrpl-testnet")
        journal.add({"plan_hash": "f" * 64, "chunk": 0, "seq": 0,
                     "fee": 12, "lls": 10 ** 9,
                     "ledger_seq_at_submit": 900,
                     "local_hash": None, "hash": "AB" * 32,
                     "supersedes": None})
        with self.assertRaises(core.Halt) as cm:
            core.execute_plan(env["plan_hash"])
        self.assertIn("wallet-wide", str(cm.exception))
        self.assertEqual(self.fake.submit_calls, 0)

    def test_H04_created_ledger_seq_mandatory(self):
        path = self._tmpfile(b"data")
        policy = core.load_policy()
        with self.assertRaises(core.Halt):
            core.build_plan(path, "xrpl-testnet", policy)
        env, _ = self._plan(b"data")
        plan = dict(env["plan"])
        plan["created_ledger_seq"] = None
        with self.assertRaises(core.Halt):
            core.validate_plan_schema(plan)

    def test_H04_journal_records_every_submission(self):
        data = os.urandom(100)
        env, _ = self._plan(data)
        res = core.execute_plan(env["plan_hash"])
        self.assertEqual(res["status"], "complete")
        entries = [e for e in core.Journal("xrpl-testnet").entries
                   if e["plan_hash"] == env["plan_hash"]]
        self.assertEqual(len(entries), env["plan"]["total_chunks"])
        for e in entries:
            self.assertEqual(e["state"], "reconciled")
            self.assertEqual(e["fee_actual"], 12)
            self.assertTrue(e["local_hash"]
                            and len(e["local_hash"]) == 64)
            self.assertTrue(e["hash"])   # response hash recorded

class TestFailClosedRPC(ExecutorBase):
    """SOL scenario 6: RPC failure modes must halt, never default."""

    def test_rpc_error_status_halts_account_info(self):
        self.fake.rpc_error_types = {"AccountInfo"}
        with self.assertRaises(core.Halt):
            core._account_info(self.fake, self.addr)

    def test_rpc_error_status_halts_purity(self):
        self.fake.rpc_error_types = {"AccountLines"}
        with self.assertRaises(core.Halt):
            core.check_wallet_purity(self.fake, self.addr, True)

    def test_missing_lines_field_is_an_error(self):
        self.fake.lines_missing = True
        with self.assertRaises(core.Halt):
            core.check_wallet_purity(self.fake, self.addr, False)

    def test_missing_nfts_field_is_an_error(self):
        self.fake.nfts_missing = True
        with self.assertRaises(core.Halt):
            core.check_wallet_purity(self.fake, self.addr, False)

    def test_missing_reserve_data_halts(self):
        self.fake.omit_reserves = True
        with self.assertRaises(core.Halt):
            core.reserve_drops(self.fake, self.addr)

    def test_failed_tx_lookup_is_pending_not_expired(self):
        # a lookup failure must never be read as expiry (H-04):
        # reconcile_tx reports pending; the journal's coverage
        # proof is the only expiry path
        self.fake.rpc_error_types = {"Tx"}
        out = core.reconcile_tx(self.fake, "AB" * 32)
        self.assertEqual(out["state"], "pending")

class TestXMDL2Consistency(ExecutorBase):
    """SOL scenario 7: header-total agreement + manifest binding."""

    def test_conflicting_total_chunk_rejected(self):
        data = os.urandom(3000)
        payloads, manifest = xi.build_chunks_v2(data, "x.bin")
        mid = bytes.fromhex(manifest["sha256"])[:16]
        entries = [history_entry(p, self.addr) for p in payloads]
        evil = xi.pack_chunk(2, len(payloads) + 5, mid,
                             b"conflicting-total-bytes", version=2)
        entries.append(history_entry(evil, self.addr))
        by_model = xi.collect_chunks(entries, self.addr)
        slot = by_model[mid.hex()]
        self.assertEqual(len(slot["total_conflicts"]), 1)
        self.assertEqual(slot["total_conflicts"][0]["declared"],
                         len(payloads) + 5)
        # the genuine chunk 2 is intact and the file still verifies
        blob = xi.join_chunks(slot["chunks"], slot["manifest"])
        self.assertEqual(blob, data)

    def test_manifest_model_id_mismatch_rejected(self):
        # a manifest whose content hash does NOT derive the header
        # model_id it arrived under is rejected at collection, so
        # fetch finds no manifest for that model_id at all
        data_a = os.urandom(100)
        _pa, man_a = xi.build_chunks_v2(data_a, "a.bin")
        data_b = os.urandom(100)
        payloads_b, man_b = xi.build_chunks_v2(data_b, "b.bin")
        mid_b = bytes.fromhex(man_b["sha256"])[:16]
        evil0 = xi.pack_chunk(0, len(payloads_b), mid_b,
                              xi.canonical_json(man_a), version=2)
        entries = [history_entry(evil0, self.addr)]
        entries += [history_entry(p, self.addr) for p in payloads_b[1:]]
        by_model = xi.collect_chunks(entries, self.addr)
        slot = by_model[mid_b.hex()]
        self.assertEqual(slot["manifests"], [])
        self.assertEqual(len(slot["manifest_rejects"]), 1)
        out = os.path.join(_TMP, "should-not-exist.bin")
        with self.assertRaises(core.Halt):
            core.fetch_inscription("xrpl-testnet", self.addr,
                                   mid_b.hex(), out)
        self.assertFalse(os.path.exists(out))

    def test_encrypted_at_cap_fetch_bound(self):
        # size_bytes measures ciphertext (plaintext + 16-byte GCM
        # tag): an exactly-at-cap encrypted inscription must pass a
        # max+16 bound and be refused by a plain max bound
        _p, man = xi.build_chunks_v2(
            b"abc", "a.bin",
            extra={"encrypted": True, "kdf": {"name": "scrypt"},
                   "salt": "00" * 16, "nonce": "00" * 12,
                   "plaintext_sha256": "0" * 64})
        man["size_bytes"] = 26214400 + 16
        man["data_chunks"] = -(-man["size_bytes"] // xi.CHUNK_DATA)
        man["manifest_sha256"] = xi.manifest_sha256(man)
        with self.assertRaises(ValueError) as cm:
            xi.join_chunks({}, man, max_blob_bytes=26214400)
        self.assertIn("exceeds", str(cm.exception))
        with self.assertRaises(ValueError) as cm:
            xi.join_chunks({}, man, max_blob_bytes=26214400 + 16)
        self.assertIn("missing chunks", str(cm.exception))

if __name__ == "__main__":
    unittest.main()
