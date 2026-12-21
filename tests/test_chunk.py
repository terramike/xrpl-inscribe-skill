"""Local round-trip tests for the XMDL/1 chunk format — no network."""
import hashlib, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from xrpl_inscribe import build_chunks, unpack_chunk, join_chunks, CHUNK_DATA

class TestChunkFormat(unittest.TestCase):
    def test_round_trip_random_file(self):
        blob = os.urandom(219_522)  # the spike model's exact size
        payloads, manifest = build_chunks(blob, "model.bin")
        self.assertEqual(len(payloads), 1 + 231)
        chunks = {}
        for p in payloads:
            self.assertLessEqual(len(p), 1015)
            u = unpack_chunk(p)
            self.assertIsNotNone(u)
            self.assertTrue(u["hash_ok"])
            if u["index"] > 0:
                chunks[u["index"]] = u["data"]
        rebuilt = join_chunks(chunks, manifest)
        self.assertEqual(rebuilt, blob)
        self.assertEqual(hashlib.sha256(rebuilt).hexdigest(), manifest["sha256"])

    def test_empty_and_small(self):
        for blob in (b"", b"x", b"y" * CHUNK_DATA, b"z" * (CHUNK_DATA + 1)):
            payloads, manifest = build_chunks(blob, "f.bin")
            chunks = {}
            man = None
            for p in payloads:
                u = unpack_chunk(p)
                if u["index"] == 0:
                    import json; man = json.loads(u["data"])
                else:
                    chunks[u["index"]] = u["data"]
            self.assertEqual(join_chunks(chunks, man), blob)

    def test_corruption_detected(self):
        blob = os.urandom(5000)
        payloads, manifest = build_chunks(blob, "f.bin")
        bad = bytearray(payloads[3]); bad[-1] ^= 0xFF
        self.assertFalse(unpack_chunk(bytes(bad))["hash_ok"])

    def test_missing_chunk_detected(self):
        blob = os.urandom(5000)
        payloads, manifest = build_chunks(blob, "f.bin")
        chunks = {}
        for p in payloads[1:-1]:  # drop the last data chunk
            u = unpack_chunk(p); chunks[u["index"]] = u["data"]
        with self.assertRaises(ValueError):
            join_chunks(chunks, manifest)

if __name__ == "__main__":
    unittest.main()
