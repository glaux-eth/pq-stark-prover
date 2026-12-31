import csv
import gzip
import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts import check_eip8288_vectors as vectors
from scripts import check_upstream_lock as upstream


class UpstreamLockTests(unittest.TestCase):
    def test_bundled_lock(self):
        self.assertEqual(upstream.check(), (5, 2))

    def test_modified_snapshot_at_same_length(self):
        with tempfile.TemporaryDirectory(dir=vectors.VECTORS) as temp:
            root = Path(temp)
            shutil.copytree(upstream.ROOT / "upstream", root / "upstream")
            shutil.copyfile(upstream.ROOT / "upstream-lock.json", root / "upstream-lock.json")
            spec = root / "upstream" / "pr-13057.diff.gz"
            original = gzip.decompress(spec.read_bytes())
            spec.write_bytes(gzip.compress(b"X" + original[1:], mtime=0))
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                upstream.check(root)

    def test_mismatched_comparison_url(self):
        with tempfile.TemporaryDirectory(dir=vectors.VECTORS) as temp:
            root = Path(temp)
            shutil.copytree(upstream.ROOT / "upstream", root / "upstream")
            lock = json.loads((upstream.ROOT / "upstream-lock.json").read_text())
            lock["snapshots"]["pr-13057.diff"]["comparison_url"] += "0"
            (root / "upstream-lock.json").write_text(json.dumps(lock), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "incorrect comparison URL"):
                upstream.check(root)

    def test_mismatched_leanvm_protocol_version(self):
        with tempfile.TemporaryDirectory(dir=vectors.VECTORS) as temp:
            root = Path(temp)
            shutil.copytree(upstream.ROOT / "upstream", root / "upstream")
            lock = json.loads((upstream.ROOT / "upstream-lock.json").read_text(encoding="utf-8"))
            spec = root / "upstream" / "pr-13057.diff.gz"
            original = gzip.decompress(spec.read_bytes()).decode("utf-8")
            mutated = original.replace(
                "\n+| `LEANVM_AGGREGATION_VERSION` | `18` |\n",
                "\n+| `LEANVM_AGGREGATION_VERSION` | `19` |\n",
                1,
            )
            self.assertNotEqual(mutated, original)
            raw = mutated.encode("utf-8")
            spec.write_bytes(gzip.compress(raw, mtime=0))
            lock["snapshots"]["pr-13057.diff"]["bytes"] = len(raw)
            lock["snapshots"]["pr-13057.diff"]["sha256"] = hashlib.sha256(raw).hexdigest()
            (root / "upstream-lock.json").write_text(json.dumps(lock), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "leanVM protocol version differs from PR #13057"):
                upstream.check(root)


class VectorTests(unittest.TestCase):
    def test_bundled_vectors(self):
        profiles, origins, keys = vectors.check()
        self.assertEqual(set(profiles), set(vectors.FILES))
        self.assertGreaterEqual(sum(origins.values()), 100)
        self.assertEqual(origins["upstream"], 3)
        self.assertGreater(keys, 0)

    def test_upstream_ssz_fixture(self):
        op, args, expected = vectors.upstream_cases(vectors.VECTORS)["pr13057-stripped-transaction"]
        self.assertEqual(vectors.evaluate(op, args), expected)
        self.assertEqual(vectors.evaluate(op, args.replace("block,", "standalone,", 1)),
                         "err:StrippedContext")

    def test_keccak_full_rate_boundary(self):
        self.assertEqual(vectors.keccak256(b"a" * 136).hex(),
                         "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e")

    def test_invalid_hex_runs(self):
        for value in ("0", "AA", "ab*0", "ab*1048578", "aabb+", "fe*-2"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                vectors.unpack(value)

    def test_ssz_rejects_short_fixed_width_fields(self):
        cases = (
            "block,1,7,-,1,0,-,0:0:1111111111111111111111111111111111111111:1:0:0:-",
            "block,1,7,1111111111111111111111111111111111111111,1,0,-,0:0:-:1:0:0:-",
        )
        for args in cases:
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, "exactly"):
                vectors.evaluate("ssz", args)

    def test_tampered_derived_corpus_is_rejected(self):
        with tempfile.TemporaryDirectory(dir=vectors.VECTORS) as temp:
            root = Path(temp)
            path = root / "vectors" / "eip8288"
            shutil.copytree(vectors.VECTORS, path, ignore=shutil.ignore_patterns(root.name))
            corpus = path / "master" / "cases.tsv"
            with corpus.open(encoding="utf-8", newline="") as stream:
                rows = list(csv.reader(stream, delimiter="\t"))
            rows[1][-1] = "incorrect"
            with corpus.open("w", encoding="utf-8", newline="") as stream:
                csv.writer(stream, delimiter="\t", lineterminator="\n").writerows(rows)
            with self.assertRaisesRegex(ValueError, r"master: cases.tsv SHA-256 mismatch"):
                vectors.check(root)


if __name__ == "__main__":
    unittest.main()
