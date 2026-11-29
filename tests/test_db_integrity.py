import json
import unittest
from pathlib import Path

from conftest import ROOT  # noqa: F401
from core.pipeline import make_item


class TestDbIntegrity(unittest.TestCase):
    def test_live_db_counts_stable(self):
        db = json.loads((ROOT / "database" / "writeups.json").read_text())
        items = db["items"]
        self.assertEqual(db["total"], len(items))
        ids = [x["id"] for x in items]
        self.assertEqual(len(ids), len(set(ids)), "duplicate IDs in DB")
        self.assertEqual(len(items), 1296)

    def test_make_item_sets_content_mode_and_valid_type(self):
        it = make_item("https://github.com/a/b", "RSA challenge", "GitHub",
                       "github-search", "CTF writeup", "factorization",
                       ["crypto"], "", "alice")
        self.assertEqual(it["content_mode"], "link_only")
        self.assertEqual(it["type"], "ctf_writeup")
        self.assertEqual(it["category"], "CRYPTOGRAPHY")

    def test_make_item_maps_legacy_type(self):
        it = make_item("https://example.org/x", "Some writeup", "Blog",
                       "blog", "Blog", "hello", [], "", "", 50, "writeup")
        self.assertEqual(it["type"], "ctf_writeup")

    def test_make_item_rejects_bad_url(self):
        self.assertIsNone(make_item("not a url", "x", "s", "s", "p"))


if __name__ == "__main__":
    unittest.main()
