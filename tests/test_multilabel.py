import unittest

from conftest import ROOT  # noqa: F401  (bootstrap sys.path)
from core.categories import (
    apply_related_labels, challenge_tags_for_indicators,
    collection_summary_for, related_categories_for_evidence,
)
from core.pipeline import classify, related_categories
from generators.render import _covers_line, category_cards


MULTI_README = """# CTF Writeups
## Web
- SQL injection login bypass
- XSS stored in profile
## Crypto
- RSA factorization challenge
- padding oracle attack
## Pwn
- Buffer overflow ret2libc exploit
"""

SINGLE_README = """# My writeups
## Crypto
- RSA challenge
- AES-ECB attack
"""

EMPTY_README = "# CTF Writeups\n\nComing soon.\n"


class TestMultiLabelExtraction(unittest.TestCase):
    def test_collection_readme_gets_all_three(self):
        related = related_categories_for_evidence(MULTI_README)
        cats = [r["category"] for r in related]
        self.assertIn("WEB-EXPLOITATION", cats)
        self.assertIn("CRYPTOGRAPHY", cats)
        self.assertIn("BINARY-EXPLOITATION", cats)
        web = next(r for r in related if r["category"] == "WEB-EXPLOITATION")
        self.assertIn("sql injection", web["evidence"])
        crypto = next(r for r in related if r["category"] == "CRYPTOGRAPHY")
        self.assertIn("rsa", crypto["evidence"])

    def test_single_category_readme(self):
        related = related_categories_for_evidence(SINGLE_README)
        self.assertEqual([r["category"] for r in related], ["CRYPTOGRAPHY"])

    def test_empty_readme_gets_nothing(self):
        # No evidence -> no invented tags.
        self.assertEqual(related_categories_for_evidence(EMPTY_README), [])
        self.assertEqual(related_categories_for_evidence(""), [])
        self.assertIsNone(collection_summary_for([]))

    def test_primary_stays_uncategorized_on_tie(self):
        # A tie keeps the single primary UNCATEGORIZED, but related
        # labels still describe the content.
        self.assertEqual(classify("RSA and XSS", "", []), "UNCATEGORIZED")
        related = related_categories("RSA and XSS", "", [])
        self.assertEqual({r["category"] for r in related},
                         {"CRYPTOGRAPHY", "WEB-EXPLOITATION"})

    def test_challenge_tags_drop_generic_words(self):
        tags = challenge_tags_for_indicators(
            ["rsa", "sqli", "cryptography", "web exploitation", "rop", "misc"])
        self.assertIn("rsa", tags)
        self.assertIn("sqli", tags)
        self.assertIn("rop", tags)
        self.assertNotIn("cryptography", tags)
        self.assertNotIn("web exploitation", tags)
        self.assertNotIn("misc", tags)

    def test_collection_summary_is_factual(self):
        related = related_categories_for_evidence(MULTI_README)
        summary = collection_summary_for(related, "repo")
        self.assertIn("Web Exploitation", summary)
        self.assertIn("Cryptography", summary)
        self.assertIn("sql injection", summary)
        self.assertIn("rsa", summary)
        self.assertIn("README", summary)

    def test_apply_related_labels_never_changes_primary(self):
        item = {"title": "owner/repo", "url": "https://github.com/o/r",
                "category": "UNCATEGORIZED"}
        related = related_categories_for_evidence(MULTI_README)
        apply_related_labels(item, related,
                             challenge_tags_for_indicators(["rsa", "sqli"]),
                             True)
        self.assertEqual(item["category"], "UNCATEGORIZED")
        self.assertTrue(item["collection"])
        self.assertEqual(len(item["related_categories"]), 3)
        self.assertIn("rsa", item["challenge_tags"])
        self.assertIsNotNone(item["collection_summary"])


class TestMultiLabelRender(unittest.TestCase):
    def _collection_item(self):
        item = {"title": "alice/ctf-writeups", "url": "https://github.com/alice/ctf",
                "source": "GitHub", "platform": "CTF writeup",
                "type": "ctf_writeup", "category": "UNCATEGORIZED",
                "author": "", "published_at": "2026-01-01",
                "summary": "Public CTF writeup repository", "tags": ["ctf"]}
        apply_related_labels(
            item, related_categories_for_evidence(MULTI_README),
            challenge_tags_for_indicators(["rsa", "sqli", "rop"]), True)
        return item

    def test_covers_line_shows_categories_and_tags(self):
        line = _covers_line(self._collection_item())
        self.assertIn("Collection", line)
        self.assertIn("Web Exploitation", line)
        self.assertIn("Cryptography", line)
        self.assertIn("sqli", line)

    def test_covers_line_empty_without_labels(self):
        item = {"category": "UNCATEGORIZED", "related_categories": [],
                "challenge_tags": []}
        self.assertEqual(_covers_line(item), "")

    def test_collection_appears_on_related_pages_not_as_primary(self):
        import tempfile
        from pathlib import Path
        import generators.render as r
        item = self._collection_item()
        with tempfile.TemporaryDirectory() as td:
            docs = Path(td) / "docs"
            old_docs, old_root = r.DOCS, r.ROOT
            r.DOCS = docs
            r.PLATFORM_DIR = docs / "platforms"
            try:
                readme = Path(td) / "README.md"
                readme.write_text("<!-- HACKFEED:CATEGORIES:START -->\n<!-- HACKFEED:CATEGORIES:END -->\n"
                                  "<!-- HACKFEED:START -->\n<!-- HACKFEED:END -->\n")
                r.ROOT = Path(td)
                r.render({"items": [item]})
                crypto = (docs / "CRYPTOGRAPHY.md").read_text()
                web = (docs / "WEB-EXPLOITATION.md").read_text()
                uncat = (docs / "UNCATEGORIZED.md").read_text()
                self.assertIn("alice/ctf-writeups", crypto)
                self.assertIn("alice/ctf-writeups", web)
                self.assertIn("alice/ctf-writeups", uncat)
                self.assertIn("📚 Collection", crypto)
                # Primary counts stay honest: the record is still UNCATEGORIZED.
                self.assertEqual(item["category"], "UNCATEGORIZED")
            finally:
                r.DOCS, r.PLATFORM_DIR, r.ROOT = old_docs, old_docs / "platforms", old_root

    def test_category_cards_counts_do_not_double_count(self):
        item = self._collection_item()
        cards = category_cards([item])
        self.assertIn("Needs classification", cards)
        self.assertIn("multi-category collections", cards)
        # Primary WEB count must be 0 -- the collection is not a WEB record.
        self.assertNotIn("<strong>1</strong>", cards.split("Web Exploitation")[1][:200])


class TestFolderFlagUpgrade(unittest.TestCase):
    """Records whose related labels came without folder evidence must be
    re-checked by the authenticated API run later, not frozen."""

    class _Resp:
        def __init__(self, status=200, content=b"", json_data=None):
            self.status_code = status
            self.content = content
            self._json = json_data

        def json(self):
            return self._json

        def raise_for_status(self):
            if self.status_code >= 400:
                raise Exception(f"HTTP {self.status_code}")

    class _Session:
        def __init__(self, routes):
            self.routes = routes

        def get(self, url, **kwargs):
            for prefix, resp in sorted(self.routes.items(), key=lambda kv: -len(kv[0])):
                if url.startswith(prefix):
                    return resp
            return TestFolderFlagUpgrade._Resp(status=404)

    def test_api_path_with_folders_clears_flag(self):
        from core.enrich import enrich_uncategorized
        readme = "# Writeups\n## Crypto\n- RSA\n"
        routes = {
            "https://api.github.com/repos/alice/ctf": self._Resp(
                200, json_data={"description": "x", "topics": ["ctf"]}),
            "https://api.github.com/repos/alice/ctf/readme": self._Resp(
                200, content=readme.encode()),
            "https://api.github.com/repos/alice/ctf/contents/": self._Resp(
                200, json_data=[{"name": "crypto"}, {"name": "web"}]),
        }
        item = {"title": "alice/ctf", "url": "https://github.com/alice/ctf",
                "type": "ctf_writeup", "category": "UNCATEGORIZED",
                "summary": "", "tags": ["ctf"], "related_needs_folders": True}
        stats = enrich_uncategorized([item], self._Session(routes),
                                     max_github=5, max_articles=5)
        self.assertEqual(stats["enriched"], 1)
        self.assertNotIn("related_needs_folders", item)
        self.assertIn("CRYPTOGRAPHY",
                      [r["category"] for r in item["related_categories"]])

    def test_api_path_without_folders_sets_flag(self):
        from core.enrich import enrich_uncategorized
        readme = "# Writeups\n## Crypto\n- RSA\n"
        routes = {
            "https://api.github.com/repos/alice/ctf": self._Resp(
                200, json_data={"description": "x", "topics": ["ctf"]}),
            "https://api.github.com/repos/alice/ctf/readme": self._Resp(
                200, content=readme.encode()),
            "https://api.github.com/repos/alice/ctf/contents/": self._Resp(404),
        }
        item = {"title": "alice/ctf", "url": "https://github.com/alice/ctf",
                "type": "ctf_writeup", "category": "UNCATEGORIZED",
                "summary": "", "tags": ["ctf"]}
        enrich_uncategorized([item], self._Session(routes),
                             max_github=5, max_articles=5)
        self.assertTrue(item.get("related_needs_folders"))
        self.assertIn("CRYPTOGRAPHY",
                      [r["category"] for r in item["related_categories"]])


if __name__ == "__main__":
    unittest.main()
