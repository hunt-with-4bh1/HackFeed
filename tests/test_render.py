import tempfile
import unittest
from pathlib import Path

from conftest import ROOT  # noqa: F401
from generators import render as render_mod


class TestRender(unittest.TestCase):
    def test_classified_leaves_uncategorized_page(self):
        import generators.render as r
        with tempfile.TemporaryDirectory() as td:
            docs = Path(td) / "docs"
            # Point the renderer at a temp docs dir.
            old_docs, old_root = r.DOCS, r.ROOT
            r.DOCS = docs
            r.PLATFORM_DIR = docs / "platforms"
            try:
                items = [
                    {"id": "1", "title": "RSA challenge", "url": "https://x/1",
                     "type": "ctf_writeup", "category": "CRYPTOGRAPHY",
                     "platform": "CTFtime", "source": "CTFtime",
                     "published_at": "2026-11-29", "author": "a", "summary": "rsa"},
                    {"id": "2", "title": "owner/repo", "url": "https://x/2",
                     "type": "ctf_writeup", "category": "UNCATEGORIZED",
                     "platform": "GitHub", "source": "GitHub",
                     "published_at": "2026-11-29", "author": "b", "summary": "generic"},
                ]
                # render() also touches README at ROOT; give it a temp README.
                readme = Path(td) / "README.md"
                readme.write_text("<!-- HACKFEED:CATEGORIES:START -->\n<!-- HACKFEED:CATEGORIES:END -->\n"
                                  "<!-- HACKFEED:START -->\n<!-- HACKFEED:END -->\n")
                r.ROOT = Path(td)
                r.render({"items": items})
                unc = (docs / "UNCATEGORIZED.md").read_text()
                crypto = (docs / "CRYPTOGRAPHY.md").read_text()
                self.assertIn("owner/repo", unc)
                self.assertNotIn("RSA challenge", unc)
                self.assertIn("RSA challenge", crypto)
            finally:
                r.DOCS, r.PLATFORM_DIR, r.ROOT = old_docs, old_docs / "platforms", old_root

    def test_table_prefers_source_summary_not_stale_ai_summary(self):
        rows = render_mod.table([{
            "title": "RSA challenge", "url": "https://x/1",
            "published_at": "2026-11-29", "platform": "CTFtime",
            "category": "CRYPTOGRAPHY", "author": "a", "source": "CTFtime",
            "summary": "real rsa summary",
            "ai_summary": "categorized as UNCATEGORIZED (stale)"}])
        self.assertIn("real rsa summary", rows)
        self.assertNotIn("categorized as UNCATEGORIZED", rows)


if __name__ == "__main__":
    unittest.main()
