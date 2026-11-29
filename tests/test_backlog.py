import os
import unittest
from unittest.mock import patch

from conftest import ROOT  # noqa: F401
from core.pipeline import ai_classify_uncategorized, _is_gemini_eligible
from core.enrich import evidence_fingerprint


def item(iid, title="owner/repo", summary="Public CTF writeup repository",
         tags=None, category="UNCATEGORIZED", attempts=2, checked=False):
    return {"id": iid, "title": title, "summary": summary,
            "tags": tags or ["ctf", "github"], "type": "ctf_writeup",
            "category": category, "platform": "CTF writeup",
            "source": "GitHub · CTF writeup",
            "ai_category_attempts": attempts, "ai_category_checked": checked,
            "discovered_at": "2026-11-29T00:00:00+00:00"}


class TestBacklog(unittest.TestCase):
    def test_strong_metadata_rule_assigned(self):
        items = [item("1", "RSA challenge", "factorization and modular arithmetic", ["crypto"])]
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            stats = ai_classify_uncategorized(items)
        self.assertEqual(items[0]["category"], "CRYPTOGRAPHY")
        self.assertEqual(items[0]["classification_method"], "RULE")
        self.assertEqual(items[0]["ai_category"], "CRYPTOGRAPHY")  # no RULE: pollution
        self.assertEqual(stats["rule_assigned"], 1)

    def test_weak_metadata_stays_uncategorized_without_key(self):
        items = [item("1")]
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            stats = ai_classify_uncategorized(items)
        self.assertEqual(items[0]["category"], "UNCATEGORIZED")
        self.assertEqual(stats["rule_assigned"], 0)
        self.assertEqual(items[0].get("ai_category_attempts"), 2)  # not burned

    def test_empty_metadata_stays_uncategorized(self):
        items = [item("1", "", "", [])]
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            ai_classify_uncategorized(items)
        self.assertEqual(items[0]["category"], "UNCATEGORIZED")

    def test_previously_classified_not_overwritten(self):
        done = item("1", "RSA challenge", "factorization", ["crypto"],
                    category="CRYPTOGRAPHY", attempts=0, checked=True)
        done["ai_category"] = "CRYPTOGRAPHY"
        with patch.dict(os.environ, {"GEMINI_API_KEY": ""}):
            ai_classify_uncategorized([done])
        self.assertEqual(done["category"], "CRYPTOGRAPHY")

    def test_updated_evidence_reopens_record(self):
        rec = item("1", attempts=4, checked=False)
        rec["last_classified_fingerprint"] = evidence_fingerprint(rec)
        self.assertFalse(_is_gemini_eligible(rec))
        # New enrichment changes the fingerprint -> eligible again.
        rec["enrichment"] = {"excerpt": "RSA challenge",
                             "technical_indicators": ["rsa"]}
        self.assertTrue(_is_gemini_eligible(rec))

    def test_gemini_verdict_only_burns_attempts_for_verdict_ids(self):
        import json
        items = [item("a1", attempts=2), item("a2", attempts=2)]
        fake_raw = json.dumps([{"id": "a1", "category": "CRYPTOGRAPHY"}])
        with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}):
            with patch("core.pipeline._gemini_text", return_value=fake_raw):
                stats = ai_classify_uncategorized(items)
        self.assertEqual(items[0]["category"], "CRYPTOGRAPHY")
        self.assertEqual(items[0]["ai_category_attempts"], 3)  # verdict -> +1
        self.assertEqual(items[1]["ai_category_attempts"], 2)  # omitted -> no burn
        self.assertEqual(items[1]["category"], "UNCATEGORIZED")
        self.assertEqual(stats["gemini_assigned"], 1)

    def test_gemini_exception_burns_no_attempts(self):
        items = [item("a1", attempts=2)]
        with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}):
            with patch("core.pipeline._gemini_text",
                       side_effect=RuntimeError("Gemini quota/rate limit HTTP 429")):
                stats = ai_classify_uncategorized(items)
        self.assertEqual(items[0]["ai_category_attempts"], 2)
        self.assertEqual(items[0]["category"], "UNCATEGORIZED")
        self.assertEqual(stats["gemini_assigned"], 0)


if __name__ == "__main__":
    unittest.main()
