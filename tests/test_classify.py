import unittest

from conftest import ROOT  # noqa: F401  (bootstrap sys.path)
from core.pipeline import classify, classify_with_evidence


class TestClassify(unittest.TestCase):
    def test_all_categories(self):
        cases = [
            ("SQL injection in login", "", [], "WEB-EXPLOITATION"),
            ("XSS stored in profile", "", [], "WEB-EXPLOITATION"),
            ("RSA factorization challenge", "", [], "CRYPTOGRAPHY"),
            ("Padding oracle attack on CBC", "", [], "CRYPTOGRAPHY"),
            ("Volatility memory dump analysis", "", [], "DIGITAL-FORENSICS"),
            ("PCAP analysis with Wireshark", "", [], "DIGITAL-FORENSICS"),
            ("Buffer overflow ret2libc", "", [], "BINARY-EXPLOITATION"),
            ("Prompt injection jailbreak LLM", "", [], "AI-SECURITY"),
            ("Ghidra reverse engineering", "", [], "REVERSE-ENGINEERING"),
            ("OSINT geolocation challenge", "", [], "OSINT"),
            ("DNS exfiltration", "", [], "NETWORK"),
            ("AWS IAM privilege escalation", "", [], "CLOUD"),
            ("Android APK reversing", "", [], "MOBILE"),
            ("Firmware UART dumping", "", [], "HARDWARE-IOT"),
            ("Misc programming warmup", "", [], "MISC"),
        ]
        for title, summary, tags, expected in cases:
            with self.subTest(title=title):
                self.assertEqual(classify(title, summary, tags), expected)

    def test_bare_web_in_repo_name_does_not_classify(self):
        # "web" in a repo name / description is Tier 3 only from tags/Topics.
        self.assertEqual(
            classify("owner/web-ctf-writeups", "Public CTF writeup repository",
                     ["ctf", "github"]), "UNCATEGORIZED")
        self.assertEqual(
            classify("owner/ctf-writeups", "web challenges and crypto",
                     ["ctf"]), "UNCATEGORIZED")

    def test_bare_web_in_topics_tag_does_classify(self):
        self.assertEqual(
            classify("Some challenge", "Tags: web", ["web"]),
            "WEB-EXPLOITATION")

    def test_empty_and_generic(self):
        self.assertEqual(classify("owner/repo", "Public CTF writeup repository",
                                  ["ctf", "github"]), "UNCATEGORIZED")
        self.assertEqual(classify("KubSTU CTF — Ouroboros", "Tags:", []),
                         "UNCATEGORIZED")
        self.assertEqual(classify("", "", []), "UNCATEGORIZED")

    def test_tie_is_uncategorized(self):
        # One specific term for two categories -> tie, do not guess.
        cat, scores, _ = classify_with_evidence(
            "RSA and XSS", "", [])
        self.assertEqual(cat, "UNCATEGORIZED")

    def test_enrichment_evidence_classifies(self):
        enrichment = {"excerpt": "README lists RSA factorization and padding oracle challenges",
                      "technical_indicators": ["rsa", "padding oracle"]}
        self.assertEqual(classify("owner/ctf-writeups", "Public CTF writeup repository",
                                  ["ctf"], enrichment), "CRYPTOGRAPHY")

    def test_single_specific_term_is_enough(self):
        # Tier 2 scores 2, which meets the threshold.
        self.assertEqual(classify("Challenge", "uses volatility", []),
                         "DIGITAL-FORENSICS")


if __name__ == "__main__":
    unittest.main()
