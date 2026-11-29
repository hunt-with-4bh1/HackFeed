import base64
import json
import unittest

from conftest import ROOT  # noqa: F401
from core.enrich import (
    clean_text, enrich_article, enrich_github_repo, evidence_fingerprint,
    extract_indicators, parse_github_repo,
)


class FakeResponse:
    def __init__(self, status=200, content=b"", json_data=None):
        self.status_code = status
        self.content = content
        self._json = json_data

    def json(self):
        return self._json

    def raise_for_status(self):
        if self.status_code >= 400:
            raise Exception(f"HTTP {self.status_code}")


class FakeSession:
    def __init__(self, routes):
        self.routes = routes  # url-prefix -> FakeResponse
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        # Longest prefix first so /readme beats /repos/{owner}/{repo}.
        for prefix, resp in sorted(self.routes.items(), key=lambda kv: -len(kv[0])):
            if url.startswith(prefix):
                return resp
        return FakeResponse(status=404)


class TestEnrich(unittest.TestCase):
    def test_parse_github_repo(self):
        self.assertEqual(parse_github_repo("https://github.com/alice/ctf-writeups"),
                         ("alice", "ctf-writeups"))
        self.assertEqual(parse_github_repo("https://github.com/alice/repo.git"),
                         ("alice", "repo"))
        self.assertIsNone(parse_github_repo("https://ctftime.org/writeup/123"))
        self.assertIsNone(parse_github_repo("not a url"))

    def test_clean_text_and_indicators(self):
        text = clean_text("# Title\n```python\nprint(1)\n```\nRSA and SQL injection here")
        self.assertNotIn("print(1)", text)
        self.assertIn("RSA", text)
        indicators = extract_indicators("RSA factorization and padding oracle, plus XSS")
        self.assertIn("rsa", indicators)
        self.assertIn("padding oracle", indicators)
        self.assertIn("xss", indicators)
        self.assertLessEqual(len(indicators), 20)

    def test_github_readme_fixture(self):
        readme = "# CTF Writeups\n## Crypto\n- RSA challenge\n- padding oracle\n## Web\n- XSS\n"
        routes = {
            "https://api.github.com/repos/alice/ctf": FakeResponse(
                200, json_data={"description": "My CTF writeups",
                                "topics": ["ctf", "crypto"]}),
            "https://api.github.com/repos/alice/ctf/readme": FakeResponse(
                200, content=readme.encode()),
            "https://api.github.com/repos/alice/ctf/contents/": FakeResponse(
                200, json_data=[{"name": "crypto"}, {"name": "web"}]),
        }
        result = enrich_github_repo(FakeSession(routes), "alice", "ctf")
        self.assertIsNotNone(result)
        self.assertEqual(result["source"], "github-readme")
        self.assertLessEqual(len(result["excerpt"]), 800)
        self.assertIn("rsa", result["technical_indicators"])
        self.assertIn("padding oracle", result["technical_indicators"])

    def test_github_404_returns_none(self):
        routes = {"https://api.github.com/repos/": FakeResponse(404)}
        self.assertIsNone(enrich_github_repo(FakeSession(routes), "ghost", "nope"))

    def test_subfolder_file_names_are_evidence(self):
        # A repo with NO readme: only a challenge folder containing a file
        # named after a technique. The file name itself is the evidence.
        routes = {
            "https://api.github.com/repos/alice/ctf": FakeResponse(
                200, json_data={"description": "My CTF writeups",
                                "topics": ["ctf"]}),
            "https://api.github.com/repos/alice/ctf/contents/": FakeResponse(
                200, json_data=[{"name": "Tenet", "type": "dir"},
                                {"name": "README.md", "type": "file"}]),
            "https://api.github.com/repos/alice/ctf/contents/Tenet": FakeResponse(
                200, json_data=[{"name": "sqli.md", "type": "file"},
                                {"name": "writeup.md", "type": "file"}]),
        }
        result = enrich_github_repo(FakeSession(routes), "alice", "ctf")
        self.assertIsNotNone(result)
        self.assertIn("sqli", result["technical_indicators"])
        self.assertIn("sqli.md", result["file_names"])
        self.assertIn("WEB-EXPLOITATION",
                      [r["category"] for r in result["related_categories"]])

    def test_article_fixture(self):
        html_doc = (
            "<html><head><title>Forensics writeup — Volatility</title>"
            "<meta name='description' content='Memory dump analysis with Volatility'>"
            "</head><body><h1>Memory forensics</h1><p>We used Volatility on a "
            "memory dump and carved files from a PCAP.</p></body></html>")
        routes = {"https://example.org/writeup": FakeResponse(200, content=html_doc.encode())}
        result = enrich_article(FakeSession(routes), "https://example.org/writeup")
        self.assertIsNotNone(result)
        self.assertIn("volatility", result["technical_indicators"])
        self.assertLessEqual(len(result["excerpt"]), 800)

    def test_article_403_returns_none(self):
        routes = {"https://example.org/": FakeResponse(403)}
        self.assertIsNone(enrich_article(FakeSession(routes), "https://example.org/x"))

    def test_fingerprint_changes_with_evidence(self):
        item = {"title": "owner/repo", "summary": "generic", "tags": ["ctf"]}
        fp1 = evidence_fingerprint(item)
        fp2 = evidence_fingerprint(item, {"excerpt": "RSA challenge",
                                          "technical_indicators": ["rsa"]})
        self.assertNotEqual(fp1, fp2)
        self.assertEqual(fp1, evidence_fingerprint(item))


if __name__ == "__main__":
    unittest.main()
