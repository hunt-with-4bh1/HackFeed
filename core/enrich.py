"""Source metadata enrichment for HackFeed.

Why this exists: most uncategorized records carry no category signal in
their stored title/summary/tags (e.g. a GitHub repo titled ``owner/repo``
with summary "Public CTF writeup repository"). The classifier cannot --
and must not -- guess from that. This module fetches the *public* evidence
that already exists at the source (a repo README, a CTFtime writeup page)
and stores only a short excerpt plus technical indicators.

Rules:
- Never store a full article / full README. Excerpt is capped at 800 chars.
- Bounded, polite fetching: timeouts, per-run budgets, one page per record.
- Results are cached in the record itself (``enrichment`` dict) and only
  re-fetched when the evidence fingerprint changes.
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import logging
import re
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urlsplit

try:
    from core.categories import (
        apply_related_labels, challenge_tags_for_indicators,
        related_categories_for_evidence,
    )
except ImportError:  # bare-script / different-root fallback
    from categories import (  # type: ignore
        apply_related_labels, challenge_tags_for_indicators,
        related_categories_for_evidence,
    )

LOG = logging.getLogger("hackfeed")

UA = "HackFeed/2.1 (+https://github.com/hunt-with-4bh1/HackFeed)"
MAX_EXCERPT = 800
MAX_INDICATORS = 20

# Technical terms we surface as indicators. These are evidence tokens, not
# a classifier by themselves -- the scored classifier in pipeline.py decides.
INDICATOR_TERMS = [
    "sql injection", "sqli", "cross-site scripting", "xss", "ssrf", "idor",
    "ssti", "csrf", "xxe", "path traversal", "command injection", "lfi",
    "rfi", "deserialization", "prototype pollution", "jwt",
    "rsa", "aes", "elliptic curve", "ecc", "ecdsa", "ed25519", "padding oracle",
    "lattice", "xor", "cryptanalysis", "hash length extension",
    "volatility", "pcap", "wireshark", "steganography", "file carving",
    "memory forensics", "memory dump", "disk image", "metadata analysis",
    "buffer overflow", "ret2libc", "rop", "heap exploitation", "format string",
    "shellcode", "stack canary", "use after free", "pwn",
    "prompt injection", "jailbreak", "llm", "model extraction",
    "ghidra", "radare2", "ida pro", "decompilation", "disassembly",
    "reverse engineering", "malware analysis",
    "osint", "geolocation", "geoint",
    "packet analysis", "network forensics", "dns", "snmp",
    "aws", "azure", "gcp", "kubernetes", "docker", "container escape",
    "android", "apk", "ios", "mobile",
    "firmware", "embedded", "uart", "jtag", "rfid", "hardware", "iot",
    "web exploitation", "cryptography", "forensics", "binary exploitation",
    "misc", "programming", "warmup",
]

_GITHUB_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([^/]+)/([^/#?]+)(?:[/#?].*)?$", re.I)


def parse_github_repo(url):
    """Return (owner, repo) for a github.com URL, else None."""
    if not url:
        return None
    m = _GITHUB_RE.match(url.strip())
    if not m:
        return None
    owner, repo = m.group(1), m.group(2)
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    return owner, repo


def clean_text(text, limit=MAX_EXCERPT):
    """Strip markdown/code fences/HTML and collapse whitespace."""
    if not text:
        return ""
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    text = re.sub(r"`[^`]*`", " ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"[#>*_\[\]()|]+", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def extract_indicators(text):
    """Return the indicator terms present in *text*, in first-seen order."""
    if not text:
        return []
    low = " " + text.lower() + " "
    found = []
    for term in INDICATOR_TERMS:
        if re.search(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])", low):
            found.append(term)
    return found[:MAX_INDICATORS]


def evidence_fingerprint(item, enrichment=None):
    """Hash of the evidence the classifier sees. A change re-opens a record."""
    enrichment = enrichment or item.get("enrichment") or {}
    parts = [
        str(item.get("title", "")),
        str(item.get("summary", "")),
        ",".join(sorted(str(t).lower() for t in (item.get("tags") or []))),
        str(enrichment.get("excerpt", "")),
        ",".join(sorted(enrichment.get("technical_indicators", []) or [])),
    ]
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


class _TextExtractor(HTMLParser):
    """Collect title, meta description, headings and visible text."""

    def __init__(self):
        super().__init__()
        self.title = ""
        self.description = ""
        self.headings = []
        self.chunks = []
        self._in_title = False
        self._in_heading = False
        self._skip = 0  # inside script/style/nav

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style", "nav", "footer"):
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag in ("h1", "h2", "h3"):
            self._in_heading = True
        elif tag == "meta":
            name = (attrs.get("name") or attrs.get("property") or "").lower()
            if name in ("description", "og:description"):
                self.description = attrs.get("content", "")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "nav", "footer"):
            self._skip = max(0, self._skip - 1)
        elif tag == "title":
            self._in_title = False
        elif tag in ("h1", "h2", "h3"):
            self._in_heading = False

    def handle_data(self, data):
        if self._skip:
            return
        text = data.strip()
        if not text:
            return
        if self._in_title:
            self.title += text + " "
        elif self._in_heading:
            self.headings.append(text)
        else:
            self.chunks.append(text)


def _github_headers(session):
    import os
    headers = {"Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    token = os.getenv("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    return headers


def enrich_github_repo(session, owner, repo):
    """Fetch public repo metadata + README excerpt. Returns dict or None."""
    headers = _github_headers(session)
    text_parts = []
    topics = []
    file_names = []
    try:
        r = session.get(f"https://api.github.com/repos/{owner}/{repo}",
                        headers=headers, timeout=(5, 15))
        if r.status_code == 404:
            return None
        r.raise_for_status()
        data = r.json()
        for field in (data.get("description") or "",):
            if field:
                text_parts.append(field)
        topics = data.get("topics") or []
        if topics:
            text_parts.append("Topics: " + ", ".join(topics))
    except Exception as exc:  # noqa: BLE001 - enrichment must never break a run
        LOG.warning("GitHub repo metadata failed for %s/%s: %s", owner, repo, exc)
        return None
    try:
        r = session.get(f"https://api.github.com/repos/{owner}/{repo}/readme",
                        headers={**headers, "Accept": "application/vnd.github.raw"},
                        timeout=(5, 15))
        if r.status_code == 200 and r.content:
            raw = r.content
            # Raw endpoint returns plain text; the JSON endpoint is base64.
            try:
                decoded = raw.decode("utf-8", "ignore")
            except Exception:
                decoded = ""
            text_parts.append(decoded)
        else:
            # Fallback: JSON form (base64 content)
            r2 = session.get(f"https://api.github.com/repos/{owner}/{repo}/readme",
                             headers=headers, timeout=(5, 15))
            if r2.status_code == 200:
                content = r2.json().get("content", "")
                if content:
                    text_parts.append(base64.b64decode(content).decode("utf-8", "ignore"))
    except Exception as exc:  # noqa: BLE001
        LOG.warning("GitHub README failed for %s/%s: %s", owner, repo, exc)
    try:
        r = session.get(f"https://api.github.com/repos/{owner}/{repo}/contents/",
                        headers=headers, timeout=(5, 15))
        if r.status_code == 200:
            entries = [e for e in r.json() if isinstance(e, dict)]
            names = [e.get("name", "") for e in entries]
            if names:
                text_parts.append("Files: " + ", ".join(names[:40]))
                file_names = names[:40]
            # One level deeper, bounded: many writeup repos have NO README
            # and their only structure is challenge folders (e.g. a folder
            # per Hack The Box machine). File names inside them -- a file
            # called "sqli.md", a folder called "crypto" -- are evidence.
            # Names only, never file contents; max 5 dirs x 15 names.
            sub_names = []
            dirs_seen = 0
            for entry in entries:
                if entry.get("type") != "dir":
                    continue
                dirs_seen += 1
                if dirs_seen > 5 or len(sub_names) >= 75:
                    break
                try:
                    rd = session.get(
                        f"https://api.github.com/repos/{owner}/{repo}/contents/{entry.get('name', '')}",
                        headers=headers, timeout=(5, 15))
                    if rd.status_code == 200:
                        for sub in rd.json()[:15]:
                            if isinstance(sub, dict) and sub.get("name"):
                                sub_names.append(sub["name"])
                except Exception:
                    continue
            if sub_names:
                text_parts.append("Files: " + ", ".join(sub_names[:75]))
                file_names = (file_names + sub_names)[:100]
    except Exception as exc:  # noqa: BLE001
        LOG.warning("GitHub contents failed for %s/%s: %s", owner, repo, exc)
    cleaned = clean_text(" ".join(text_parts), limit=4000)
    if not cleaned:
        return None
    excerpt = cleaned[:MAX_EXCERPT]
    indicators = extract_indicators(cleaned)
    # Multi-label data from the FULL cleaned text (not just the 800-char
    # excerpt): folder names are trusted evidence for Tier 3, like tags.
    related = related_categories_for_evidence(
        cleaned, " ".join(topics), " ".join(file_names))
    return {
        "source": "github-readme",
        "excerpt": excerpt,
        "technical_indicators": indicators,
        "file_names": file_names,
        "related_categories": related,
        "challenge_tags": challenge_tags_for_indicators(indicators),
        "enriched_at": datetime.now(timezone.utc).isoformat(),
    }


def enrich_article(session, url):
    """Fetch one public article page; return excerpt + indicators, or None."""
    try:
        r = session.get(url, headers={"User-Agent": UA}, timeout=(5, 15))
        if r.status_code in (401, 403, 404, 429):
            return None
        r.raise_for_status()
        body = r.content[:200_000].decode("utf-8", "ignore")
    except Exception as exc:  # noqa: BLE001
        LOG.warning("Article fetch failed for %s: %s", url, exc)
        return None
    parser = _TextExtractor()
    try:
        parser.feed(body)
    except Exception:
        pass
    parts = []
    if parser.title.strip():
        parts.append(parser.title.strip())
    if parser.description.strip():
        parts.append(parser.description.strip())
    parts.extend(parser.headings[:5])
    parts.append(" ".join(parser.chunks))
    cleaned = clean_text(" ".join(parts), limit=4000)
    if not cleaned:
        return None
    indicators = extract_indicators(cleaned)
    return {
        "source": "article-page",
        "excerpt": cleaned[:MAX_EXCERPT],
        "technical_indicators": indicators,
        "related_categories": related_categories_for_evidence(cleaned),
        "challenge_tags": challenge_tags_for_indicators(indicators),
        "enriched_at": datetime.now(timezone.utc).isoformat(),
    }


def enrich_item(session, item):
    """Enrich one record. Returns an enrichment dict, or None if no evidence."""
    url = item.get("url", "")
    repo = parse_github_repo(url)
    if repo:
        return enrich_github_repo(session, repo[0], repo[1])
    host = urlsplit(url).netloc.lower()
    if host.endswith("ctftime.org") or item.get("source") == "CTFtime":
        result = enrich_article(session, url)
        if result:
            result["source"] = "ctftime-page"
        return result
    # Generic article URLs from RSS sources: single-page fetch only.
    if url.startswith(("http://", "https://")):
        return enrich_article(session, url)
    return None


def enrich_uncategorized(items, session, max_github=60, max_articles=20):
    """Enrich uncategorized CTF records within per-run budgets.

    CTFtime pages first (cheapest win), then GitHub repos. Records already
    enriched with an unchanged fingerprint are skipped. Returns stats.
    """
    stats = {"enriched": 0, "fetch_failed": 0, "skipped_cached": 0,
             "github": 0, "articles": 0}
    pending = [x for x in items
               if x.get("type") == "ctf_writeup"
               and x.get("category") == "UNCATEGORIZED"]
    # CTFtime first, then GitHub, then the rest -- stable order.
    def _rank(x):
        if x.get("source") == "CTFtime":
            return 0
        if parse_github_repo(x.get("url", "")):
            return 1
        return 2
    pending.sort(key=_rank)
    for item in pending:
        existing = item.get("enrichment") or {}
        if (existing.get("excerpt") and "related_categories" in item
                and not item.get("related_needs_folders")):
            # Already enriched AND multi-label data already computed from
            # a source that included folder names. Records enriched
            # before related labels existed (no "related_categories" key)
            # are re-fetched once so they get tags too; records whose
            # related labels came from a source WITHOUT folder names
            # (raw CDN) are re-fetched once the authenticated API path
            # runs, so folder evidence can upgrade them.
            stats["skipped_cached"] += 1
            continue
        is_github = parse_github_repo(item.get("url", "")) is not None
        if is_github and stats["github"] >= max_github:
            continue
        if not is_github and stats["articles"] >= max_articles:
            continue
        try:
            result = enrich_item(session, item)
        except Exception as exc:  # noqa: BLE001
            LOG.warning("Enrichment failed for %s: %s", item.get("url"), exc)
            result = None
        if result:
            result["evidence_fingerprint"] = evidence_fingerprint(item, result)
            item["enrichment"] = result
            item["content_mode"] = "excerpt"
            item["enriched_at"] = result["enriched_at"]
            # Lift the multi-label data computed from the full source text
            # to the reader-facing top-level fields (primary category is
            # NOT touched here -- the classifier decides that).
            apply_related_labels(
                item, result.get("related_categories", []),
                result.get("challenge_tags", []),
                bool(is_github and len(result.get("related_categories", [])) >= 2))
            if is_github and not result.get("file_names"):
                # Folder names were not consulted for this record (API
                # contents call failed or this came from a non-API path):
                # the authenticated run may still upgrade its tags later.
                item["related_needs_folders"] = True
            else:
                item.pop("related_needs_folders", None)
            stats["enriched"] += 1
            if is_github:
                stats["github"] += 1
            else:
                stats["articles"] += 1
            # Be polite to source hosts.
            time.sleep(0.2)
        else:
            stats["fetch_failed"] += 1
            if is_github:
                stats["github"] += 1
            else:
                stats["articles"] += 1
    LOG.info("Enrichment: %d enriched (%d github, %d articles), %d failed, %d cached",
             stats["enriched"], stats["github"], stats["articles"],
             stats["fetch_failed"], stats["skipped_cached"])
    return stats
