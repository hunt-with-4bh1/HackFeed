"""Canonical categories, tiered scoring, and multi-label (related-category)
extraction for HackFeed.

Why a separate module: the scored rules are needed in three places --
``core/pipeline.py`` (single primary category), ``core/enrich.py``
(related categories from a full README at fetch time) and the backlog
script -- and pipeline <-> enrich already import each other. This module
imports nothing from either, so there is no cycle.

Key idea (Abhi's question: why should a collection stay bare
UNCATEGORIZED?): a collection repo has NO single category -- forcing one
would be wrong -- but it DOES have discoverable content. So we keep the
single primary ``category`` field honest (UNCATEGORIZED when no single
category fits) and add multi-label data derived from the same evidence:

- ``related_categories``: every canonical category with score >= 2, each
  with the evidence terms that produced it, so a reader can see *why*.
- ``challenge_tags``: specific technique terms (sqli, rsa, rop, ...) from
  the enrichment indicators -- generic/category words excluded.
- ``collection``: True for a GitHub repo covering >= 2 categories.
- ``collection_summary``: a 1-2 line factual summary built ONLY from the
  detected categories + their evidence terms -- never invented.

A record with no evidence for any category gets ``related_categories ==
[]`` and no tags: it stays plain UNCATEGORIZED, and the report says so
honestly instead of inventing tags.
"""
from __future__ import annotations

import re

CANONICAL_CATEGORIES = [
    "WEB-EXPLOITATION", "CRYPTOGRAPHY", "DIGITAL-FORENSICS",
    "BINARY-EXPLOITATION", "AI-SECURITY", "REVERSE-ENGINEERING",
    "OSINT", "NETWORK", "CLOUD", "MOBILE", "HARDWARE-IOT", "MISC",
]

# Tier 1 (score 3): specific multi-word / technical phrases.
# Tier 2 (score 2): specific single terms.
# Tier 3 (score 2): broad words -- only from a CTFtime "Topics:" line,
# from tags, or from repo folder/file names. NEVER from bare free text:
# a bare "web" in a repo name must not classify a whole collection as WEB.
TIER1 = {
    "WEB-EXPLOITATION": ["sql injection", "cross-site scripting", "cross site scripting",
                         "server-side request forgery", "server side request forgery", "request smuggling",
                         "path traversal", "command injection", "file upload vulnerability", "prototype pollution",
                         "insecure deserialization", "broken access control"],
    "CRYPTOGRAPHY": ["padding oracle", "elliptic curve", "hash length extension",
                     "lattice attack", "modular arithmetic"],
    "DIGITAL-FORENSICS": ["memory forensics", "memory dump", "disk image",
                          "file carving", "metadata analysis", "digital forensics"],
    "BINARY-EXPLOITATION": ["binary exploitation", "buffer overflow", "ret2libc",
                            "rop chain", "heap exploitation", "format string", "stack canary",
                            "use after free", "use-after-free"],
    "AI-SECURITY": ["prompt injection", "large language model", "model extraction",
                    "ai security", "adversarial attack"],
    "REVERSE-ENGINEERING": ["reverse engineering", "reverse-engineering",
                            "malware analysis", "decompilation"],
    "OSINT": ["open source intelligence", "open-source intelligence"],
    "NETWORK": ["network forensics", "network exploitation", "packet analysis"],
    "CLOUD": ["cloud security", "container escape"],
    "MOBILE": ["mobile app"],
    "HARDWARE-IOT": ["hardware security"],
    "MISC": ["general skills"],
}
TIER2 = {
    "WEB-EXPLOITATION": ["sqli", "xss", "ssrf", "idor", "ssti", "csrf", "xxe", "lfi", "rfi", "jwt"],
    "CRYPTOGRAPHY": ["rsa", "aes", "ecc", "ecdsa", "ed25519", "xor", "cryptanalysis", "lcg", "factorization", "factorisation"],
    "DIGITAL-FORENSICS": ["pcap", "wireshark", "volatility", "steganography", "evtx", "registry hive"],
    "BINARY-EXPLOITATION": ["pwn", "pwning", "rop", "shellcode", "uaf"],
    "AI-SECURITY": ["llm", "jailbreak", "poisoning", "agentic"],
    "REVERSE-ENGINEERING": ["ghidra", "ida pro", "radare2", "angr", "disassembly", "reversing"],
    "OSINT": ["osint", "geolocation", "geoint", "reconnaissance"],
    "NETWORK": ["dns", "snmp"],
    "CLOUD": ["aws", "azure", "gcp", "iam", "kubernetes", "docker"],
    "MOBILE": ["android", "apk", "ipa"],
    "HARDWARE-IOT": ["firmware", "embedded", "uart", "jtag", "rfid", "iot"],
    "MISC": ["misc", "miscellaneous", "programming", "warmup", "esoteric"],
}
TIER3 = {
    "WEB-EXPLOITATION": ["web", "web exploitation", "web security"],
    "CRYPTOGRAPHY": ["crypto", "cryptography"],
    "DIGITAL-FORENSICS": ["forensics", "forensic"],
    "BINARY-EXPLOITATION": ["binary exploitation", "binary exploit"],
    "AI-SECURITY": ["ai security", "artificial intelligence", "machine learning"],
    "REVERSE-ENGINEERING": ["reverse"],
    "OSINT": ["osint"],
    "NETWORK": ["network"],
    "CLOUD": ["cloud"],
    "MOBILE": ["mobile"],
    "HARDWARE-IOT": ["hardware"],
    "MISC": ["misc"],
}
# Backwards-compatible flat rules (used by render / external callers that
# only need the canonical category list).
CATEGORY_RULES = {cat: sorted(set(TIER1.get(cat, []) + TIER2.get(cat, []) + TIER3.get(cat, [])))
                  for cat in CANONICAL_CATEGORIES}
CATEGORY_FILES = {k: k + ".md" for k in CATEGORY_RULES}
CATEGORY_FILES["UNCATEGORIZED"] = "UNCATEGORIZED.md"

# Category display labels (shared with the renderer).
CATEGORY_LABELS = {
    "WEB-EXPLOITATION": "Web Exploitation",
    "CRYPTOGRAPHY": "Cryptography",
    "DIGITAL-FORENSICS": "Digital Forensics",
    "BINARY-EXPLOITATION": "Binary Exploitation / Pwn",
    "AI-SECURITY": "AI Security",
    "REVERSE-ENGINEERING": "Reverse Engineering",
    "OSINT": "OSINT",
    "NETWORK": "Network",
    "CLOUD": "Cloud",
    "MOBILE": "Mobile",
    "HARDWARE-IOT": "Hardware / IoT",
    "MISC": "Miscellaneous",
    "UNCATEGORIZED": "Needs classification",
}

# Indicator terms that are just category names / generic words: they are
# evidence for a category but NOT useful as reader-facing technique tags.
_GENERIC_INDICATORS = {
    "web exploitation", "cryptography", "forensics", "binary exploitation",
    "misc", "programming", "warmup", "reverse engineering", "malware analysis",
    "digital forensics", "hardware", "iot", "mobile", "ai security",
    "network forensics", "packet analysis", "memory forensics",
    "model extraction", "decompilation", "disassembly", "reverse-engineering",
}

RELATED_MIN_SCORE = 2


def _word_match(word, text):
    return re.search(r"(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])", text) is not None


def _topics_text(summary):
    """Extract a CTFtime-style 'Topics: ...' line, if present."""
    m = re.search(r"(?:topics|tags)\s*:\s*([^\n\]]+)", summary or "", re.I)
    return m.group(1) if m else ""


def score_categories(evidence_text, trusted_text="", folder_text=""):
    """Score every canonical category.

    evidence_text: title + summary + enrichment excerpt/indicators + full
    README/article text (Tier 1 + Tier 2 count here).
    trusted_text: tags + Topics: line (Tier 3 counts here).
    folder_text: repo folder/file names (Tier 3 counts here, labelled
    "(folder)").

    Returns (scores, evidence_terms) with evidence terms per category.
    """
    evidence = (evidence_text or "").lower()
    trusted = (trusted_text or "").lower()
    folders = (folder_text or "").lower()
    scores = {cat: 0 for cat in CANONICAL_CATEGORIES}
    evidence_terms = {cat: [] for cat in CANONICAL_CATEGORIES}
    for cat in CANONICAL_CATEGORIES:
        for term in TIER1.get(cat, []):
            if _word_match(term, evidence):
                scores[cat] += 3
                evidence_terms[cat].append(term)
        for term in TIER2.get(cat, []):
            if _word_match(term, evidence):
                scores[cat] += 2
                evidence_terms[cat].append(term)
        for term in TIER3.get(cat, []):
            if _word_match(term, trusted):
                scores[cat] += 2
                evidence_terms[cat].append(term + " (topics/tag)")
            elif _word_match(term, folders):
                scores[cat] += 2
                evidence_terms[cat].append(term + " (folder)")
    return scores, evidence_terms


def related_categories_for_evidence(evidence_text, trusted_text="", folder_text=""):
    """Multi-label extraction: every category scoring >= RELATED_MIN_SCORE.

    Returns a list of {"category", "score", "evidence"} sorted by score
    desc, then category name. Empty list when nothing reaches the
    threshold -- no tags are invented.
    """
    scores, evidence_terms = score_categories(evidence_text, trusted_text, folder_text)
    related = [
        {"category": cat, "score": scores[cat], "evidence": evidence_terms[cat]}
        for cat in CANONICAL_CATEGORIES
        if scores[cat] >= RELATED_MIN_SCORE
    ]
    related.sort(key=lambda r: (-r["score"], r["category"]))
    return related


def challenge_tags_for_indicators(indicators):
    """Reader-facing technique tags from enrichment indicators.

    Generic/category words are dropped; specific technique terms are kept,
    in first-seen order, capped at 20.
    """
    tags = []
    for term in indicators or []:
        term = str(term).lower().strip()
        if not term or term in _GENERIC_INDICATORS or term in tags:
            continue
        tags.append(term)
    return tags[:20]


def collection_summary_for(related, source_kind="repo"):
    """1-2 line factual summary from detected related categories.

    Built ONLY from the detected categories + their evidence terms.
    Returns None when there is nothing to summarise.
    """
    if not related:
        return None
    parts = []
    for entry in related:
        terms = ", ".join(entry["evidence"][:3])
        label = CATEGORY_LABELS.get(entry["category"], entry["category"])
        parts.append(f"{label} ({terms})" if terms else label)
    if len(parts) == 1:
        core = f"Covers {parts[0]}"
    elif len(parts) == 2:
        core = f"Covers {parts[0]} and {parts[1]}"
    else:
        core = "Covers " + ", ".join(parts[:-1]) + f" and {parts[-1]}"
    basis = "repository README listing" if source_kind == "repo" else "writeup page"
    summary = f"{core} — categories detected from the {basis}."
    return summary[:300]


def apply_related_labels(item, related, challenge_tags, is_collection):
    """Attach multi-label data to a record WITHOUT touching its primary
    ``category``. Returns the item (mutated). ``related`` is the list
    produced by related_categories_for_evidence().
    """
    item["related_categories"] = [
        {"category": r["category"], "score": r["score"], "evidence": list(r["evidence"])}
        for r in (related or [])
    ]
    item["challenge_tags"] = list(challenge_tags or [])
    item["collection"] = bool(is_collection)
    source_kind = "repo" if str(item.get("url", "")).startswith("https://github.com") else "page"
    item["collection_summary"] = collection_summary_for(item["related_categories"], source_kind)
    return item


def related_category_names(item):
    """Canonical category keys listed in a record's related_categories."""
    return [r.get("category") for r in (item.get("related_categories") or [])
            if r.get("category") in CANONICAL_CATEGORIES]
