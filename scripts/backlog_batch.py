"""One bounded backlog batch: enrich + rule-classify uncategorized records.

Usage (from the repo root):
    python scripts/backlog_batch.py            # dry-run, no files changed
    python scripts/backlog_batch.py --apply    # write DB + regenerate docs

Why a separate script: the local machine has no GITHUB_TOKEN, so the
unauthenticated GitHub API (60 req/hour) cannot cover a batch. This script
fetches GitHub READMEs from raw.githubusercontent.com (public CDN, no API
rate limit) and CTFtime pages with core.enrich.enrich_article, then uses
the same classify_with_evidence() as the pipeline. The hourly Actions
workflow uses core/enrich.py (authenticated API) for later batches.

Budgets mirror the pipeline: 60 GitHub repos + 20 articles per run.
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.enrich import (  # noqa: E402
    clean_text, enrich_article, evidence_fingerprint, extract_indicators,
    parse_github_repo,
)
from core.categories import (  # noqa: E402
    apply_related_labels, challenge_tags_for_indicators,
    related_categories_for_evidence, _topics_text,
)
from core.pipeline import classify_with_evidence  # noqa: E402
from generators.render import render  # noqa: E402

UA = "HackFeed/2.1 (+https://github.com/hunt-with-4bh1/HackFeed)"


def fetch_raw_readme(session, owner, repo):
    """Fetch a repo README from the public raw CDN (main, then master)."""
    for branch in ("main", "master"):
        for name in ("README.md", "Readme.md", "readme.md"):
            try:
                r = session.get(
                    f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{name}",
                    headers={"User-Agent": UA}, timeout=(5, 15))
                if r.status_code == 200 and r.content:
                    return r.content.decode("utf-8", "ignore")
            except Exception:
                continue
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--max-github", type=int, default=60)
    ap.add_argument("--max-articles", type=int, default=20)
    args = ap.parse_args()

    db_path = ROOT / "database" / "writeups.json"
    db = json.loads(db_path.read_text())
    items = db["items"]
    before = collections.Counter(x["category"] for x in items
                                 if x.get("type") == "ctf_writeup")
    # Pending = still UNCATEGORIZED *and* multi-label data not computed yet.
    # The "related_categories" key (even an empty list) marks a record done;
    # records enriched in earlier batches have an 800-char excerpt only, so
    # their full README must be re-fetched once to extract related tags.
    pending = [x for x in items if x.get("type") == "ctf_writeup"
               and x.get("category") == "UNCATEGORIZED"
               and "related_categories" not in x]
    pending.sort(key=lambda x: 0 if x.get("source") == "CTFtime" else
                 (1 if parse_github_repo(x.get("url", "")) else 2))

    session = requests.Session()
    session.headers.update({"User-Agent": UA})
    stats = {"enriched": 0, "fetch_failed": 0, "skipped_cached": 0,
             "rule_assigned": 0, "github": 0, "articles": 0,
             "related_computed": 0, "related_with_tags": 0,
             "related_none": 0, "collections": 0}
    sample = []
    for item in pending:
        existing = item.get("enrichment") or {}
        is_github = parse_github_repo(item.get("url", "")) is not None
        if is_github and stats["github"] >= args.max_github:
            continue
        if not is_github and stats["articles"] >= args.max_articles:
            continue
        full_text = ""
        indicators = list(existing.get("technical_indicators", []) or [])
        enrichment = None
        if is_github:
            owner, repo = parse_github_repo(item["url"])
            raw = fetch_raw_readme(session, owner, repo)
            if raw:
                full_text = clean_text(raw, limit=4000)
                indicators = extract_indicators(full_text)
                enrichment = {"source": "github-readme",
                              "excerpt": full_text[:800],
                              "technical_indicators": indicators,
                              "enriched_at": datetime.now(timezone.utc).isoformat()}
            stats["github"] += 1
        else:
            enrichment = enrich_article(session, item["url"])
            if enrichment:
                enrichment["source"] = ("ctftime-page" if item.get("source") == "CTFtime"
                                        else "article-page")
                full_text = enrichment["excerpt"]
                indicators = list(enrichment.get("technical_indicators", []) or [])
            stats["articles"] += 1
        if not enrichment and not existing.get("excerpt"):
            stats["fetch_failed"] += 1
            continue
        if enrichment:
            # (Re)store enrichment; multi-label fields are lifted below.
            if not existing.get("excerpt"):
                stats["enriched"] += 1
            enrichment["evidence_fingerprint"] = evidence_fingerprint(item, enrichment)
            item["enrichment"] = enrichment
            item["content_mode"] = "excerpt"
            item["enriched_at"] = enrichment["enriched_at"]
        else:
            # README fetch failed this run but we have a cached excerpt:
            # extract related labels from what we already have.
            full_text = existing.get("excerpt", "")
        # --- multi-label extraction from the FULL source text ---
        trusted = " ".join([str(t) for t in (item.get("tags") or [])]
                           + [_topics_text(item.get("summary", ""))])
        related = related_categories_for_evidence(full_text, trusted)
        tags = challenge_tags_for_indicators(indicators)
        apply_related_labels(item, related, tags,
                             bool(is_github and len(related) >= 2))
        if is_github:
            # The raw-CDN path never sees repo folder names; the
            # authenticated Actions run can upgrade these tags later.
            item["related_needs_folders"] = True
        stats["related_computed"] += 1
        if related:
            stats["related_with_tags"] += 1
        else:
            stats["related_none"] += 1
        if item.get("collection"):
            stats["collections"] += 1
        # --- primary category, re-scored on the FULL text ---
        scoring_enrichment = {"excerpt": full_text,
                              "technical_indicators": indicators}
        inferred, _, evidence = classify_with_evidence(
            item.get("title", ""), item.get("summary", ""),
            item.get("tags", []), scoring_enrichment)
        if inferred != "UNCATEGORIZED":
            now = datetime.now(timezone.utc).isoformat()
            item["category"] = inferred
            item["ai_category"] = inferred
            item["classification_method"] = "RULE"
            item["classified_at"] = now
            item["classification_evidence"] = evidence.get(inferred, [])
            item["evidence_fingerprint"] = evidence_fingerprint(item)
            item["ai_category_checked"] = True
            item["ai_category_checked_at"] = now
            item["ai_category_model"] = "keyword-rules"
            stats["rule_assigned"] += 1
        sample.append({"title": item["title"], "url": item["url"],
                       "category": item["category"],
                       "related": [r["category"] for r in related],
                       "tags": tags[:8],
                       "collection": bool(item.get("collection")),
                       "evidence": (item.get("classification_evidence") or
                                    [t for r in related for t in r["evidence"]][:6]),
                       "excerpt": (full_text or "")[:120]})
    session.close()

    after = collections.Counter(x["category"] for x in items
                                if x.get("type") == "ctf_writeup")
    print(json.dumps({"before_uncategorized": before["UNCATEGORIZED"],
                      "after_uncategorized": after["UNCATEGORIZED"],
                      "total": len(items), **stats}, indent=2))
    print("\n--- sample (first 30 processed) ---")
    for row in sample[:30]:
        print(f"- [{row['category']}] {row['title']} | related={row['related']} "
              f"tags={row['tags']} collection={row['collection']} | evidence={row['evidence']}")

    if args.apply:
        # Backfill content_mode for old records that never had it set.
        for it in items:
            if not it.get("content_mode"):
                it["content_mode"] = "excerpt" if it.get("enrichment") else "link_only"
        db["total"] = len(items)
        db["updated_at"] = datetime.now(timezone.utc).isoformat()
        db_path.write_text(json.dumps(db, ensure_ascii=False, indent=2) + "\n")
        render(db)
        print("\nAPPLIED: database + docs regenerated.")
    else:
        print("\nDRY-RUN: no files changed. Re-run with --apply to write.")


if __name__ == "__main__":
    main()
