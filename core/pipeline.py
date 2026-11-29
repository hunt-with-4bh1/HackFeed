"""CTF-first collectors, topic classification, deduplication and Gemini-only classification."""
from __future__ import annotations
import hashlib, html, json, logging, os, re
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
import feedparser, requests

try:
    from core.enrich import enrich_uncategorized, evidence_fingerprint
except ImportError:  # running as a bare script / tests with a different root
    from enrich import enrich_uncategorized, evidence_fingerprint  # type: ignore

try:
    from core.categories import (
        CANONICAL_CATEGORIES, CATEGORY_FILES, CATEGORY_RULES,
        apply_related_labels, related_categories_for_evidence,
        challenge_tags_for_indicators, score_categories, _topics_text,
    )
except ImportError:  # bare-script / different-root fallback
    from categories import (  # type: ignore
        CANONICAL_CATEGORIES, CATEGORY_FILES, CATEGORY_RULES,
        apply_related_labels, related_categories_for_evidence,
        challenge_tags_for_indicators, score_categories, _topics_text,
    )

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "config" / "sources.json"
DATABASE = ROOT / "database" / "writeups.json"
LOG = logging.getLogger("hackfeed")
UA = "HackFeed/2.1 (+https://github.com/hunt-with-4bh1/HackFeed)"
TRACKING = {"fbclid", "gclid", "mc_cid", "mc_eid"}

# --- Tiered deterministic classification (v2) ---
# Tier tables + scoring live in core/categories.py (shared with the
# enricher, so primary and related labels use identical evidence rules).
# Re-exported here for backwards compatibility.

def classify_with_evidence(title, summary="", tags=None, enrichment=None):
    """Score every category; return (category, scores, evidence_terms).

    Evidence text = title + summary + enrichment excerpt + indicators.
    Tier 3 broad words only count from tags + the Topics: line, never from
    free text. Highest score wins; tie or best < 2 -> UNCATEGORIZED.
    """
    tags = tags or []
    enrichment = enrichment or {}
    if isinstance(enrichment, str):
        enrichment = {"excerpt": enrichment}
    evidence = " ".join([
        title or "", summary or "",
        str(enrichment.get("excerpt", "")),
        " ".join(enrichment.get("technical_indicators", []) or []),
    ])
    topics = _topics_text(summary)
    trusted = " ".join([str(t) for t in tags] + [topics])
    folders = " ".join(enrichment.get("file_names", []) or [])
    scores, evidence_terms = score_categories(evidence, trusted, folders)
    best = max(scores.values())
    if best < 2:
        return "UNCATEGORIZED", scores, {}
    winners = [c for c, s in scores.items() if s == best]
    if len(winners) != 1:
        return "UNCATEGORIZED", scores, {}
    cat = winners[0]
    return cat, scores, {cat: evidence_terms[cat]}


def related_categories(title, summary="", tags=None, enrichment=None):
    """Multi-label extraction for one record.

    Returns the list of {"category", "score", "evidence"} for every
    category reaching the threshold -- including ties that keep the
    primary category UNCATEGORIZED. Never changes the primary category.
    """
    tags = tags or []
    enrichment = enrichment or {}
    if isinstance(enrichment, str):
        enrichment = {"excerpt": enrichment}
    evidence = " ".join([
        title or "", summary or "",
        str(enrichment.get("excerpt", "")),
        " ".join(enrichment.get("technical_indicators", []) or []),
    ])
    topics = _topics_text(summary)
    trusted = " ".join([str(t) for t in tags] + [topics])
    folders = " ".join(enrichment.get("file_names", []) or [])
    return related_categories_for_evidence(evidence, trusted, folders)

def classify(title, summary="", tags=None, enrichment=None):
    cat, _, _ = classify_with_evidence(title, summary, tags, enrichment)
    return cat


def canonical_url(value):
    try:
        p=urlsplit(value.strip())
        if p.scheme not in ("http","https") or not p.netloc: return value.strip()
        q=[(k,v) for k,v in parse_qsl(p.query,keep_blank_values=True) if not k.lower().startswith("utm_") and k.lower() not in TRACKING]
        return urlunsplit((p.scheme.lower(),p.netloc.lower(),p.path.rstrip("/") or "/",urlencode(q),""))
    except Exception: return value.strip()

def make_item(url,title,source,source_id,platform,summary="",tags=None,published="",author="",priority=50,item_type="ctf_writeup"):
    url=canonical_url(url)
    if not url.startswith(("http://","https://")): return None
    tags=tags or []
    # Validate type against the schema enum; legacy "writeup" maps to ctf_writeup.
    if item_type not in ("ctf_writeup", "research"):
        item_type = "ctf_writeup"
    category=classify(title,summary,tags)
    if category not in CANONICAL_CATEGORIES + ["UNCATEGORIZED"]:
        category = "UNCATEGORIZED"
    return {"id":hashlib.sha256(url.encode()).hexdigest(),"title":html.unescape(re.sub(r"\s+"," ",title or "Untitled")).strip()[:300],
      "url":url,"source":source,"source_id":source_id,"platform":platform,"type":item_type,
      "category":category,"author":author[:120],"published_at":published,"discovered_at":datetime.now(timezone.utc).isoformat(),
      "tags":sorted(set(str(x).lower() for x in tags if x))[:30],"summary":re.sub(r"\s+"," ",re.sub(r"<[^>]+>"," ",summary or "")).strip()[:800],
      "priority":priority,"metadata_checked":True,"content_mode":"link_only"}

class CTFtimeParser(HTMLParser):
    def __init__(self):
        super().__init__(); self.rows=[]; self.row=None; self.cell=None; self.anchor=None
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag=="tr": self.row=[]
        elif tag=="td" and self.row is not None: self.cell={"text":"","links":[]}
        elif tag=="a" and self.cell is not None: self.anchor={"href":attrs.get("href",""),"text":""}
    def handle_data(self,data):
        if self.cell is not None: self.cell["text"]+=data
        if self.anchor is not None: self.anchor["text"]+=data
    def handle_endtag(self,tag):
        if tag=="a" and self.anchor is not None:
            self.cell["links"].append(self.anchor); self.anchor=None
        elif tag=="td" and self.cell is not None:
            self.row.append(self.cell); self.cell=None
        elif tag=="tr" and self.row is not None:
            if self.row: self.rows.append(self.row)
            self.row=None

def collect_ctftime(session):
    items=[]; failures=[]
    # CTFtime's dedicated public RSS feed for newly published task writeups.
    try:
        r=session.get("https://ctftime.org/writeups/rss/",timeout=(8,25)); r.raise_for_status()
        feed=feedparser.parse(r.content)
        if feed.bozo and not feed.entries: raise ValueError(str(feed.bozo_exception))
        for entry in feed.entries[:250]:
            tags=[t.get("term","") for t in entry.get("tags",[]) if t.get("term")]
            summary=entry.get("summary","")
            item=make_item(entry.get("link") or entry.get("id",""),entry.get("title","CTFtime writeup"),
                "CTFtime","ctftime-writeups","CTFtime",summary,tags,
                entry.get("published") or entry.get("updated",""),entry.get("author",""),100,"ctf_writeup")
            if item: items.append(item)
    except Exception as e:
        failures.append({"source":"CTFtime public writeups RSS","error":str(e)[:240]})
        LOG.warning("CTFtime RSS failed: %s",e)
    LOG.info("CTFtime: collected %d public writeup links",len(items))
    return items,failures

def collect_rss(session,sources):
    items=[]; failures=[]
    for src in sorted(sources,key=lambda x:x.get("priority",50),reverse=True):
        try:
            r=session.get(src["url"],timeout=(8,20)); r.raise_for_status()
            feed=feedparser.parse(r.content)
            if feed.bozo and not feed.entries: raise ValueError(str(feed.bozo_exception))
            count=0
            for entry in feed.entries[:100]:
                tags=[t.get("term","") for t in entry.get("tags",[]) if t.get("term")]+src.get("tags",[])
                item=make_item(entry.get("link") or entry.get("id",""),entry.get("title","Untitled"),
                    src["name"],src["id"],src.get("platform",src["name"]),entry.get("summary",""),tags,
                    entry.get("published") or entry.get("updated",""),entry.get("author",""),src.get("priority",50),src.get("type","research"))
                if item: items.append(item); count+=1
            LOG.info("%s: %d entries",src["name"],count)
        except Exception as e:
            failures.append({"source":src.get("name","unknown"),"error":str(e)[:240]})
            LOG.warning("%s failed: %s",src.get("name","unknown"),e)
    return items,failures

GITHUB_QUERIES=[
 ("ctf-writeups in:name,description","GitHub · CTF writeups"),
 ("ctf-writeup in:name,description","GitHub · CTF writeup"),
 ("picoCTF writeups in:name,description","GitHub · picoCTF"),
 ("HackTheBox writeups in:name,description","GitHub · Hack The Box"),
 ("TryHackMe writeups in:name,description","GitHub · TryHackMe"),
 ("Root-Me writeups in:name,description","GitHub · Root-Me"),
 ("CTFLearn writeups in:name,description","GitHub · CTF Learn"),
 ("OSINT CTF writeups in:name,description","GitHub · OSINT"),
 ("cryptography CTF writeups in:name,description","GitHub · Cryptography"),
 ("pwn binary exploitation CTF writeups in:name,description","GitHub · Binary Exploitation"),
 ("forensics CTF writeups in:name,description","GitHub · Digital Forensics"),
 ("reverse engineering CTF writeups in:name,description","GitHub · Reverse Engineering"),
 ("web exploitation CTF writeups in:name,description","GitHub · Web Exploitation"),
 ("AI security CTF writeups in:name,description","GitHub · AI Security"),
]
def collect_github(session):
    items=[]; failures=[]
    headers={"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"}
    token=os.getenv("GITHUB_TOKEN")
    if token: headers["Authorization"]="Bearer "+token
    for query,label in GITHUB_QUERIES:
        try:
            r=session.get("https://api.github.com/search/repositories",params={"q":query,"sort":"updated","order":"desc","per_page":50},headers=headers,timeout=(8,20)); r.raise_for_status()
            for repo in r.json().get("items",[]):
                item=make_item(repo.get("html_url",""),repo.get("full_name",""),label,"github-search",label.replace("GitHub · ",""),
                    repo.get("description") or "Public CTF writeup repository",repo.get("topics",[])+["ctf","github"],repo.get("updated_at",""),
                    repo.get("owner",{}).get("login",""),70,"ctf_writeup")
                if item: items.append(item)
        except Exception as e: failures.append({"source":label,"error":str(e)[:240]})
    return items,failures

def optional_social(session):
    items=[]; failures=[]
    token=os.getenv("X_BEARER_TOKEN")
    if token:
        try:
            r=session.get("https://api.x.com/2/tweets/search/recent",params={"query":'(CTF OR picoCTF OR HackTheBox OR TryHackMe) (writeup OR walkthrough) -is:retweet',"max_results":100,"tweet.fields":"created_at,author_id"},headers={"Authorization":"Bearer "+token},timeout=(8,20)); r.raise_for_status()
            for p in r.json().get("data",[]):
                item=make_item("https://x.com/i/web/status/"+p["id"],p.get("text","")[:240],"X/Twitter","x-search","X/Twitter",p.get("text",""),["ctf","social"],p.get("created_at",""),p.get("author_id",""),55,"ctf_writeup")
                if item: items.append(item)
        except Exception as e: failures.append({"source":"X/Twitter","error":str(e)[:240]})
    else: failures.append({"source":"X/Twitter","error":"Optional: configure X_BEARER_TOKEN Actions secret"})
    token=os.getenv("DISCORD_BOT_TOKEN"); channels=[x.strip() for x in os.getenv("DISCORD_CHANNEL_IDS","").split(",") if x.strip()]
    if token and channels:
        for channel in channels[:20]:
            try:
                r=session.get(f"https://discord.com/api/v10/channels/{channel}/messages",params={"limit":100},headers={"Authorization":"Bot "+token},timeout=(8,20)); r.raise_for_status()
                for msg in r.json():
                    body=msg.get("content","")
                    if not re.search(r"ctf|write.?up|picoctf|hackthebox|tryhackme|root.?me",body,re.I): continue
                    for link in re.findall(r"https?://[^\s<>]+",body):
                        item=make_item(link,body[:220],"Discord","discord-"+channel,"Discord",body,["ctf","discord"],msg.get("timestamp",""),msg.get("author",{}).get("username",""),50,"ctf_writeup")
                        if item: items.append(item)
            except Exception as e: failures.append({"source":"Discord "+channel,"error":str(e)[:240]})
    else: failures.append({"source":"Discord","error":"Optional: configure DISCORD_BOT_TOKEN and DISCORD_CHANNEL_IDS; bot needs channel read permissions"})
    return items,failures

def _gemini_text(key, model, prompt, tokens=1800):
    response = requests.post(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        headers={"x-goog-api-key": key, "Content-Type": "application/json"},
        json={"contents": [{"role": "user", "parts": [{"text": prompt}]}],
              "generationConfig": {"temperature": 0.1, "maxOutputTokens": tokens}},
        timeout=(8, 45),
    )
    if response.status_code == 429:
        raise RuntimeError("Gemini quota/rate limit HTTP 429")
    if response.status_code in (401, 403):
        raise RuntimeError(f"Gemini key rejected or API/billing restricted HTTP {response.status_code}")
    response.raise_for_status()
    parts = response.json().get("candidates", [{}])[0].get("content", {}).get("parts", [])
    return " ".join(p.get("text", "") for p in parts).strip()


def parse_gemini_classification(raw, valid_ids, valid_categories):
    """Validate a Gemini classification reply.

    Returns (assignments, inconclusive_ids, errors) where assignments maps
    record id -> canonical category (excluding UNCATEGORIZED verdicts, which
    go in inconclusive_ids). Rejects unknown/duplicate/missing IDs, invalid
    categories, non-list and malformed JSON. Pure function -- unit-testable.
    """
    errors = []
    if raw is None or not str(raw).strip():
        return {}, [], ["empty response"]
    text = str(raw).strip()
    # Strip a single markdown fence (```json ... ``` or ``` ... ```).
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.I)
        text = re.sub(r"\s*```$", "", text)
        text = text.strip()
    try:
        parsed = json.loads(text)
    except Exception as exc:
        return {}, [], [f"malformed JSON: {exc}"]
    if isinstance(parsed, dict):
        if "items" not in parsed and "results" not in parsed:
            return {}, [], ["response dict has no items/results list"]
        parsed = parsed.get("items", parsed.get("results", []))
    if not isinstance(parsed, list):
        return {}, [], ["response is not a JSON list"]
    assignments = {}
    inconclusive = []
    seen = set()
    for result in parsed:
        if not isinstance(result, dict):
            errors.append("non-dict result ignored")
            continue
        rid = str(result.get("id", "") or "")
        if not rid:
            errors.append("result missing id")
            continue
        if rid in seen:
            errors.append(f"duplicate id {rid}")
            continue
        seen.add(rid)
        if rid not in valid_ids:
            errors.append(f"unknown id {rid}")
            continue
        category = str(result.get("category", "") or "").upper().replace(" ", "-").strip()
        if category not in valid_categories:
            errors.append(f"invalid category {category!r} for {rid}")
            continue
        if category == "UNCATEGORIZED":
            inconclusive.append(rid)
        else:
            assignments[rid] = category
    return assignments, inconclusive, errors


def _is_gemini_eligible(item):
    """Eligible if attempts < 4, OR its evidence fingerprint changed since
    the last classified verdict (new evidence re-opens the record)."""
    if int(item.get("ai_category_attempts", 0)) < 4:
        return True
    current = evidence_fingerprint(item)
    last = item.get("last_classified_fingerprint")
    return bool(last) and current != last


def ai_classify_uncategorized(items):
    """Classify CTF records: deterministic rules first, then Gemini.

    Attempt accounting (fixed): attempts are incremented ONLY when Gemini
    returns a verdict for that specific record id. API errors, omitted ids
    and malformed replies burn no attempts.
    Returns a stats dict for logging / reconciliation.
    """
    key = os.getenv("GEMINI_API_KEY")
    model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    valid = set(CANONICAL_CATEGORIES) | {"UNCATEGORIZED"}
    stats = {"rule_assigned": 0, "gemini_assigned": 0, "inconclusive": 0,
             "fetch_failed": 0, "remaining": 0, "enriched": 0}
    stats["enriched"] = sum(1 for x in items if (x.get("enrichment") or {}).get("excerpt"))

    # Rule pass over the backlog, using enriched evidence when present.
    now = datetime.now(timezone.utc).isoformat()
    for item in items:
        if item.get("type") != "ctf_writeup" or item.get("category") != "UNCATEGORIZED":
            continue
        inferred, _, evidence = classify_with_evidence(
            item.get("title", ""), item.get("summary", ""), item.get("tags", []),
            item.get("enrichment") or {})
        if inferred != "UNCATEGORIZED":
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
        else:
            # Still no single category (tie, or too little evidence) -- but
            # the record may still cover several categories. Attach the
            # multi-label data so a reader can see what it contains; this
            # NEVER changes the primary category.
            enrichment = item.get("enrichment") or {}
            related = related_categories(
                item.get("title", ""), item.get("summary", ""),
                item.get("tags", []), enrichment)
            # Enrichment may already carry related labels computed from the
            # full README text at fetch time -- prefer those (full text),
            # they are identical in method, just richer evidence.
            if enrichment.get("related_categories"):
                related = enrichment["related_categories"]
            tags = challenge_tags_for_indicators(
                enrichment.get("technical_indicators", []) or [])
            is_github = str(item.get("url", "")).startswith("https://github.com")
            apply_related_labels(item, related, tags,
                                 bool(is_github and len(related) >= 2))
    if stats["rule_assigned"]:
        LOG.info("Rule-based backlog classification: %d assigned", stats["rule_assigned"])

    if not key:
        LOG.warning("Gemini classification skipped: GEMINI_API_KEY is not configured")
        stats["remaining"] = sum(1 for x in items if x.get("type") == "ctf_writeup" and x.get("category") == "UNCATEGORIZED")
        LOG.info("Classification summary: rule-assigned=%d; Gemini-assigned=%d; uncategorized remaining=%d; API key configured: no",
                 stats["rule_assigned"], 0, stats["remaining"])
        return stats

    pending = [x for x in items if x.get("type") == "ctf_writeup"
               and x.get("category") == "UNCATEGORIZED"
               and not x.get("ai_category_checked")
               and _is_gemini_eligible(x)]
    # Enriched records first (they have evidence), then fewest attempts, newest first.
    pending.sort(key=lambda x: x.get("discovered_at", ""), reverse=True)
    pending.sort(key=lambda x: int(x.get("ai_category_attempts", 0)))
    pending.sort(key=lambda x: 0 if (x.get("enrichment") or {}).get("excerpt") else 1)
    selected = pending[:int(os.getenv("GEMINI_CLASSIFY_PER_RUN", "100"))]
    for offset in range(0, len(selected), 20):
        batch = selected[offset:offset + 20]
        records = []
        for x in batch:
            enrichment = x.get("enrichment") or {}
            excerpt_parts = [x.get("summary", "")[:650]]
            if enrichment.get("excerpt"):
                excerpt_parts.append(enrichment["excerpt"][:650])
            rec = {"id": x["id"], "title": x.get("title", ""),
                   "excerpt": " ".join(p for p in excerpt_parts if p),
                   "tags": x.get("tags", [])[:20],
                   "platform": x.get("platform", ""),
                   "source": x.get("source", "")}
            if enrichment.get("technical_indicators"):
                rec["technical_indicators"] = enrichment["technical_indicators"][:20]
            records.append(rec)
        prompt = (
            "Classify each cybersecurity CTF writeup. Use title, excerpt, tags and "
            "technical indicators. Do not guess from event/platform alone. If evidence "
            "is insufficient, return UNCATEGORIZED. Return ONLY a JSON array of "
            "{id, category}. Allowed categories: "
            "WEB-EXPLOITATION, CRYPTOGRAPHY, DIGITAL-FORENSICS, BINARY-EXPLOITATION, "
            "AI-SECURITY, REVERSE-ENGINEERING, OSINT, NETWORK, CLOUD, MOBILE, HARDWARE-IOT, "
            "MISC, UNCATEGORIZED.\n\n" + json.dumps(records, ensure_ascii=False)
        )
        try:
            raw = _gemini_text(key, model, prompt)
        except Exception as exc:
            LOG.error("Gemini category classification stopped: %s", str(exc)[:220])
            if "429" in str(exc) or "quota" in str(exc).lower():
                LOG.warning("Gemini quota reached; remaining entries will retry on next run")
            break
        assignments, inconclusive, errors = parse_gemini_classification(
            raw, {x["id"] for x in batch}, valid)
        if errors:
            LOG.warning("Gemini batch %d validation: %s", offset // 20 + 1, "; ".join(errors)[:400])
        lookup = {x["id"]: x for x in batch}
        now = datetime.now(timezone.utc).isoformat()
        verdict_ids = set(assignments) | set(inconclusive)
        for rid in verdict_ids:
            item = lookup[rid]
            # Only a returned verdict burns an attempt.
            item["ai_category_attempts"] = int(item.get("ai_category_attempts", 0)) + 1
            item["ai_category_last_attempt_at"] = now
            item["ai_category_model"] = model
            item["last_classified_fingerprint"] = evidence_fingerprint(item)
        for rid, category in assignments.items():
            item = lookup[rid]
            item["category"] = category
            item["ai_category"] = category
            item["classification_method"] = "GEMINI"
            item["classified_at"] = now
            item["ai_category_checked"] = True
            item["ai_category_checked_at"] = now
            stats["gemini_assigned"] += 1
        for rid in inconclusive:
            lookup[rid]["ai_category_checked"] = False
        stats["inconclusive"] += len(inconclusive)
        LOG.info("Gemini category batch %d: %d assigned, %d inconclusive/omitted of %d",
                 offset // 20 + 1, len(assignments), len(batch) - len(verdict_ids), len(batch))
    stats["remaining"] = sum(1 for x in items if x.get("type") == "ctf_writeup" and x.get("category") == "UNCATEGORIZED")
    LOG.info("Classification summary: rule-assigned=%d; Gemini-assigned=%d; inconclusive=%d; uncategorized remaining=%d; API key configured: yes",
             stats["rule_assigned"], stats["gemini_assigned"], stats["inconclusive"], stats["remaining"])
    return stats


def run_pipeline():
    DATABASE.parent.mkdir(parents=True,exist_ok=True)
    old={}
    if DATABASE.exists():
        try:
            old={x["id"]:x for x in json.loads(DATABASE.read_text(encoding="utf-8")).get("items",[]) if x.get("id")}
        except Exception: LOG.exception("Could not read previous database")
    session=requests.Session(); session.headers.update({"User-Agent":UA})
    ctf,cf=collect_ctftime(session)
    sources=json.loads(SOURCES.read_text(encoding="utf-8"))
    rss,rf=collect_rss(session,sources)
    gh,gf=collect_github(session)
    social,sf=optional_social(session)
    incoming=ctf+rss+gh+social
    added=0; by_id=dict(old)
    for item in incoming:
        previous=old.get(item["id"])
        if previous:
            item["discovered_at"]=previous.get("discovered_at",item["discovered_at"])
            if previous.get("ai_summary"): item["ai_summary"]=previous["ai_summary"]; item["ai_summary_model"]=previous.get("ai_summary_model","")
            for field in ("ai_category","ai_category_model","ai_category_checked",
                          "ai_category_checked_at","ai_category_attempts",
                          "ai_category_last_attempt_at","enrichment","enriched_at",
                          "classification_method","classified_at","classification_evidence",
                          "evidence_fingerprint","last_classified_fingerprint","content_mode",
                          "related_categories","challenge_tags","collection",
                          "collection_summary","related_needs_folders"):
                if field in previous:
                    item[field] = previous[field]
            # Normalise the legacy "RULE:<cat>" pollution into a canonical
            # category + provenance field; never lose a correct category.
            prev_cat = previous.get("ai_category", "")
            if isinstance(prev_cat, str) and prev_cat.startswith("RULE:"):
                item["ai_category"] = prev_cat[5:]
                item["classification_method"] = "RULE"
            if previous.get("ai_category_checked"):
                item["category"] = previous.get("category", item.get("category", "UNCATEGORIZED"))
            elif previous.get("category") not in (None, "UNCATEGORIZED"):
                item["category"] = previous["category"]
            if not item.get("content_mode"):
                item["content_mode"] = "excerpt" if item.get("enrichment") else "link_only"
        else: added+=1
        by_id[item["id"]]=item
    items=list(by_id.values())
    # Backfill content_mode for old records that never had it set.
    for item in items:
        if not item.get("content_mode"):
            item["content_mode"] = "excerpt" if item.get("enrichment") else "link_only"
    # Migrate records from the first classifier version: it incorrectly marked
    # UNCATEGORIZED as permanently checked. Re-open them for classification.
    for item in items:
        if (item.get("type") == "ctf_writeup"
                and item.get("category") == "UNCATEGORIZED"
                and item.get("ai_category_checked")
                and item.get("ai_category") == "UNCATEGORIZED"):
            item["ai_category_checked"] = False
            item["ai_category_attempts"] = max(1, int(item.get("ai_category_attempts", 0)))
    # Enrich first (bounded budgets), then rules, then Gemini -- same path
    # for new records and for the historical backlog.
    try:
        enrich_stats = enrich_uncategorized(
            items, session,
            max_github=int(os.getenv("ENRICH_GITHUB_PER_RUN", "60")),
            max_articles=int(os.getenv("ENRICH_ARTICLES_PER_RUN", "20")))
    except Exception as exc:
        LOG.warning("Enrichment stage failed (continuing to classification): %s", exc)
        enrich_stats = {"enriched": 0, "fetch_failed": 0, "skipped_cached": 0}
    session.close()
    class_stats = ai_classify_uncategorized(items) or {}
    items.sort(key=lambda x:(x.get("type")=="ctf_writeup",x.get("priority",0),x.get("published_at") or x.get("discovered_at","")),reverse=True)
    failures=cf+rf+gf+sf
    data={"version":3,"updated_at":datetime.now(timezone.utc).isoformat(),"total":len(items),"items":items[:10000],
      "last_run":{"ctftime_entries":len(ctf),"rss_entries":len(rss),"github_repositories":len(gh),"social_links":len(social),
      "new_entries":added,"failures":failures,
      "enriched":enrich_stats.get("enriched", 0),"enrich_failed":enrich_stats.get("fetch_failed", 0),
      "rule_assigned":class_stats.get("rule_assigned", 0),"gemini_assigned":class_stats.get("gemini_assigned", 0),
      "uncategorized_remaining":class_stats.get("remaining", 0)}}
    DATABASE.write_text(json.dumps(data,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    LOG.info("HackFeed: %d records (%d new), CTFtime=%d, RSS=%d, GitHub=%d",len(data["items"]),added,len(ctf),len(rss),len(gh))
    return data
