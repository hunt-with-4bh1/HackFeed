from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PLATFORM_DIR = DOCS / "platforms"
CATEGORY_FILES = {
    "WEB-EXPLOITATION": "WEB-EXPLOITATION.md",
    "CRYPTOGRAPHY": "CRYPTOGRAPHY.md",
    "DIGITAL-FORENSICS": "DIGITAL-FORENSICS.md",
    "BINARY-EXPLOITATION": "BINARY-EXPLOITATION.md",
    "AI-SECURITY": "AI-SECURITY.md",
    "REVERSE-ENGINEERING": "REVERSE-ENGINEERING.md",
    "OSINT": "OSINT.md", "NETWORK": "NETWORK.md", "CLOUD": "CLOUD.md",
    "MOBILE": "MOBILE.md", "HARDWARE-IOT": "HARDWARE-IOT.md",
    "MISC": "MISC.md", "UNCATEGORIZED": "UNCATEGORIZED.md",
}


CATEGORY_LABELS = {
    "WEB-EXPLOITATION": ("🌐", "Web Exploitation"),
    "CRYPTOGRAPHY": ("🔐", "Cryptography"),
    "DIGITAL-FORENSICS": ("🧩", "Digital Forensics"),
    "BINARY-EXPLOITATION": ("💥", "Binary Exploitation / Pwn"),
    "AI-SECURITY": ("🤖", "AI Security"),
    "REVERSE-ENGINEERING": ("⚙️", "Reverse Engineering"),
    "OSINT": ("🕵️", "OSINT"),
    "NETWORK": ("🌍", "Network"),
    "CLOUD": ("☁️", "Cloud"),
    "MOBILE": ("📱", "Mobile"),
    "HARDWARE-IOT": ("🔌", "Hardware / IoT"),
    "MISC": ("🎯", "Miscellaneous"),
    "UNCATEGORIZED": ("📂", "Needs classification"),
}


def category_cards(items):
    """Build a compact GitHub-compatible category directory from live counts."""
    counts = {category: sum(1 for item in items if item.get("category") == category)
              for category in CATEGORY_FILES}
    primary = [key for key in CATEGORY_LABELS if key != "UNCATEGORIZED"]
    primary.sort(key=lambda key: (-counts[key], key))
    lines = [
        '<table>',
        '<thead><tr><th align="left">Category</th><th align="right">Writeups</th>'
        '<th align="left">Explore</th></tr></thead>',
        '<tbody>',
    ]
    for category in primary:
        emoji, label = CATEGORY_LABELS[category]
        count = counts[category]
        lines.append(
            f'<tr><td>{emoji} <strong>{label}</strong></td>'
            f'<td align="right"><strong>{count:,}</strong></td>'
            f'<td><a href="docs/{CATEGORY_FILES[category]}">View writeups →</a></td></tr>'
        )
    lines.extend(['</tbody>', '</table>', ''])
    lines.append(
        f'**📂 [Needs classification](docs/UNCATEGORIZED.md):** '
        f'{counts["UNCATEGORIZED"]:,} writeups awaiting review. '
        'The classifier retries records with sufficient available evidence.'
    )
    lines.append('')
    # Multi-category collections: primary counts above are honest single
    # categories and are NOT double-counted. Collections are listed on
    # each related category page too -- this line says how many.
    related_counts = {}
    collection_count = 0
    for item in items:
        if item.get("type") != "ctf_writeup":
            continue
        related = [r.get("category") for r in (item.get("related_categories") or [])]
        if item.get("collection"):
            collection_count += 1
        for cat in set(related):
            if cat != item.get("category"):
                related_counts[cat] = related_counts.get(cat, 0) + 1
    if collection_count:
        bits = []
        for cat in sorted(related_counts, key=lambda c: -related_counts[c]):
            label = CATEGORY_LABELS.get(cat, ("", cat))[1]
            bits.append(f"{label} ({related_counts[cat]:,})")
        lines.append(
            f'📚 **{collection_count:,} multi-category collections** also cover: '
            + ", ".join(bits) + ". They stay UNCATEGORIZED as a primary "
            "category (no single category fits) but are listed on each "
            "related category page with their tags, so they are discoverable."
        )
        lines.append('')
    lines.append('📚 **[Browse all CTF writeups by platform](docs/CTF-WRITEUPS.md)**')
    return "\n".join(lines) + "\n"


def esc(value):
    return str(value or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()

def _covers_line(item):
    """Reader-facing line for multi-label data, or '' when there is none.

    Shows what a collection/single record covers and on what basis
    (evidence terms), e.g.:
    "📚 Collection · Covers: Web Exploitation (sqli, xss), Cryptography
    (rsa) · Tags: sqli, xss, rsa"
    """
    related = item.get("related_categories") or []
    primary = item.get("category")
    covers = [r for r in related if r.get("category") != primary]
    tags = item.get("challenge_tags") or []
    if not covers and not tags:
        return ""
    parts = []
    if item.get("collection"):
        parts.append("📚 Collection")
    if covers:
        bits = []
        for r in covers:
            label = CATEGORY_LABELS.get(r["category"], ("", r["category"]))[1]
            terms = ", ".join((r.get("evidence") or [])[:3])
            bits.append(f"{label} ({terms})" if terms else label)
        parts.append("Covers: " + ", ".join(bits))
    if tags:
        parts.append("Tags: " + ", ".join(tags[:10]))
    return " · ".join(parts)


def table(items, limit=None, collection_category=None):
    if not items:
        return "_No matching public writeups collected yet._\n"
    rows = [
        "| Date | CTF / Challenge / Repository | Platform | Category | Author / Team | Source |",
        "|---|---|---|---|---|---|",
    ]
    visible_items = items if limit is None else items[:limit]
    for item in visible_items:
        date = esc(item.get("published_at") or item.get("discovered_at", ""))[:16] or "Unknown"
        title = esc(item.get("title", "Untitled"))
        # Prefer the source excerpt; historical ai_summary values can
        # contradict the current category, so they are not displayed.
        summary = esc(item.get("summary", ""))
        if summary:
            title += "<br><sub>" + summary[:240] + "</sub>"
        covers = _covers_line(item)
        if covers:
            title += "<br><sub>" + esc(covers)[:400] + "</sub>"
        # On a category page, rows listed only via related_categories are
        # marked as collections instead of showing their UNCATEGORIZED
        # primary category.
        category = esc(item.get("category"))
        if collection_category and item.get("category") != collection_category:
            category = "📚 Collection"
        rows.append(
            f"| {date} | [{title}]({item.get('url', '')}) | "
            f"{esc(item.get('platform'))} | {category} | "
            f"{esc(item.get('author'))} | {esc(item.get('source'))} |"
        )
    return "\n".join(rows) + "\n"

def render(data):
    DOCS.mkdir(parents=True, exist_ok=True)
    PLATFORM_DIR.mkdir(parents=True, exist_ok=True)
    items = data.get("items", [])
    ctf_items = [x for x in items if x.get("type") == "ctf_writeup"]

    for category, filename in CATEGORY_FILES.items():
        # Primary members, PLUS multi-category collections whose
        # related_categories include this category (marked "📚 Collection"
        # in the table -- primary counts stay honest, no double-count).
        selected = [x for x in ctf_items
                    if x.get("category") == category
                    or category in [r.get("category")
                                    for r in (x.get("related_categories") or [])]]
        heading = category.replace("-", " ").title()
        (DOCS / filename).write_text(
            f"# {heading} CTF Writeups\n\n{table(selected, collection_category=category)}", encoding="utf-8"
        )

    platforms = sorted({x.get("platform", "Other") for x in ctf_items})
    index = [
        "# CTF Writeups by Platform", "",
        "CTFtime is the primary source. Browse public writeup links by platform.", "",
    ]
    for platform in platforms:
        slug = platform.lower().replace(" ", "-").replace("/", "-").replace("·", "").strip("-")
        selected = [x for x in ctf_items if x.get("platform") == platform]
        index.append(f"- [{platform}](platforms/{slug}.md) — {len(selected)} entries")
        (PLATFORM_DIR / (slug + ".md")).write_text(
            f"# {platform} Writeups\n\n{table(selected, 500)}", encoding="utf-8"
        )

    (DOCS / "CTF-WRITEUPS.md").write_text(
        "\n".join(index) + "\n\n## Latest CTF writeups\n\n" + table(ctf_items, 300),
        encoding="utf-8",
    )

    readme_path = ROOT / "README.md"
    readme = readme_path.read_text(encoding="utf-8")
    category_start, category_end = "<!-- HACKFEED:CATEGORIES:START -->", "<!-- HACKFEED:CATEGORIES:END -->"
    if category_start in readme and category_end in readme:
        before_categories, remainder = readme.split(category_start, 1)
        _, after_categories = remainder.split(category_end, 1)
        readme = before_categories + category_start + "\n" + category_cards(ctf_items) + category_end + after_categories
    start, end = "<!-- HACKFEED:START -->", "<!-- HACKFEED:END -->"
    if start in readme and end in readme:
        before, remainder = readme.split(start, 1)
        _, after = remainder.split(end, 1)
        other = [x for x in items if x.get("type") != "ctf_writeup"]
        latest = table(ctf_items, 100)
        if other:
            latest += "\n### Other security research\n\n" + table(other, 10)
        readme = before + start + "\n" + latest + end + after
    readme_path.write_text(readme, encoding="utf-8")
