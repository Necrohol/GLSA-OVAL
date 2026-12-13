import calendar
from datetime import datetime, timedelta, timezone
import feedparser

RSS_URL = "https://security.gentoo.org/glsa/feed.rss"
TITLE_RE = re.compile(r"^GLSA\s+(\d{6}-\d+):\s+([^:]+):\s+(.+)$")


def sync_rss_fallback(
    data_dir: str = DEFAULT_DATA_DIR,
    rss_source: str = RSS_URL,
    max_age_days: int = 120,
) -> int:
    """
    Fallback when GLSA_REPO_URL / snapshot fails: pulls the last 90-120 days
    from Gentoo's RSS feed via feedparser and writes synthetic GLSA XMLs.
    """
    os.makedirs(data_dir, exist_ok=True)
    feed = feedparser.parse(rss_source)
    if getattr(feed, "bozo", False) and not feed.entries:
        raise RuntimeError(f"RSS fallback parse error: {feed.bozo_exception}")

    cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)
    written = 0

    for entry in feed.entries:
        # Filter to the rolling 90-120 day window
        if entry.get("published_parsed"):
            pub_dt = datetime.fromtimestamp(
                calendar.timegm(entry.published_parsed), tz=timezone.utc
            )
            if pub_dt < cutoff:
                continue

        title = entry.get("title", "").strip()
        match = TITLE_RE.match(title)
        if not match:
            continue

        glsa_id, raw_pkgs, _ = match.groups()
        # Split multi-package titles (e.g., "Chromium, Google Chrome, Microsoft Edge")
        # and handle occasional period typos like "Microsoft Edge. Opera"
        pkgs = [
            re.sub(r"[^a-z0-9._+-]+", "-", p.strip().lower()).strip("-")
            for p in re.split(r"[,.;]+", raw_pkgs)
            if p.strip()
        ]
        if not pkgs:
            continue

        # Build synthetic GLSA XML compatible with generate_oval()
        glsa_el = ET.Element("glsa", id=glsa_id)
        ET.SubElement(glsa_el, "title").text = title
        desc_el = ET.SubElement(glsa_el, "description")
        ET.SubElement(desc_el, "p").text = entry.get("summary", "").strip()

        refs_el = ET.SubElement(glsa_el, "references")
        ET.SubElement(refs_el, "uri", link=entry.get("link", f"https://security.gentoo.org/glsa/{glsa_id}")).text = f"GLSA-{glsa_id}"

        affected_el = ET.SubElement(glsa_el, "affected")
        for pkg in pkgs:
            # Wildcard category '*' since RSS omits Portage category (e.g., media-gfx/)
            pkg_el = ET.SubElement(affected_el, "package", name=f"*/{pkg}")
            # Flag any installed version (< 999999) when exact bounds are unavailable
            ET.SubElement(pkg_el, "vulnerable", range="lt").text = "999999"

        out_path = os.path.join(data_dir, f"glsa-{glsa_id}.xml")
        ET.ElementTree(glsa_el).write(out_path, encoding="UTF-8", xml_declaration=True, pretty_print=True)
        written += 1

    print(f"[+] RSS fallback complete: wrote {written} advisories (last {max_age_days} days) to {data_dir}.")
    return written
    
cat_regex = "[^/]+" if category == "*" else re.escape(category)
ET.SubElement(obj, f"{{{IND_NS}}}path", operation="pattern match").text = (
    f"^/var/db/pkg/{cat_regex}/{re.escape(pkg_name)}-[0-9].*$"
)
