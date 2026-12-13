"""Generates Sigma detection rules from Gentoo GLSA XMLs with an RSS feedparser fallback."""

import argparse
import os
import re
import uuid
from typing import Dict, List, Optional

import feedparser
import lxml.etree as ET

from .enrichment import CVEEnricher
from .glsa_to_oval import DEFAULT_DATA_DIR, sync_glsa

RSS_URL = "https://security.gentoo.org/glsa/feed.rss"
TITLE_RE = re.compile(r"^GLSA\s+(\d{6}-\d+):\s+([^:]+):\s+(.+)$")


def load_xml_advisories(data_dir: str) -> List[Dict]:
    """Parses local Gentoo GLSA XML files into normalized advisory dicts."""
    if not os.path.isdir(data_dir):
        return []

    glsa_files = sorted(
        f for f in os.listdir(data_dir) if f.endswith(".xml") and f.startswith("glsa-")
    )
    advisories: List[Dict] = []

    for filename in glsa_files:
        try:
            root = ET.parse(os.path.join(data_dir, filename)).getroot()
        except Exception as exc:
            print(f" [!] Skipping malformed XML {filename}: {exc}")
            continue

        glsa_id = root.get("id")
        if not glsa_id:
            continue

        pkgs = [
            pkg.get("name").strip()
            for pkg in root.findall("./affected/package")
            if pkg.get("name")
        ]
        if not pkgs:
            continue

        cves = sorted({
            match.group(0)
            for uri in root.findall(".//uri")
            if uri.text and (match := re.search(r"CVE-\d{4}-\d+", uri.text))
        })

        title_el = root.find("./title")
        title = title_el.text.strip() if title_el is not None and title_el.text else f"GLSA {glsa_id}"

        advisories.append({
            "glsa_id": glsa_id,
            "title": f"GLSA {glsa_id}: {title}",
            "packages": pkgs,  # Exact atoms, e.g. 'media-gfx/imagemagick'
            "cves": cves,
            "source": "xml",
        })

    return advisories


def load_rss_advisories(rss_source: str = RSS_URL) -> List[Dict]:
    """Fallback parser using feedparser for live RSS URLs or local feed.rss files."""
    feed = feedparser.parse(rss_source)
    if getattr(feed, "bozo", False) and not feed.entries:
        raise RuntimeError(f"Failed to parse RSS feed ({rss_source}): {feed.bozo_exception}")

    advisories: List[Dict] = []
    for entry in feed.entries:
        title = entry.get("title", "").strip()
        match = TITLE_RE.match(title)
        if not match:
            continue

        glsa_id, raw_pkgs, summary = match.groups()
        # Normalize display names (e.g., "ImageMagick" -> "imagemagick")
        pkgs = [
            re.sub(r"[^a-z0-9._+-]+", "-", p.strip().lower()).strip("-")
            for p in raw_pkgs.split(",")
            if p.strip()
        ]
        if not pkgs:
            continue

        advisories.append({
            "glsa_id": glsa_id,
            "title": title,
            "summary": summary,
            "packages": pkgs,  # Package short names without category
            "cves": [],
            "source": "rss",
        })

    return advisories


def _build_pkg_regexes(packages: List[str], source: str, mode: str) -> List[str]:
    """Builds regex patterns for either /var/db/pkg (auditd) or /var/log/emerge.log."""
    patterns: List[str] = []
    for pkg in packages:
        # XML source has 'category/pkg'; RSS fallback only has 'pkg'
        atom_pattern = re.escape(pkg) if source == "xml" else f"[^/]+/{re.escape(pkg)}"
        if mode == "auditd":
            patterns.append(f"^/var/db/pkg/{atom_pattern}-[0-9].*/PF$")
        else:
            patterns.append(f">>> emerge .* {atom_pattern}-[0-9]+")
    return patterns


def generate_sigma(
    advisories: List[Dict],
    enricher: CVEEnricher,
    min_cvss: float = 7.0,
    log_profile: str = "portage-log",
    out_path: str = "gentoo-glsa-sigma.yml",
) -> str:
    """Emits Sigma YAML rules filtered by CVSS/KEV enrichment."""
    all_cves = [cve for adv in advisories for cve in adv["cves"]]
    if all_cves:
        enricher.prefetch_feeds(all_cves)

    rules: List[str] = []
    modes = ["auditd", "portage-log"] if log_profile == "all" else [log_profile]

    for adv in advisories:
        cves = adv["cves"]
        intel = [enricher.get_cve_intel(c) for c in cves]
        top_cvss = max([float(i["v3"]) for i in intel] or [0.0])
        is_kev = any(bool(i["kev"]) for i in intel)

        # Skip low-severity CVEs when enrichment data is present
        if cves and top_cvss < min_cvss and not is_kev:
            continue

        glsa_id = adv["glsa_id"]
        pkgs = adv["packages"]
        source = adv["source"]

        if is_kev or top_cvss >= 9.0:
            level = "critical"
        elif cves:
            level = "high"
        else:
            # RSS fallback lacks CVE scores; flag RCE/priv-esc descriptions as high
            desc_blob = f"{adv.get('title', '')} {adv.get('summary', '')}".lower()
            level = "high" if any(k in desc_blob for k in ("execution", "escalation")) else "medium"

        refs = (
            "\n".join(f"    - https://nist.gov{c}" for c in cves)
            if cves
            else f"    - https://security.gentoo.org/glsa/{glsa_id}"
        )

        for mode in modes:
            rule_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"gentoo-glsa-{glsa_id}-{mode}"))
            regexes = _build_pkg_regexes(pkgs, source, mode)
            regex_yaml = "\n".join(f"            - '{r}'" for r in regexes)

            if mode == "auditd":
                logsource_yaml = "    category: file_event\n    product: linux"
                field_yaml = f"        TargetFilename|re:\n{regex_yaml}"
            else:
                logsource_yaml = "    product: linux\n    service: portage"
                field_yaml = f"        message|re:\n{regex_yaml}"

            rules.append(f"""---
title: {adv['title']} ({mode})
id: {rule_uuid}
status: experimental
description: Detects Portage activity involving vulnerable packages ({', '.join(pkgs)}) from GLSA {glsa_id}.
references:
{refs}
logsource:
{logsource_yaml}
detection:
    selection:
{field_yaml}
    condition: selection
level: {level}
tags:
    - attack.execution
    - gentoo.glsa.{glsa_id.replace('-', '_')}
""")

    enricher.save_cache()
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(rules))

    print(f"[+] Wrote {len(rules)} Sigma rules to {out_path}")
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convert Gentoo GLSA XMLs (or RSS fallback) into Sigma YAML rules."
    )
    parser.add_argument("--glsa-dir", default=DEFAULT_DATA_DIR, help="Directory with GLSA XML files.")
    parser.add_argument("--rss", default=None, help="Path or URL to feed.rss (forces RSS mode if set).")
    parser.add_argument("--no-sync", action="store_true", help="Skip syncing GLSA repository.")
    parser.add_argument("--source", choices=("git", "snapshot"), default="snapshot")
    parser.add_argument("--offline", action="store_true", help="Disable NVD/EPSS/KEV network lookups.")
    parser.add_argument("--min-cvss", type=float, default=7.0, help="Minimum CVSS v3 score threshold.")
    parser.add_argument(
        "--log-profile",
        choices=("portage-log", "auditd", "all"),
        default="portage-log",
        help="Target host telemetry (default: portage-log for /var/log/emerge.log).",
    )
    parser.add_argument("-o", "--output", default="gentoo-glsa-sigma.yml", help="Output Sigma YAML file.")
    parser.add_argument("--cache", default="./cve_cache.json", help="Path to local CVE intel cache.")
    args = parser.parse_args()

    advisories: List[Dict] = []
    if args.rss:
        advisories = load_rss_advisories(args.rss)
    else:
        if not args.no_sync and not args.offline:
            try:
                sync_glsa(args.glsa_dir, args.source)
            except Exception as exc:
                print(f"[!] GLSA sync failed ({exc}); falling back to RSS feed...")
        advisories = load_xml_advisories(args.glsa_dir)
        if not advisories and not args.offline:
            print("[*] No local XMLs found; parsing live Gentoo RSS feed...")
            advisories = load_rss_advisories(RSS_URL)

    enricher = CVEEnricher(cache_path=args.cache, enabled=not args.offline)
    generate_sigma(
        advisories=advisories,
        enricher=enricher,
        min_cvss=args.min_cvss,
        log_profile=args.log_profile,
        out_path=args.output,
    )


if __name__ == "__main__":
    main()
