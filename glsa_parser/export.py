"""Export GLSA data as JSON, OVAL (OSCAP XML) and/or Sigma rules. Needs no Gentoo."""

import argparse
import json
import os
import re
from datetime import datetime, timezone

import lxml.etree as ET

from .enrichment import fetch_kev
from .glsa_to_oval import DEFAULT_DATA_DIR, generate_oval, sync_glsa
from .glsa_to_sigma import sigma_rules
from .mirrors import mirror_bases
from .snapshot import feed_entries

CODE_EXECUTION = re.compile(
    r"(arbitrary|remote)\s+(code|command)\s+execution|execut\w*\s+(of\s+)?(arbitrary|remote)\s+(code|command)",
    re.IGNORECASE,
)
FORMATS = ("json", "oval", "sigma")


def _text(glsa, path: str) -> str:
    node = glsa.find(path)
    return "" if node is None else " ".join(" ".join(node.itertext()).split())


def load_advisories(data_dir: str) -> list:
    advisories = []
    for name in sorted(os.listdir(data_dir)):
        if not (name.startswith("glsa-") and name.endswith(".xml")):
            continue
        try:
            glsa = ET.parse(os.path.join(data_dir, name)).getroot()
        except ET.XMLSyntaxError as e:
            print(f"[!] Skipping malformed XML {name}: {e}")
            continue
        summary = " ".join(_text(glsa, p) for p in ("synopsis", "description", "impact"))
        uris = " ".join(u.text or "" for u in glsa.findall(".//uri"))
        packages = [
            {
                "name": p.get("name"),
                "arch": p.get("arch", "*"),
                **{
                    kind: [
                        {"range": n.get("range"), "version": (n.text or "").strip(), "slot": n.get("slot")}
                        for n in p.findall(f"./{kind}")
                    ]
                    for kind in ("vulnerable", "unaffected")
                },
            }
            for p in glsa.findall("./affected/package")
        ]
        advisories.append({
            "id": glsa.get("id"),
            "title": _text(glsa, "title"),
            "synopsis": _text(glsa, "synopsis"),
            "announced": _text(glsa, "announced"),
            "access": _text(glsa, "access"),
            # read from the advisory's wording, so a triage hint rather than a verdict
            "rce": bool(CODE_EXECUTION.search(summary)) and _text(glsa, "access") != "local",
            "cves": sorted(set(re.findall(r"CVE-\d{4}-\d+", uris))),
            "kev_cves": [],
            "packages": packages,
            "url": f"https://security.gentoo.org/glsa/{glsa.get('id')}",
        })
    return advisories


def refresh(data_dir: str, source: str) -> None:
    """Syncs, but carries on with already downloaded advisories if every source fails."""
    try:
        sync_glsa(data_dir, source)
        return
    except Exception as e:  # git and HTTP errors share no base class
        if not os.path.isdir(data_dir) or not load_advisories(data_dir):
            raise SystemExit(f"download failed and {data_dir} has no advisories: {e}")
        print(f"[!] Download failed, using the advisories already in {data_dir}: {e}")
    try:
        have = {a["id"] for a in load_advisories(data_dir)}
        for entry in feed_entries():
            match = re.search(r"\d{6}-\d+", entry.get("link", ""))
            if match and match[0] not in have:
                print(f"[!] NOT INCLUDED, newer than local data: {entry.get('title')} {entry.link}")
    except Exception as e:
        print(f"[!] RSS feed also unavailable, cannot tell what is missing: {e}")


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("-f", "--format", nargs="+", choices=FORMATS + ("all",), default=["all"])
    parser.add_argument("-d", "--outdir", default=".")
    parser.add_argument("--glsa-dir", default=DEFAULT_DATA_DIR)
    parser.add_argument("--source", choices=("snapshot", "git"), default="snapshot")
    parser.add_argument("--no-sync", action="store_true", help="Use the files already in --glsa-dir")
    parser.add_argument("--offline", action="store_true", help="No network at all")
    parser.add_argument("--kev", action="store_true", help="Only actively exploited (CISA KEV)")
    parser.add_argument("--rce", action="store_true", help="Only code execution advisories")
    parser.add_argument("--since", metavar="YYYY-MM-DD", help="Only announced on or after")
    parser.add_argument("--nvd", action="store_true", help="Add CVSS from NVD (hours on a cold cache)")
    parser.add_argument("--list-mirrors", action="store_true", help="Show the mirrors to be tried, then exit")
    args = parser.parse_args(argv)
    if args.kev and args.offline:
        parser.error("--kev needs the CISA catalogue, so it cannot be used with --offline")
    if args.list_mirrors:
        print("\n".join(mirror_bases()))
        return
    formats = FORMATS if "all" in args.format else args.format

    if not (args.no_sync or args.offline):
        refresh(args.glsa_dir, args.source)
    advisories = load_advisories(args.glsa_dir)

    kev = set() if args.offline else fetch_kev()
    if args.kev and not kev:
        raise SystemExit("CISA KEV is unavailable; refusing to write an empty 'actively exploited' list")
    for a in advisories:
        a["kev_cves"] = sorted(kev.intersection(a["cves"]))
    selected = [
        a for a in advisories
        if (not args.kev or a["kev_cves"])
        and (not args.rce or a["rce"])
        and (not args.since or a["announced"] >= args.since)
    ]

    os.makedirs(args.outdir, exist_ok=True)
    if "json" in formats:
        with open(os.path.join(args.outdir, "glsa.json"), "w", encoding="utf-8") as f:
            json.dump({
                "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "kev_checked": bool(kev),
                "advisories": selected,
            }, f, indent=2)
    if "oval" in formats:
        generate_oval(
            args.glsa_dir, os.path.join(args.outdir, "glsa-oval.xml"), offline=args.offline,
            cache_path=os.path.join(args.outdir, "cve_cache.json"),
            only={a["id"] for a in selected}, nvd=args.nvd, kev=kev,
        )
    if "sigma" in formats:
        with open(os.path.join(args.outdir, "glsa-sigma.yml"), "w", encoding="utf-8") as f:
            f.write(sigma_rules(selected))
    print(f"[+] Exported {len(selected)} of {len(advisories)} advisories ({', '.join(formats)}) to {args.outdir}")


if __name__ == "__main__":
    main()
