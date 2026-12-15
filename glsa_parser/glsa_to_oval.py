"""Main entry point: Syncs Gentoo GLSAs, enriches CVEs, and emits SCAP OVAL 5.11.1 XML."""

import argparse
import hashlib
import os
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple
import lxml.etree as ET

from . import __version__
from .enrichment import CVEEnricher
from .snapshot import is_current, sync_snapshot

GLSA_REPO_URL = "https://anongit.gentoo.org/git/data/glsa.git"
DEFAULT_DATA_DIR = "./glsa-storage"

OVAL_NS = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
OVAL_COMMON_NS = "http://oval.mitre.org/XMLSchema/oval-common-5"
IND_NS = "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
UNIX_NS = "http://oval.mitre.org/XMLSchema/oval-definitions-5#unix"

NSMAP = {
    None: OVAL_NS,
    "oval": OVAL_COMMON_NS,
    "ind-def": IND_NS,
    "unix-def": UNIX_NS,
    "xsi": XSI_NS,
}


def sync_glsa(data_dir: str = DEFAULT_DATA_DIR, source: str = "git") -> None:
    """Syncs Gentoo GLSA XMLs from the official git repository or a snapshot tarball."""
    if source == "snapshot":
        if is_current(data_dir):
            print("[+] No new advisories in the RSS feed; skipping download.")
            return
        print(f"[*] Downloading Gentoo snapshot into {data_dir}...")
        print(f"[+] Sync complete: {sync_snapshot(data_dir)} advisories.")
        return
    if source != "git":
        raise ValueError(f"unknown source: {source}")
    from git import Repo  # needs a git binary, so only imported for this source

    if not os.path.exists(data_dir):
        print(f"[*] Cloning GLSA content from git.gentoo.org into {data_dir}...")
        Repo.clone_from(GLSA_REPO_URL, data_dir)
    else:
        print(f"[*] Pulling latest GLSA updates in {data_dir}...")
        repo = Repo(data_dir)
        repo.remotes.origin.pull()
    print("[+] Sync complete.")


def _posix_version_lt_ere(version_str: str) -> str:
    """
    Converts a Gentoo fixed version (e.g. '1.2.11-r2' or '3.0.11') into a POSIX ERE
    matching earlier versions in the same major/minor series without PCRE lookaheads.
    """
    base_ver = version_str.split("-r")[0]
    rev_match = re.search(r"-r(\d+)$", version_str)
    rev_num = int(rev_match.group(1)) if rev_match else 0

    parts = base_ver.split(".")
    alternatives: List[str] = []

    # 1. If fixed in a revision (e.g., 1.2.3-r2), unrevised 1.2.3 and -r0..-r1 are vulnerable
    if rev_num > 0:
        escaped_base = re.escape(base_ver)
        rev_range = "|".join(str(r) for r in range(rev_num))
        alternatives.append(f"{escaped_base}(-r({rev_range}))?")

    # 2. Pre-releases of the exact fixed version (_alpha, _beta, _pre, _rc) are vulnerable
    alternatives.append(f"{re.escape(base_ver)}_(alpha|beta|pre|rc)[0-9]*")

    # 3. Numeric components strictly lower than the target version
    for idx, part in enumerate(parts):
        num_match = re.match(r"^(\d+)([a-z]?)$", part)
        if not num_match:
            continue
        val = int(num_match.group(1))
        suffix = num_match.group(2)
        prefix = ".".join(re.escape(p) for p in parts[:idx])
        prefix_dot = f"{prefix}\\." if prefix else ""

        if val > 0:
            if val <= 10:
                lower_nums = "|".join(str(n) for n in range(val))
                alternatives.append(f"{prefix_dot}({lower_nums})(\\..*|-r.*|_.*)?")
            else:
                # Match fewer digits or lower leading digits for multi-digit version segments
                digits = len(str(val))
                if digits > 1:
                    alternatives.append(f"{prefix_dot}[0-9]{{1,{digits - 1}}}(\\..*|-r.*|_.*)?")
                lead = int(str(val)[0])
                if lead > 1:
                    alternatives.append(f"{prefix_dot}[1-{lead - 1}][0-9]{{{digits - 1}}}(\\..*|-r.*|_.*)?")
                alternatives.append(f"{prefix_dot}{val // 10}[0-{val % 10 - 1}](\\..*|-r.*|_.*)?") if val % 10 > 0 else None

        if suffix and suffix > "a":
            alternatives.append(f"{prefix_dot}{val}[a-{chr(ord(suffix) - 1)}](-r.*|_.*)?")

    cleaned = [a for a in alternatives if a]
    return f"^({'|'.join(cleaned)})$" if cleaned else "^.*$"


def add_gentoo_inventory_definition(
    definitions_el: ET._Element,
    tests_el: ET._Element,
    objects_el: ET._Element,
) -> str:
    """Adds a SCAP Inventory Definition verifying the host is Gentoo Linux."""
    def_id = "oval:org.gentoo.glsa:def:1"
    tst_id = "oval:org.gentoo.glsa:tst:1"
    obj_id = "oval:org.gentoo.glsa:obj:1"

    defn = ET.SubElement(
        definitions_el,
        "definition",
        id=def_id,
        version="1",
        **{"class": "inventory"},
    )
    meta = ET.SubElement(defn, "metadata")
    ET.SubElement(meta, "title").text = "Gentoo Linux is installed"
    affected = ET.SubElement(meta, "affected", family="unix")
    ET.SubElement(affected, "platform").text = "Gentoo Linux"
    ET.SubElement(meta, "description").text = "Checks for the presence of /etc/gentoo-release."

    crit = ET.SubElement(defn, "criteria")
    ET.SubElement(crit, "criterion", comment="Check /etc/gentoo-release exists", test_ref=tst_id)

    tst = ET.SubElement(
        tests_el,
        f"{{{UNIX_NS}}}file_test",
        id=tst_id,
        version="1",
        check="all",
        check_existence="at_least_one_exists",
        comment="Check /etc/gentoo-release",
    )
    ET.SubElement(tst, f"{{{UNIX_NS}}}object", object_ref=obj_id)

    obj = ET.SubElement(objects_el, f"{{{UNIX_NS}}}file_object", id=obj_id, version="1")
    ET.SubElement(obj, f"{{{UNIX_NS}}}filepath").text = "/etc/gentoo-release"

    return def_id


def build_pkg_check(
    atom: str,
    unaffected_versions: List[Tuple[str, str]],
    vulnerable_versions: List[Tuple[str, str]],
    tests_el: ET._Element,
    objects_el: ET._Element,
    states_el: ET._Element,
    registry: Set[str],
) -> str:
    """Builds OVAL independent textfilecontent54_test/object/state checking /var/db/pkg."""
    category, pkg_name = atom.split("/", 1)
    sig = f"{atom}:{unaffected_versions}:{vulnerable_versions}"
    # OVAL IDs must end in a positive integer
    key = int(hashlib.sha1(sig.encode("utf-8")).hexdigest()[:12], 16)
    test_id = f"oval:org.gentoo.glsa:tst:{key}"

    if test_id in registry:
        return test_id
    registry.add(test_id)

    obj_id = f"oval:org.gentoo.glsa:obj:{key}"
    ste_id = f"oval:org.gentoo.glsa:ste:{key}"

    tst = ET.SubElement(
        tests_el,
        f"{{{IND_NS}}}textfilecontent54_test",
        id=test_id,
        version="1",
        check="at least one",
        check_existence="at_least_one_exists",
        comment=f"Check if {atom} is installed in a vulnerable version",
    )
    ET.SubElement(tst, f"{{{IND_NS}}}object", object_ref=obj_id)
    ET.SubElement(tst, f"{{{IND_NS}}}state", state_ref=ste_id)

    obj = ET.SubElement(objects_el, f"{{{IND_NS}}}textfilecontent54_object", id=obj_id, version="1")
    ET.SubElement(obj, f"{{{IND_NS}}}path", operation="pattern match").text = (
        f"^/var/db/pkg/{re.escape(category)}/{re.escape(pkg_name)}-[0-9].*$"
    )
    ET.SubElement(obj, f"{{{IND_NS}}}filename").text = "PF"
    ET.SubElement(obj, f"{{{IND_NS}}}pattern", operation="pattern match").text = (
        f"^{re.escape(pkg_name)}-(.+)$"
    )
    ET.SubElement(obj, f"{{{IND_NS}}}instance", datatype="int").text = "1"

    ste = ET.SubElement(states_el, f"{{{IND_NS}}}textfilecontent54_state", id=ste_id, version="1")

    # Build POSIX ERE from unaffected >=/rge bounds or explicit vulnerable bounds
    ere_branches: List[str] = []
    for rng, ver in unaffected_versions:
        if rng in ("ge", "rge", "gt"):
            ere_branches.append(_posix_version_lt_ere(ver))
    for rng, ver in vulnerable_versions:
        if rng == "eq":
            ere_branches.append(f"^{re.escape(ver)}$")
        elif rng in ("lt", "le"):
            ere_branches.append(_posix_version_lt_ere(ver))

    final_regex = "|".join(dict.fromkeys(ere_branches)) if ere_branches else "^.*$"
    ET.SubElement(ste, f"{{{IND_NS}}}subexpression", operation="pattern match").text = final_regex

    return test_id


def generate_oval(
    data_dir: str = DEFAULT_DATA_DIR,
    output_file: Optional[str] = None,
    offline: bool = False,
    cache_path: str = "./cve_cache.json",
    only: Optional[Set[str]] = None,
    nvd: bool = True,
    kev: Optional[Set[str]] = None,
) -> str:
    """Builds a SCAP-compliant OVAL 5.11.1 XML feed for Gentoo GLSAs."""
    now_utc = datetime.now(timezone.utc)
    if not output_file:
        output_file = f"gentoo-{now_utc.strftime('%Y%m%d-%H%M')}-oval.xml"

    glsa_files = sorted(
        f for f in os.listdir(data_dir) if f.endswith(".xml") and f.startswith("glsa-")
    )

    parsed_glsas: List[ET._Element] = []
    all_cves: List[str] = []

    for filename in glsa_files:
        try:
            tree = ET.parse(os.path.join(data_dir, filename))
            glsa = tree.getroot()
            if only is not None and glsa.get("id") not in only:
                continue
            parsed_glsas.append(glsa)
            for uri in glsa.findall(".//uri"):
                if uri.text and (match := re.search(r"CVE-\d{4}-\d+", uri.text)):
                    all_cves.append(match.group(0))
        except Exception as e:
            print(f"  [!] Skipping malformed XML {filename}: {e}")

    enricher = CVEEnricher(cache_path=cache_path, enabled=not offline, nvd=nvd, kev=kev)
    enricher.prefetch_feeds(all_cves)

    root = ET.Element("oval_definitions", nsmap=NSMAP)

    # Mandatory OVAL <generator>
    gen = ET.SubElement(root, "generator")
    ET.SubElement(gen, f"{{{OVAL_COMMON_NS}}}product_name").text = "GLSA-OVAL"
    ET.SubElement(gen, f"{{{OVAL_COMMON_NS}}}product_version").text = __version__
    ET.SubElement(gen, f"{{{OVAL_COMMON_NS}}}schema_version").text = "5.11.1"
    ET.SubElement(gen, f"{{{OVAL_COMMON_NS}}}timestamp").text = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    definitions = ET.SubElement(root, "definitions")
    tests = ET.SubElement(root, "tests")
    objects = ET.SubElement(root, "objects")
    states = ET.SubElement(root, "states")
    registry: Set[str] = set()

    inventory_def_id = add_gentoo_inventory_definition(definitions, tests, objects)

    print(f"[*] Generating OVAL 5.11.1 definitions for {len(parsed_glsas)} GLSAs...")
    for glsa in parsed_glsas:
        glsa_id = glsa.get("id")
        if not glsa_id:
            continue

        affected_pkgs = glsa.findall("./affected/package")
        if not affected_pkgs:
            continue

        cves = sorted({
            match.group(0)
            for uri in glsa.findall(".//uri")
            if uri.text and (match := re.search(r"CVE-\d{4}-\d+", uri.text))
        })

        max_v3 = 0.0
        max_epss = 0.0
        in_kev = False
        for cve in cves:
            intel = enricher.get_cve_intel(cve)
            max_v3 = max(max_v3, float(intel["v3"]))
            max_epss = max(max_epss, float(intel["epss"]))
            in_kev = in_kev or bool(intel["kev"])

        enricher.save_cache()

        title_el = glsa.find("./title")
        title = title_el.text.strip() if title_el is not None and title_el.text else f"GLSA {glsa_id}"
        if max_v3 > 0:
            title = f"[CVSS {max_v3:.1f}] {title}"

        def_key = glsa_id.replace("-", "")
        def_id = f"oval:org.gentoo.glsa:def:{def_key}"

        defn = ET.SubElement(
            definitions,
            "definition",
            id=def_id,
            version="1",
            **{"class": "vulnerability"},
        )
        metadata = ET.SubElement(defn, "metadata")
        ET.SubElement(metadata, "title").text = title
        affected_el = ET.SubElement(metadata, "affected", family="unix")
        ET.SubElement(affected_el, "platform").text = "Gentoo Linux"

        description = glsa.find("./description")
        if description is not None:
            for block in description.iter("p", "li", "ul", "ol", "code"):
                block.tail = " " + (block.tail or "")
        description_text = (
            " ".join("".join(description.itertext()).split())
            if description is not None
            else f"Gentoo Linux Security Advisory {glsa_id}"
        )
        ET.SubElement(metadata, "description").text = description_text

        for cve in cves:
            ET.SubElement(
                metadata,
                "reference",
                source="CVE",
                ref_id=cve,
                ref_url=f"https://nvd.nist.gov/vuln/detail/{cve}",
            )

        if in_kev:
            ET.SubElement(metadata, "tags").text = "CISA KEV"
        if max_epss > 0:
            ET.SubElement(metadata, "EPSS").text = f"{max_epss:.4f}"

        # any one vulnerable package is enough (the OVAL default is AND)
        criteria = ET.SubElement(defn, "criteria", operator="OR")
        for package in affected_pkgs:
            atom = package.get("name")
            if not atom:
                continue

            vulnerable = [
                (node.get("range", ""), (node.text or "").strip())
                for node in package.findall("./vulnerable")
                if (node.text or "").strip()
            ]
            unaffected = [
                (node.get("range", ""), (node.text or "").strip())
                for node in package.findall("./unaffected")
                if (node.text or "").strip()
            ]

            test_id = build_pkg_check(atom, unaffected, vulnerable, tests, objects, states, registry)
            ET.SubElement(
                criteria,
                "criterion",
                comment=f"Check if {atom} is vulnerable",
                test_ref=test_id,
            )

    enricher.save_cache()

    tree = ET.ElementTree(root)
    tree.write(output_file, encoding="UTF-8", xml_declaration=True, pretty_print=True)
    print(f"[+] OVAL XML written to {output_file}")
    return output_file


def main() -> None:
    """Command-line entry point for GLSA-OVAL."""
    parser = argparse.ArgumentParser(
        description="Convert Gentoo GLSA XML advisories into SCAP OVAL 5.11.1."
    )
    parser.add_argument(
        "--glsa-dir",
        default=DEFAULT_DATA_DIR,
        help="Directory containing GLSA XML files.",
    )
    parser.add_argument(
        "--no-sync",
        action="store_true",
        help="Skip downloading advisories.",
    )
    parser.add_argument(
        "--source",
        choices=("git", "snapshot"),
        default="git",
        help="Where to sync from; 'snapshot' needs no git.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Disable external NVD, EPSS, and CISA KEV network enrichment.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output OVAL XML path.",
    )
    parser.add_argument(
        "--cache",
        default="./cve_cache.json",
        help="Path to local NVD score JSON cache.",
    )
    args = parser.parse_args()

    if not args.no_sync and not args.offline:
        sync_glsa(args.glsa_dir, args.source)
    generate_oval(
        data_dir=args.glsa_dir,
        output_file=args.output,
        offline=args.offline,
        cache_path=args.cache,
    )


if __name__ == "__main__":
    main()
