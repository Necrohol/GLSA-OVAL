import os
import re
import json
import time
import hashlib
import lxml.etree as ET
from git import Repo
from datetime import datetime, timezone
import nvdlib

# --- CONFIGURATION ---
CODEBERG_URL = "https://codeberg.org/gentoo/glsa-content.git"
LOCAL_DATA = "./glsa-storage"
CACHE_FILE = "./nvd_cache.json"
NVD_API_KEY = os.getenv("NVD_API_KEY")
SLEEP_TIME = 0.65 if NVD_API_KEY else 6.1

OVAL_NS = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
OVAL_COMMON_NS = "http://mitre.org"
IND_NS = "http://mitre.org"
XSI_NS = "http://w3.org"

NSMAP = {
    None: OVAL_NS,
    "oval": OVAL_COMMON_NS,
    "ind-def": IND_NS,
    "xsi": XSI_NS,
}


def load_cache():
    if os.path.exists(CACHE_FILE):
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_cache(cache):
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2)


def sync_glsa():
    """Syncs Gentoo GLSA XMLs from the Codeberg mirror."""
    if not os.path.exists(LOCAL_DATA):
        print("[*] Cloning GLSA content from Codeberg...")
        Repo.clone_from(CODEBERG_URL, LOCAL_DATA)
    else:
        print("[*] Pulling latest GLSA updates...")
        repo = Repo(LOCAL_DATA)
        repo.remotes.origin.pull()
    print("[+] Sync complete.")


def get_nvd_scores(cve_id, cache, enrich=True):
    """Enriches GLSA with CVSS scores from NVD using a local cache."""
    if cve_id in cache:
        return cache[cve_id]["v3"], cache[cve_id]["v2"]
    if not enrich:
        return 0.0, 0.0

    try:
        r = nvdlib.searchCVE(cveId=cve_id, key=NVD_API_KEY)
        if r:
            cve = r[0]
            v3 = float(getattr(cve, "v31score", getattr(cve, "v30score", 0.0)) or 0.0)
            v2 = float(getattr(cve, "v2score", 0.0) or 0.0)
            cache[cve_id] = {"v3": v3, "v2": v2}
            time.sleep(SLEEP_TIME)
            return v3, v2
    except Exception as e:
        print(f"  [!] NVD Lookup failed for {cve_id}: {e}")
    return 0.0, 0.0


def build_pkg_check(atom, unaffected_versions, vulnerable_versions, tests_el, objects_el, states_el, registry):
    """
    Creates OVAL independent textfilecontent54_test/object/state checking
    /var/db/pkg/<category>/<pkg>-<ver>/PF for vulnerable versions.
    """
    category, pkg_name = atom.split("/", 1)
    key = hashlib.sha1(f"{atom}:{unaffected_versions}:{vulnerable_versions}".encode()).hexdigest()[:12]
    test_id = f"oval:org.gentoo.glsa:tst:{key}"

    if test_id in registry:
        return test_id
    registry.add(test_id)

    obj_id = f"oval:org.gentoo.glsa:obj:{key}"
    ste_id = f"oval:org.gentoo.glsa:ste:{key}"

    # 1. Test: At least one installed slot matches vulnerable state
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

    # 2. Object: Read /var/db/pkg/<category>/<pkg>-<version>/PF
    obj = ET.SubElement(objects_el, f"{{{IND_NS}}}textfilecontent54_object", id=obj_id, version="1")
    ET.SubElement(obj, f"{{{IND_NS}}}path", operation="pattern match").text = (
        f"^/var/db/pkg/{re.escape(category)}/{re.escape(pkg_name)}-[0-9].*$"
    )
    ET.SubElement(obj, f"{{{IND_NS}}}filename").text = "PF"
    ET.SubElement(obj, f"{{{IND_NS}}}pattern", operation="pattern match").text = (
        f"^{re.escape(pkg_name)}-(.+)$"
    )
    ET.SubElement(obj, f"{{{IND_NS}}}instance", datatype="int").text = "1"

    # 3. State: Exclude fixed versions (or match vulnerable versions)
    ste = ET.SubElement(states_el, f"{{{IND_NS}}}textfilecontent54_state", id=ste_id, version="1")
    if unaffected_versions:
        # Negative lookahead matching anything NOT starting with an unaffected version
        escaped_fixed = "|".join(re.escape(v) for v in unaffected_versions)
        regex = f"^(?!({escaped_fixed})($|-r)).+$"
    else:
        regex = ".*"
    ET.SubElement(ste, f"{{{IND_NS}}}subexpression", operation="pattern match").text = regex

    return test_id


def generate_oval(enrich_nvd=True):
    """Builds a SCAP-compliant OVAL 5.11.1 XML feed for Gentoo GLSAs."""
    now_utc = datetime.now(timezone.utc)
    output_file = f"gentoo-{now_utc.strftime('%Y%m%d-%H%M')}-oval.xml"
    cache = load_cache()

    root = ET.Element("oval_definitions", nsmap=NSMAP)

    # 1. Mandatory OVAL <generator> block
    gen = ET.SubElement(root, "generator")
    ET.SubElement(gen, f"{{{OVAL_COMMON_NS}}}product_name").text = "GLSA-OVAL"
    ET.SubElement(gen, f"{{{OVAL_COMMON_NS}}}product_version").text = "0.2.0"
    ET.SubElement(gen, f"{{{OVAL_COMMON_NS}}}schema_version").text = "5.11.1"
    ET.SubElement(gen, f"{{{OVAL_COMMON_NS}}}timestamp").text = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    definitions = ET.SubElement(root, "definitions")
    tests = ET.SubElement(root, "tests")
    objects = ET.SubElement(root, "objects")
    states = ET.SubElement(root, "states")
    registry = set()

    glsa_files = sorted(
        f for f in os.listdir(LOCAL_DATA) if f.endswith(".xml") and f.startswith("glsa-")
    )
    print(f"[*] Processing {len(glsa_files)} GLSA files into {output_file}...")

    for filename in glsa_files:
        try:
            tree = ET.parse(os.path.join(LOCAL_DATA, filename))
            glsa = tree.getroot()
            glsa_id = glsa.get("id")
            if not glsa_id:
                continue

            affected_pkgs = glsa.findall("./affected/package")
            if not affected_pkgs:
                continue

            # Extract CVE IDs across old MITRE and modern NVD/CVE.org URIs
            cves = sorted({
                match.group(0)
                for uri in glsa.findall(".//uri")
                if uri.text and (match := re.search(r"CVE-\d{4}-\d+", uri.text))
            })

            max_v3 = 0.0
            for cve in cves:
                v3, _ = get_nvd_scores(cve, cache, enrich=enrich_nvd)
                max_v3 = max(max_v3, v3)

            title_text = (glsa.findtext("title") or "").strip()
            synopsis_text = (glsa.findtext("synopsis") or title_text).strip()

            defn = ET.SubElement(
                definitions,
                "definition",
                id=f"oval:org.gentoo.glsa:def:{glsa_id.replace('-', '')}",
                version="1",
                **{"class": "vulnerability"},
            )

            # Strict OVAL XSD Metadata Order: title -> affected -> reference -> description
            metadata = ET.SubElement(defn, "metadata")
            ET.SubElement(metadata, "title").text = f"[{max_v3:.1f}] GLSA-{glsa_id}: {title_text}"

            affected_el = ET.SubElement(metadata, "affected", family="unix")
            ET.SubElement(affected_el, "platform").text = "Gentoo Linux"

            ET.SubElement(
                metadata,
                "reference",
                source="GLSA",
                ref_id=f"GLSA-{glsa_id}",
                ref_url=f"https://gentoo.org{glsa_id}",
            )
            for cve in cves:
                ET.SubElement(
                    metadata,
                    "reference",
                    source="CVE",
                    ref_id=cve,
                    ref_url=f"https://nist.gov{cve}",
                )

            ET.SubElement(metadata, "description").text = f"{synopsis_text} (Max CVSS v3: {max_v3:.1f})"

            # Criteria block linking definition to package checks
            criteria = ET.SubElement(defn, "criteria", operator="OR")
            for pkg in affected_pkgs:
                atom = pkg.get("name")
                if not atom or "/" not in atom:
                    continue
                unaffected = [u.text.strip() for u in pkg.findall("unaffected") if u.text]
                vulnerable = [v.text.strip() for v in pkg.findall("vulnerable") if v.text]
                test_id = build_pkg_check(atom, unaffected, vulnerable, tests, objects, states, registry)
                ET.SubElement(criteria, "criterion", comment=f"Vulnerable {atom}", test_ref=test_id)

        except Exception as e:
            print(f"  [!] Error parsing {filename}: {e}")

    save_cache(cache)

    with open(output_file, "wb") as f:
        f.write(ET.tostring(root, pretty_print=True, xml_declaration=True, encoding="UTF-8"))

    print(f"\n[SUCCESS] OVAL feed created: {output_file}")
    return output_file
