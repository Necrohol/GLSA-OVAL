"""Turn `oscap oval eval --results` output into SIEM events and DefectDojo findings.

Emits one record per matched advisory: an event that happened on this host, which
log-based tools (Wazuh, Sigma backends) can match, unlike the OVAL definitions.
"""

import argparse
import json
import re
import socket

import lxml.etree as ET

PREFIX = "oval:org.gentoo.glsa:def:"


def _local(element):
    return ET.QName(element).localname


def _all(root, name):
    return root.xpath(f".//*[local-name()='{name}']")


def parse_results(path: str) -> list:
    """Returns one dict per advisory that evaluated true."""
    root = ET.parse(path).getroot()
    definitions = {d.get("id"): d for d in _all(root, "definition") if d.get("class")}
    systems = _all(root, "system")
    if not systems:
        raise ValueError(f"{path} is not an OVAL results file")
    system = systems[0]

    # collected item id -> installed "name-version" (the PF file content)
    items = {}
    for item in _all(system, "textfilecontent_item"):
        text = [c.text for c in item if _local(c) == "text"]
        if text and text[0]:
            items[item.get("id")] = text[0].strip()
    # test id -> items, for tests that evaluated true
    tests = {
        t.get("test_id"): [items[i.get("item_id")] for i in _all(t, "tested_item") if i.get("item_id") in items]
        for t in _all(system, "test")
        if t.get("result") == "true"
    }

    records = []
    for result in _all(system, "definition"):
        def_id = result.get("definition_id", "")
        number = def_id[len(PREFIX):]
        if result.get("result") != "true" or not def_id.startswith(PREFIX) or len(number) < 7:
            continue  # short ids are the "is Gentoo" inventory check
        definition = definitions[def_id]
        title = next((e.text for e in _all(definition, "title")), "") or ""
        score = re.match(r"\[CVSS ([\d.]+)\] ", title)
        cvss = float(score[1]) if score else None
        installed = sorted(
            {p for c in _all(result, "criterion") for p in tests.get(c.get("test_ref"), [])}
        )
        records.append({
            "integration": "glsa-oval",
            "host": socket.gethostname(),
            "glsa_id": f"{number[:6]}-{number[6:]}",
            "title": title,
            "cvss": cvss,
            "kev": any((t.text or "") == "CISA KEV" for t in _all(definition, "tags")),
            "cves": sorted(r.get("ref_id") for r in _all(definition, "reference") if r.get("source") == "CVE"),
            "installed": installed,
            "url": f"https://security.gentoo.org/glsa/{number[:6]}-{number[6:]}",
        })
    return records


def severity(record: dict) -> str:
    cvss = record["cvss"]
    if record["kev"] or (cvss or 0) >= 9.0:
        return "Critical"
    if cvss is None:
        return "Medium"  # no score, for example from an --offline feed
    return "High" if cvss >= 7.0 else "Medium" if cvss >= 4.0 else "Low"


def defectdojo(records: list) -> dict:
    """DefectDojo "Generic Findings Import" document."""
    return {"findings": [
        {
            "title": f"GLSA {r['glsa_id']}: {r['title']}",
            "severity": severity(r),
            "description": f"Host: {r['host']}\nInstalled: {', '.join(r['installed'])}\n{r['url']}",
            "vulnerability_ids": r["cves"],
            "unique_id_from_tool": f"{r['host']}:{r['glsa_id']}",
        }
        for r in records
    ]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("results", help="OVAL results XML from oscap")
    parser.add_argument("--jsonl", default="glsa-events.json", help="SIEM events, appended")
    parser.add_argument("--defectdojo", help="Also write a DefectDojo generic findings file")
    args = parser.parse_args()

    records = parse_results(args.results)
    with open(args.jsonl, "a", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps({**r, "severity": severity(r)}) + "\n")
    if args.defectdojo:
        with open(args.defectdojo, "w", encoding="utf-8") as f:
            json.dump(defectdojo(records), f, indent=2)
    print(f"[+] {len(records)} matched advisories")


if __name__ == "__main__":
    main()
