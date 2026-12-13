import re, uuid, urllib.request
import lxml.etree as ET
from .enrichment import CVEEnricher

RSS_URL = "https://security.gentoo.org/glsa/feed.rss"

def generate_sigma(glsa_elements, enricher, min_cvss=7.0, out_path="gentoo-glsa-sigma.yml"):
    rules = []
    for glsa in glsa_elements:
        cves = sorted({m.group(0) for u in glsa.findall(".//uri") if u.text and (m := re.search(r"CVE-\d{4}-\d+", u.text))})
        intel = [enricher.get_cve_intel(c) for c in cves]
        top_cvss = max([float(i["v3"]) for i in intel] or [0.0])
        is_kev = any(i["kev"] for i in intel)
        if cves and top_cvss < min_cvss and not is_kev:
            continue

        glsa_id = glsa.get("id", "unknown")
        pkgs = [p.get("name") for p in glsa.findall("./affected/package") if p.get("name")]
        if not pkgs:
            continue

        level = "critical" if (is_kev or top_cvss >= 9.0) else "high"
        rule_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"gentoo-glsa-{glsa_id}"))
        regex_list = "\n".join(f"            - '^/var/db/pkg/{re.escape(p)}-[0-9].*/PF$'" for p in pkgs)
        refs = "\n".join(f"    - https://nist.gov{c}" for c in cves) or f"    - https://security.gentoo.org/glsa/{glsa_id}"

        rules.append(f"""---
title: Vulnerable Gentoo Package Activity - GLSA {glsa_id}
id: {rule_uuid}
status: experimental
description: Detects Portage database activity or presence of vulnerable packages ({', '.join(pkgs)}).
references:
{refs}
logsource:
    category: file_event
    product: linux
detection:
    selection:
        TargetFilename|re:
{regex_list}
    condition: selection
level: {level}
tags:
    - attack.execution
    - cve.{'kev' if is_kev else 'high_severity'}
""")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(rules))
    return out_path
