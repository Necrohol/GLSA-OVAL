"""Sigma rules for selected advisories.

Sigma matches log events, so these match events that report a vulnerability: the
JSON lines from glsa_parser.events, or any log naming one of the CVE IDs.
"""

import json
import uuid

MAX_KEYWORDS = 1000  # larger lists are too slow for most SIEM backends


def _rule(name: str, level: str, description: str, detection: list, falsepositive: str) -> str:
    return "\n".join([
        f"title: {json.dumps(name)}",
        f"id: {uuid.uuid5(uuid.NAMESPACE_URL, 'glsa-oval:' + name)}",
        "status: experimental",
        f"description: {json.dumps(description)}",
        "references:",
        "    - https://security.gentoo.org/glsa",
        "logsource:",
        "    product: linux",
        "detection:",
        *detection,
        "falsepositives:",
        f"    - {json.dumps(falsepositive)}",
        f"level: {level}",
        "",
    ])


def _items(values: list, indent: int) -> list:
    return [" " * indent + f"- {json.dumps(v)}" for v in values]


def sigma_rules(advisories: list) -> str:
    """Builds a multi-document Sigma file, most urgent rules first."""
    groups = [
        ("actively exploited", "critical", [a for a in advisories if a["kev_cves"]]),
        ("code execution", "high", [a for a in advisories if a["rce"] and not a["kev_cves"]]),
        ("other", "medium", [a for a in advisories if not a["rce"] and not a["kev_cves"]]),
    ]
    rules = []
    for label, level, members in groups:
        if not members:
            continue
        rules.append(_rule(
            f"Gentoo GLSA scan match ({label})", level,
            "A scanned Gentoo host matched one of these advisories.",
            ["    selection:", "        integration: glsa-oval", "        glsa_id:",
             *_items(sorted(a["id"] for a in members), 12), "    condition: selection"],
            "Version matching limitations listed in TEST_PLAN.md",
        ))
        cves = sorted({c for a in members for c in (a["kev_cves"] or a["cves"])})
        if cves and len(cves) <= MAX_KEYWORDS:
            rules.append(_rule(
                f"CVE reported in logs ({label})", level,
                "Any scanner or vulnerability log, from any platform, naming one of these CVEs.",
                ["    keywords:", *_items(cves, 8), "    condition: keywords"],
                "A CVE ID that is a prefix of a longer one, or a mention in unrelated text",
            ))
    return "---\n".join(rules)
