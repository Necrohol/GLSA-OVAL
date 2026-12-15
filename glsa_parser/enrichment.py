"""Threat intelligence enrichment helper (NVD CVSS, FIRST.org EPSS, CISA KEV)."""

import json
import os
import time
from typing import Dict, List, Optional, Set
import requests
import nvdlib

KEV_FEED_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]
EPSS_API_URL = "https://api.first.org/data/v1/epss"


def fetch_kev() -> Set[str]:
    """CVE IDs in CISA's Known Exploited Vulnerabilities catalogue; empty if unreachable."""
    for url in KEV_FEED_URLS:
        try:
            resp = requests.get(url, timeout=15)
            resp.raise_for_status()
            cves = {v["cveID"] for v in resp.json()["vulnerabilities"]}
            if not cves:
                raise ValueError("empty catalogue")
            return cves
        except (requests.RequestException, ValueError, KeyError, TypeError) as e:
            print(f"[!] CISA KEV fetch failed from {url}: {e}")
    return set()


class CVEEnricher:
    """Enriches CVE IDs with NVD CVSS scores, FIRST.org EPSS probabilities, and CISA KEV status."""

    def __init__(
        self,
        cache_path: str = "./cve_cache.json",
        nvd_api_key: Optional[str] = None,
        enabled: bool = True,
        nvd: bool = True,
        kev: Optional[Set[str]] = None,
    ) -> None:
        self.kev = kev
        self.nvd = nvd
        self.cache_path = cache_path
        self.nvd_api_key = nvd_api_key or os.getenv("NVD_API_KEY")
        self.sleep_time = 0.65 if self.nvd_api_key else 6.1
        self.enabled = enabled
        self.cache: Dict[str, Dict[str, float]] = self._load_cache()
        self.kev_set: Set[str] = set()
        self.epss_map: Dict[str, Dict[str, float]] = {}

    def _load_cache(self) -> Dict[str, Dict[str, float]]:
        if os.path.exists(self.cache_path):
            try:
                with open(self.cache_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                print(f"[!] Could not read cache {self.cache_path}, starting fresh: {e}")
        return {}

    def save_cache(self) -> None:
        if not self.enabled:
            return
        with open(self.cache_path, "w", encoding="utf-8") as f:
            json.dump(self.cache, f, indent=2)

    def prefetch_feeds(self, all_cves: List[str]) -> None:
        """Downloads CISA KEV once and batch-queries FIRST.org EPSS upfront."""
        if not self.enabled or not all_cves:
            return

        # 1. CISA KEV Catalog (single GET, with a fallback copy)
        self.kev_set = fetch_kev() if self.kev is None else self.kev
        print(f"[+] Loaded {len(self.kev_set)} CISA KEV entries.")

        # 2. FIRST.org EPSS (batched 80 CVEs per request)
        unique_cves = sorted(set(all_cves))
        for i in range(0, len(unique_cves), 80):
            batch = ",".join(unique_cves[i : i + 80])
            try:
                resp = requests.get(EPSS_API_URL, params={"cve": batch}, timeout=15)
                resp.raise_for_status()
                for item in resp.json().get("data", []):
                    self.epss_map[item["cve"]] = {
                        "epss": float(item["epss"]),
                        "percentile": float(item["percentile"]),
                    }
            except Exception as e:
                print(f"[!] EPSS batch fetch interrupted: {e}")
                break
        print(f"[+] Loaded EPSS scores for {len(self.epss_map)} CVEs.")

    def get_cve_intel(self, cve_id: str) -> Dict[str, float | bool]:
        """Returns combined NVD CVSS, EPSS, and CISA KEV intelligence for a single CVE."""
        if not self.enabled:
            return {"v3": 0.0, "v2": 0.0, "epss": 0.0, "percentile": 0.0, "kev": False}

        if self.nvd and cve_id not in self.cache:
            v3, v2 = 0.0, 0.0
            try:
                results = nvdlib.searchCVE(cveId=cve_id, key=self.nvd_api_key)
                if results:
                    cve = results[0]
                    v3 = float(getattr(cve, "v31score", getattr(cve, "v30score", 0.0)) or 0.0)
                    v2 = float(getattr(cve, "v2score", 0.0) or 0.0)
                self.cache[cve_id] = {"v3": v3, "v2": v2}
                time.sleep(self.sleep_time)
            except Exception as e:
                print(f"  [!] NVD lookup failed for {cve_id}: {e}")

        nvd_data = self.cache.get(cve_id, {"v3": 0.0, "v2": 0.0})
        epss_data = self.epss_map.get(cve_id, {"epss": 0.0, "percentile": 0.0})

        return {
            "v3": nvd_data["v3"],
            "v2": nvd_data["v2"],
            "epss": epss_data["epss"],
            "percentile": epss_data["percentile"],
            "kev": cve_id in self.kev_set,
        }
