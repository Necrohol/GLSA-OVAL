import json
import os
import time
import requests
import nvdlib

KEV_FEED_URL = "https://cisa.gov"
EPSS_API_URL = "https://first.org"


class CVEEnricher:
    def __init__(self, cache_path: str = "./cve_cache.json", nvd_api_key: str | None = None, enabled: bool = True):
        self.cache_path = cache_path
        self.nvd_api_key = nvd_api_key or os.getenv("NVD_API_KEY")
        self.sleep_time = 0.65 if self.nvd_api_key else 6.1
        self.enabled = enabled
        self.cache = self._load_cache()
        self.kev_set: set[str] = set()
        self.epss_map: dict[str, dict[str, float]] = {}

    def _load_cache(self) -> dict:
        if os.path.exists(self.cache_path):
            with open(self.cache_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {}

    def save_cache(self) -> None:
        if not self.enabled:
            return
        with open(self.cache_path, "w", encoding="utf-8") as f:
            json.dump(self.cache, f, indent=2)

    def prefetch_feeds(self, all_cves: list[str]) -> None:
        """Fetches CISA KEV catalog and batch-queries FIRST.org EPSS upfront."""
        if not self.enabled or not all_cves:
            return

        # 1. CISA KEV (single GET)
        try:
            resp = requests.get(KEV_FEED_URL, timeout=15)
            resp.raise_for_status()
            self.kev_set = {v["cveID"] for v in resp.json().get("vulnerabilities", [])}
            print(f"[+] Loaded {len(self.kev_set)} CISA KEV entries.")
        except Exception as e:
            print(f"[!] CISA KEV fetch skipped: {e}")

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
                print(f"[!] EPSS batch fetch failed: {e}")
                break
        print(f"[+] Loaded EPSS scores for {len(self.epss_map)} CVEs.")

    def get_cve_intel(self, cve_id: str) -> dict:
        """Returns combined NVD CVSS, EPSS, and CISA KEV intel for a single CVE."""
        if not self.enabled:
            return {"v3": 0.0, "v2": 0.0, "epss": 0.0, "percentile": 0.0, "kev": False}

        if cve_id not in self.cache:
            v3, v2 = 0.0, 0.0
            try:
                r = nvdlib.searchCVE(cveId=cve_id, key=self.nvd_api_key)
                if r:
                    cve = r[0]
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
