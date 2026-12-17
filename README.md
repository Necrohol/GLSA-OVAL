# GLSA-OVAL

Convert [Gentoo Linux Security Advisories](https://security.gentoo.org/glsa) (GLSA) into an
OVAL 5.11.1 feed, optionally enriched with NVD CVSS, FIRST.org EPSS and CISA KEV data.

> **Status: experimental.** Version matching has known false negatives and false positives
> (see [TEST_PLAN.md](TEST_PLAN.md)). Use `glsa-check` as the authoritative answer.

## Install

```sh
git clone https://github.com/Necrohol/GLSA-OVAL
cd GLSA-OVAL
pip install .        # use a virtualenv
```

## Usage

```sh
# Clone or update the advisories into ./glsa-storage, enrich, write a timestamped XML file
glsa-oval

# No network: uses an existing checkout and skips enrichment
glsa-oval --offline --glsa-dir /var/db/repos/gentoo/metadata/glsa -o gentoo-oval.xml
```

| Option | Meaning |
|---|---|
| `--glsa-dir DIR` | Advisory directory (default `./glsa-storage`) |
| `--no-sync` | Do not download advisories |
| `--source git\|snapshot` | Sync with git (default), or from one snapshot tarball without git |
| `--offline` | No sync and no enrichment |
| `-o, --output FILE` | Output path (default `gentoo-YYYYMMDD-HHMM-oval.xml`) |
| `--cache FILE` | NVD score cache (default `./cve_cache.json`) |

Without git (the snapshot is about 48 MiB; its signature is not checked):

```sh
glsa-oval --source snapshot
```

Later runs check the [RSS feed](https://security.gentoo.org/glsa/feed.rss) first and download
only if it lists a new advisory, or the last download is over 7 days old.

From a source checkout, `python main.py sync|generate|run` offers the same steps, and
`python main.py feed` lists the newest advisories.

## Export (any OS)

`glsa-export` needs Python only, not Gentoo, Portage or git.

```sh
glsa-export                          # JSON, OVAL and Sigma for every advisory
glsa-export -f sigma --kev           # Sigma rules for actively exploited CVEs
glsa-export -f json --rce --since 2026-01-01 -d out
```

| Output | File | Use |
|---|---|---|
| `json` | `glsa.json` | Dashboards, tickets, your own tooling |
| `oval` | `glsa-oval.xml` | `oscap` on Gentoo hosts |
| `sigma` | `glsa-sigma.yml` | SIEM rules over scan events and CVE mentions |

CISA KEV and EPSS are checked by default; `--nvd` adds CVSS scores but is slow. `--rce` is read
from the advisory wording, so treat it as a triage hint. CVEs come from Gentoo advisories only,
so this is not a complete list of exploited Linux vulnerabilities.

Downloads rotate over several Gentoo mirrors; set `GENTOO_MIRRORS` to try your own first. If
all fail, the previous download is used and advisories missing from it are listed.

### Configuration

Copy [glsa.toml.example](glsa.toml.example) to `~/.GLSA-OVAL/glsa.toml`, `~/glsa.toml` or
`/etc/GLSA-OVAL/glsa.toml` to add mirrors, restrict downloads to an internal one, or pick from
the official Gentoo mirror list by country or region. `glsa-export --list-mirrors` shows the result.

## Scan a host

```sh
oscap oval validate gentoo-oval.xml
oscap oval eval --results results.xml --report report.html gentoo-oval.xml
```

A definition that evaluates `true` means the host matched that advisory.

## Weekly scan

[contrib/weekly-glsa-oscap](contrib/weekly-glsa-oscap) downloads the advisories, builds the feed,
scans the host and runs `glsa-check` beside it for comparison. To install it:

```sh
install -m 0755 contrib/weekly-glsa-oscap /etc/cron.weekly/
```

Reports go to `/var/lib/glsa-oval`. Set `ENRICH=1` to add NVD, EPSS and KEV data (slow on the
first run).

## SIEM and DefectDojo

`python -m glsa_parser.events results.xml --defectdojo defectdojo.json` turns OpenSCAP results
into one JSON line per matched advisory (`glsa-events.json`). The weekly script runs it for you.

- **Wazuh:** [contrib/siem/wazuh_glsa_rules.xml](contrib/siem/wazuh_glsa_rules.xml)
- **Sigma:** [contrib/siem/glsa_matched.yml](contrib/siem/glsa_matched.yml)
- **DefectDojo:** import `defectdojo.json` as *Generic Findings Import*. Its OpenSCAP parser
  expects XCCDF results, not the OVAL results produced here.

## Enrichment

Set `NVD_API_KEY` to shorten NVD rate-limit delays. The first full run still takes hours,
because each CVE is looked up once; later runs use the cache. Titles gain a `[CVSS x.x]`
prefix, and KEV and EPSS values are added to definition metadata.

## Scheduling

```cron
0 2 * * * cd /var/lib/glsa-oval && NVD_API_KEY=your_key /usr/local/bin/glsa-oval >> run.log 2>&1
```

## Works with

The OVAL file is plain OVAL 5.11.1 XML. Tested means run here; the rest is from each project's documentation.

| Tool | Status |
|---|---|
| [OpenSCAP](https://www.open-scap.org/) (`oscap oval eval`) | Tested with 1.3.9; the main target |
| Gentoo: `app-forensics/openscap` in Pentoo | Same tool, packaged for Gentoo. Plain `::gentoo` does not carry it |
| `app-forensics/openscap-daemon` (blshkv-overlay) | Runs scheduled OpenSCAP scans; untested with this feed |
| OVAL Interpreter (ovaldi) | MITRE/CIS reference tool, mostly legacy; untested |
| OpenVAS / Greenbone | Packaged for Gentoo; custom OVAL import untested |
| Wazuh | Uses its own vulnerability feeds, not this file. Use the [alert rules](contrib/siem/wazuh_glsa_rules.xml) on scan results instead |
| Vuls, Trivy, Grype | Build their databases from their own sources. They do not read this file, and Vuls' OVAL database has no Gentoo support, so use `glsa-export -f json` if you want the data elsewhere |

Scanning is agentless: `oscap` reads the package database on the host and nothing runs on a server.
It is light enough for a Raspberry Pi 4 or 5. Defenders can run it on a schedule, and auditors and
red teams can use it on a PC or server, or in CTF events, to see which advisories a host is
missing.

Related: Harbor uses its own [trivy-ui](https://github.com/locustbaby/trivy-ui) for SBOM and
dependency scans of container images. That is a different job from checking a Gentoo host
against GLSAs.

## License

See [LICENSE](LICENSE). GLSA-OVAL is MIT licensed. It contains no code copied from GPL projects: the mirror-list parser in
See [LICENSE](LICENSE).

## License

GLSA-OVAL is MIT licensed. It contains no code copied from GPL projects: the mirror-list parser in
`glsa_parser/mirrors.py` is written from the published `distfiles.xml` format, not from `mirrorselect`.
Dependencies keep their own licenses (for example GitPython is BSD, lxml is BSD, feedparser is BSD).
If GPL-2 code is ever copied in, that file must keep its GPL-2 notice and the combined work is then
distributed under GPL-2 terms.

## Standalone executable

For machines without Python (Windows, macOS, Linux), build one file with [Nuitka](https://nuitka.net):

```
pip install . "Nuitka>=2.5"
python -m nuitka --mode=onefile --output-filename=glsa-export glsa_export.py
```

Needs a C compiler (MSVC or MinGW on Windows), and `patchelf` on Linux. Each OS builds its own;
the `Build standalone executables` workflow does all three and attaches them as artifacts.
