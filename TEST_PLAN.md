# GLSA-OVAL test plan

Goal: a definition evaluates `true` exactly when `glsa-check` says the host is affected.

## Baseline (13 Dec 2026, 3,872 GLSAs, OpenSCAP 1.3.9)

| Check | main | with blockers.patch |
|---|---|---|
| Sync (`https://codeberg.org`) | cannot clone a repo | official repo URL (clone not run) |
| `oscap oval validate` | fails | passes |
| Titles and descriptions | placeholders | real text |
| Version matching | wrong | still wrong |

## Stages (run in order; stop on failure)

| # | Stage | How | Pass when |
|---|---|---|---|
| 1 | Unit and end-to-end | `pytest tests/` | no failures, no xfails left |
| 2 | Sync | `glsa-oval --glsa-dir /tmp/g` twice (clone, then pull) | both succeed, XML files present |
| 3 | Schema | `glsa-oval --offline --glsa-dir /tmp/g -o out.xml`, then `oscap oval validate out.xml`, then again with `--schematron` | exit 0 |
| 4 | Version order | compare the generated regex with `portage.versions.vercmp` for every fixed version | 0 mismatches |
| 5 | Parity | Gentoo stage3 container with old packages: `oscap oval eval` against `glsa-check -t all` | same GLSA IDs |
| 6 | Enrichment | run on 5 GLSAs with and without `NVD_API_KEY`; repeat with network blocked | scores, KEV, EPSS present; failures do not abort |
| 7 | Packaging | `pkgcheck scan`, `ebuild ... manifest`, `emerge -1 glsa-oval::glsa-oval-test` | clean install |

Stage 5 is the one that matters: `glsa-check` is the reference.

## Open defects, by impact

1. **Version regex.** 782 of 3,742 distinct `ge`/`lt` fixed versions gave at least one wrong
   answer against synthetic neighbouring versions: 3,613 missed, 50 false alarms.
   Example: fixed `130.0`, installed `129.0` is not flagged.
2. **Multi-package GLSAs require all packages** (OVAL criteria default to AND). Set
   `operator="OR"`. 511 GLSAs name more than one package.
3. **`rge` is treated as `ge`**, so patched older branches are flagged (237 GLSAs use `rge`).
4. **`le` behaves as `lt`**, so the boundary version is missed (289 entries).
5. **`slot` and `arch` are ignored** (162 and 48 package entries).
6. Other operators (`gt`, `ge` on `vulnerable`; `lt`, `le`, `eq` on `unaffected`) are not handled properly.

## Also check

- NVD lookups: 19,424 unique CVEs in the text of the advisory files. At the code's own delays that
  is at least 3.5 hours with a key and 33 hours without, on a cold cache.
- `nvdlib`, `pyforgejo` and `fire` had no ebuild in the `gentoo-mirror/gentoo` snapshot used,
  so stage 7 will likely fail. `pyforgejo` is not imported by the code and can be dropped.
- `__version__` is 0.2.0; `pyproject.toml` says 2026.12.11.
