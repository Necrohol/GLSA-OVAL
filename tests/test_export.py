import json

import pytest
import requests

from glsa_parser import export, snapshot

ADVISORY = """<glsa id="{id}"><title>T {id}</title><synopsis>{synopsis}</synopsis>
<announced>2026-11-26</announced><access>remote</access>
<affected><package name="app-misc/foo" arch="*"><vulnerable range="lt">2</vulnerable></package></affected>
<references><uri>{cve}</uri></references></glsa>"""


@pytest.fixture
def glsa_dir(tmp_path):
    src = tmp_path / "glsa"
    src.mkdir()
    for num, synopsis, cve in [("01", "Allows arbitrary code execution.", "CVE-2099-0001"),
                               ("02", "Denial of service.", "CVE-2099-0002")]:
        gid = f"209901-{num}"
        (src / f"glsa-{gid}.xml").write_text(ADVISORY.format(id=gid, synopsis=synopsis, cve=cve))
    return src


def run(glsa_dir, out, *args):
    export.main(["--glsa-dir", str(glsa_dir), "-d", str(out), "--no-sync", *args])


def test_all_formats(glsa_dir, tmp_path, monkeypatch):
    monkeypatch.setattr(export, "fetch_kev", lambda: {"CVE-2099-0001"})
    monkeypatch.setattr("glsa_parser.enrichment.CVEEnricher.prefetch_feeds", lambda *a: None)
    out = tmp_path / "out"
    run(glsa_dir, out, "--kev")
    data = json.loads((out / "glsa.json").read_text(encoding="utf-8"))
    assert [a["id"] for a in data["advisories"]] == ["209901-01"]
    assert "209901-02" not in (out / "glsa-oval.xml").read_text(encoding="utf-8")
    sigma = (out / "glsa-sigma.yml").read_text(encoding="utf-8")
    assert "level: critical" in sigma and "CVE-2099-0001" in sigma and "CVE-2099-0002" not in sigma


def test_one_format_and_rce_filter(glsa_dir, tmp_path):
    out = tmp_path / "out"
    run(glsa_dir, out, "--offline", "-f", "json", "--rce")
    assert [p.name for p in out.iterdir()] == ["glsa.json"]
    assert len(json.loads((out / "glsa.json").read_text(encoding="utf-8"))["advisories"]) == 1


def test_kev_unavailable_is_an_error(glsa_dir, tmp_path, monkeypatch):
    monkeypatch.setattr(export, "fetch_kev", set)
    with pytest.raises(SystemExit):
        run(glsa_dir, tmp_path / "out", "--kev")


def test_mirror_failover(tmp_path, monkeypatch):
    tried = []

    def fake(data_dir, url):
        tried.append(url)
        if len(tried) < 3:
            raise requests.ConnectionError("down")
        return 7

    monkeypatch.setattr(snapshot, "_sync_from", fake)
    monkeypatch.setenv("GENTOO_MIRRORS", "http://local.example/gentoo ftp://skipped")
    assert snapshot.sync_snapshot(str(tmp_path)) == 7
    assert tried[0] == "http://local.example/gentoo/snapshots/gentoo-latest.tar.xz"
    assert len(set(tried)) == 3
