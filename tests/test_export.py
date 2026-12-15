import json

import pytest
import requests

from glsa_parser import export, mirrors, snapshot
from glsa_parser.glsa_to_sigma import sigma_rules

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


def test_config_and_official_list(tmp_path, monkeypatch):
    cfg = tmp_path / "glsa.toml"
    cfg.write_text('[mirrors]\nurls = ["https://internal.example/g/"]\nonly = true\n', encoding="utf-8")
    monkeypatch.setenv("GLSA_CONFIG", str(cfg))
    monkeypatch.delenv("GENTOO_MIRRORS", raising=False)
    assert mirrors.mirror_bases() == ["https://internal.example/g/"]
    xml = (
        b'<mirrors><mirrorgroup region="North America" country="US"><mirror>'
        b'<uri protocol="https" partial="n">https://us.example/</uri>'
        b'<uri protocol="http" partial="n">http://us.example/</uri>'
        b'<uri protocol="https" partial="y">https://partial.example/</uri></mirror></mirrorgroup>'
        b'<mirrorgroup region="Europe" country="DE"><mirror>'
        b'<uri protocol="https" partial="n">https://de.example/</uri></mirror></mirrorgroup></mirrors>'
    )
    assert mirrors.parse_mirrors(xml, countries=["us"]) == ["https://us.example/"]


def test_large_cve_sets_are_split():
    advisory = {"id": "209901-01", "kev_cves": [], "rce": True,
                "cves": [f"CVE-2099-{n:05}" for n in range(1001)]}
    assert sigma_rules([advisory]).count("CVE reported in logs") == 2
