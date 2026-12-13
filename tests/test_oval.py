"""Offline tests. Needs `oscap` for the schema and evaluation cases (skipped if absent)."""
import os
import re
import shutil
import subprocess

import pytest

from glsa_parser import generate_oval
from glsa_parser.glsa_to_oval import _posix_version_lt_ere

oscap = pytest.mark.skipif(not shutil.which("oscap"), reason="oscap not installed")


def pkg(name, *bounds):
    body = "".join(f'<{tag} range="{rng}">{ver}</{tag}>' for tag, rng, ver in bounds)
    return f'<package name="{name}" auto="yes" arch="*">{body}</package>'


def fixed(name, ver):
    return pkg(name, ("unaffected", "ge", ver), ("vulnerable", "lt", ver))


def build(tmp_path, *packages):
    src = tmp_path / "glsa"
    src.mkdir()
    (src / "glsa-209901-01.xml").write_text(
        '<glsa id="209901-01"><title>Test title</title>'
        f"<affected>{''.join(packages)}</affected>"
        "<description><p>Test description.</p><p>Second paragraph.</p></description></glsa>"
    )
    out = tmp_path / "oval.xml"
    generate_oval(str(src), str(out), offline=True, cache_path=str(tmp_path / "c.json"))
    return out


def evaluate(tmp_path, out, *installed):
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc/gentoo-release").write_text("Gentoo\n")
    for atom, ver in installed:
        cat, pn = atom.split("/")
        db = root / "var/db/pkg" / cat / f"{pn}-{ver}"
        db.mkdir(parents=True)
        (db / "PF").write_text(f"{pn}-{ver}\n")
    res = subprocess.run(
        ["oscap", "oval", "eval", str(out)],
        env={**os.environ, "OSCAP_PROBE_ROOT": str(root)},
        capture_output=True, text=True, check=True,
    )
    return re.search(r"def:20990101: (\w+)", res.stdout).group(1) == "true"


@oscap
def test_schema_valid(tmp_path):
    out = build(tmp_path, fixed("app-misc/foo", "1.2.3"))
    subprocess.run(["oscap", "oval", "validate", str(out)], check=True)


def test_title_and_description_copied(tmp_path):
    text = build(tmp_path, fixed("app-misc/foo", "1.2.3")).read_text()
    assert "Test title" in text and "Test description. Second paragraph." in text


@oscap
@pytest.mark.parametrize("ver,vulnerable", [("1.2.2", True), ("1.2.3", False), ("1.2.4", False)])
def test_end_to_end(tmp_path, ver, vulnerable):
    out = build(tmp_path, fixed("app-misc/foo", "1.2.3"))
    assert evaluate(tmp_path, out, ("app-misc/foo", ver)) is vulnerable


# Known bugs. strict=True makes each one fail the run once fixed, so drop the marker then.
bug = pytest.mark.xfail(strict=True, raises=AssertionError, reason="known bug")


@bug
@pytest.mark.parametrize("fix,installed", [("130.0", "129.0"), ("0.112", "0.102")])
def test_version_order(fix, installed):
    assert re.search(_posix_version_lt_ere(fix), installed)


@bug
@oscap
def test_le_includes_boundary(tmp_path):
    out = build(tmp_path, pkg("app-misc/foo", ("vulnerable", "le", "1.2.3")))
    assert evaluate(tmp_path, out, ("app-misc/foo", "1.2.3"))


@bug
@oscap
def test_any_listed_package_matches(tmp_path):
    out = build(tmp_path, fixed("app-misc/foo", "2"), fixed("app-misc/bar", "2"))
    assert evaluate(tmp_path, out, ("app-misc/foo", "1"))


@bug
@oscap
def test_backport_branch_not_flagged(tmp_path):
    out = build(tmp_path, pkg("app-misc/foo", ("unaffected", "ge", "4.6.1"),
                              ("unaffected", "rge", "0.12.17"), ("vulnerable", "lt", "4.6.1")))
    assert not evaluate(tmp_path, out, ("app-misc/foo", "0.12.17"))
