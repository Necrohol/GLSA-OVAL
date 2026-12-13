import io
import os
import tarfile

import pytest

from glsa_parser import snapshot


class Response(io.BytesIO):
    def raise_for_status(self):
        pass

    def iter_content(self, size):
        return iter(lambda: self.read(size), b"")


def serve(monkeypatch, *names):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tar:
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
    monkeypatch.setattr(snapshot.requests, "get", lambda *a, **k: Response(buf.getvalue()))


def test_extracts_only_advisories_and_drops_stale(tmp_path, monkeypatch):
    out = tmp_path / "glsa"
    out.mkdir()
    (out / "glsa-200001-01.xml").write_text("stale")
    serve(monkeypatch, "g-1/metadata/glsa/glsa-202611-17.xml",
          "g-1/metadata/glsa/Manifest.gz", "g-1/app-misc/glsa-202611-18.xml",
          "g-1/metadata/glsa/../glsa-202611-19.xml")
    assert snapshot.sync_snapshot(str(out)) == 1
    assert sorted(p.name for p in out.iterdir()) == [snapshot.STAMP, "glsa-202611-17.xml"]


def test_empty_snapshot_keeps_existing_files(tmp_path, monkeypatch):
    (tmp_path / "glsa-200001-01.xml").write_text("keep")
    serve(monkeypatch, "g-1/README")
    with pytest.raises(RuntimeError):
        snapshot.sync_snapshot(str(tmp_path))
    assert (tmp_path / "glsa-200001-01.xml").exists()


class Feed:
    content = (
        b'<rss version="2.0"><channel>'
        b"<item><link>https://security.gentoo.org/glsa/202611-9</link></item>"
        b"<item><link>https://security.gentoo.org/glsa/202611-17</link></item>"
        b"</channel></rss>"
    )

    def raise_for_status(self):
        pass


def test_feed_check(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot.requests, "get", lambda *a, **k: Feed())
    (tmp_path / "glsa-202611-9.xml").write_text("x")
    (tmp_path / snapshot.STAMP).write_text("")
    assert not snapshot.is_current(str(tmp_path))  # 17 is newer than 9 and missing
    (tmp_path / "glsa-202611-17.xml").write_text("x")
    assert snapshot.is_current(str(tmp_path))
    os.utime(tmp_path / snapshot.STAMP, (0, 0))
    assert not snapshot.is_current(str(tmp_path))  # weekly full refresh
