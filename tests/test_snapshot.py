import io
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
    assert [p.name for p in out.iterdir()] == ["glsa-202611-17.xml"]


def test_empty_snapshot_keeps_existing_files(tmp_path, monkeypatch):
    (tmp_path / "glsa-200001-01.xml").write_text("keep")
    serve(monkeypatch, "g-1/README")
    with pytest.raises(RuntimeError):
        snapshot.sync_snapshot(str(tmp_path))
    assert (tmp_path / "glsa-200001-01.xml").exists()
