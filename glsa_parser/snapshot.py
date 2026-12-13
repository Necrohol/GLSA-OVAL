"""Fetch GLSA XML from a Gentoo repository snapshot: one HTTPS download, no git."""

import os
import re
import shutil
import tarfile
import tempfile

import requests

SNAPSHOT_URL = "https://distfiles.gentoo.org/snapshots/gentoo-latest.tar.xz"
MEMBER = re.compile(r"^[^/]+/metadata/glsa/(glsa-\d{6}-\d+\.xml)$")


def sync_snapshot(data_dir: str, url: str = SNAPSHOT_URL) -> int:
    """Replaces the GLSA files in data_dir with those in the snapshot; returns the count.

    The snapshot's OpenPGP signature (<url>.gpgsig) is not checked.
    """
    if os.path.exists(os.path.join(data_dir, ".git")):
        raise SystemExit(f"{data_dir} is a git checkout; use --source git or another --glsa-dir")

    with tempfile.TemporaryDirectory() as tmp:
        archive = os.path.join(tmp, "snapshot")
        with requests.get(url, stream=True, timeout=60) as resp:
            resp.raise_for_status()
            with open(archive, "wb") as f:
                for chunk in resp.iter_content(1 << 20):
                    f.write(chunk)

        # Extract to a staging directory first, so a broken download changes nothing.
        staged = os.path.join(tmp, "glsa")
        os.mkdir(staged)
        with tarfile.open(archive, "r|*") as tar:
            for member in tar:
                match = MEMBER.match(member.name)
                if match and member.isfile():
                    with tar.extractfile(member) as src, open(os.path.join(staged, match[1]), "wb") as dst:
                        shutil.copyfileobj(src, dst)

        names = set(os.listdir(staged))
        if not names:
            raise RuntimeError(f"no GLSA files found in {url}")

        os.makedirs(data_dir, exist_ok=True)
        for old in os.listdir(data_dir):
            if old.startswith("glsa-") and old.endswith(".xml") and old not in names:
                os.remove(os.path.join(data_dir, old))
        for name in names:
            shutil.move(os.path.join(staged, name), os.path.join(data_dir, name))
    return len(names)
