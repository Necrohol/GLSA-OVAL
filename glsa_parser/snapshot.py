"""Fetch GLSA XML from a Gentoo repository snapshot: one HTTPS download, no git."""

import lzma
import os
import random
import re
import shutil
import tarfile
import tempfile
import time

import feedparser
import requests

# from https://www.gentoo.org/downloads/mirrors/
MIRRORS = [
    "https://distfiles.gentoo.org/",
    "https://gentoo.osuosl.org/",
    "https://mirror.leaseweb.com/gentoo/",
    "https://ftp.fau.de/gentoo/",
]
SNAPSHOT_PATH = "snapshots/gentoo-latest.tar.xz"
FEED_URL = "https://security.gentoo.org/glsa/feed.rss"
FULL_REFRESH_SECONDS = 7 * 24 * 3600  # picks up edits to old advisories
STAMP = ".last-snapshot"
MEMBER = re.compile(r"^[^/]+/metadata/glsa/(glsa-\d{6}-\d+\.xml)$")


def feed_entries(feed_url: str = FEED_URL) -> list:
    """Returns the entries of the GLSA RSS feed, newest first."""
    resp = requests.get(feed_url, timeout=30)  # feedparser's own fetch has no timeout
    resp.raise_for_status()
    return feedparser.parse(resp.content).entries


def is_current(data_dir: str, feed_url: str = FEED_URL) -> bool:
    """True if the newest advisory in the RSS feed is already in data_dir.

    False, so that a download happens, whenever that cannot be established.
    """
    try:
        if time.time() - os.path.getmtime(os.path.join(data_dir, STAMP)) > FULL_REFRESH_SECONDS:
            return False
        entries = feed_entries(feed_url)
    except (OSError, requests.RequestException):
        return False
    ids = [
        match.groups()
        for entry in entries
        if (match := re.search(r"(\d{6})-(\d+)", entry.get("link", "")))
    ]
    if not ids:
        return False
    month, number = max(ids, key=lambda i: (i[0], int(i[1])))
    return os.path.exists(os.path.join(data_dir, f"glsa-{month}-{number}.xml"))


def snapshot_urls() -> list:
    """Snapshot URLs to try: $GENTOO_MIRRORS first (in order), then the built-ins shuffled."""
    own = [m for m in os.getenv("GENTOO_MIRRORS", "").split() if m.startswith(("http://", "https://"))]
    bases = own + random.sample(MIRRORS, len(MIRRORS))
    return list(dict.fromkeys(b.rstrip("/") + "/" + SNAPSHOT_PATH for b in bases))


def sync_snapshot(data_dir: str, url: str = None) -> int:
    """Replaces the GLSA files in data_dir with those in a snapshot; returns the count.

    Tries each mirror until one works. The OpenPGP signature (<url>.gpgsig) is not checked.
    """
    if os.path.exists(os.path.join(data_dir, ".git")):
        raise SystemExit(f"{data_dir} is a git checkout; use --source git or another --glsa-dir")

    errors = []
    for candidate in [url] if url else snapshot_urls():
        try:
            return _sync_from(data_dir, candidate)
        except (requests.RequestException, tarfile.TarError, lzma.LZMAError, EOFError, RuntimeError) as e:
            print(f"[!] {candidate}: {e}")
            errors.append(f"{candidate}: {e}")
    raise RuntimeError("no mirror worked:\n" + "\n".join(errors))


def _sync_from(data_dir: str, url: str) -> int:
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
        open(os.path.join(data_dir, STAMP), "w").close()
    return len(names)
