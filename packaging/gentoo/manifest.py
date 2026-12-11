#!/usr/bin/env python3
"""Generate a Gentoo Manifest for the GLSA-OVAL overlay package."""

import hashlib
import re
import sys
from pathlib import Path
from urllib.request import Request, urlopen


def checksums(data: bytes) -> tuple[int, str, str]:
    return (
        len(data),
        hashlib.blake2b(data, digest_size=64).hexdigest(),
        hashlib.sha512(data).hexdigest(),
    )


def entry(kind: str, filename: str, data: bytes) -> str:
    size, blake2b, sha512 = checksums(data)
    return f"{kind} {filename} {size} BLAKE2B {blake2b} SHA512 {sha512}"


def download_source(version: str) -> bytes:
    url = f"https://github.com/Necrohol/GLSA-OVAL/archive/refs/tags/v{version}.tar.gz"
    request = Request(url, headers={"User-Agent": "GLSA-OVAL Gentoo Manifest generator"})
    with urlopen(request, timeout=60) as response:
        return response.read()


def main() -> None:
    if len(sys.argv) not in (2, 3):
        raise SystemExit(f"usage: {sys.argv[0]} PACKAGE_DIR [VERSION]")

    package_dir = Path(sys.argv[1])
    version = sys.argv[2] if len(sys.argv) == 3 else None
    if version is not None and not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version):
        raise SystemExit(f"invalid release version: {version}")

    ebuilds = sorted(package_dir.glob("*.ebuild"))
    if not ebuilds:
        raise SystemExit(f"no ebuilds found in {package_dir}")

    manifest_path = package_dir / "Manifest"
    lines = (
        {
            line
            for line in manifest_path.read_text().splitlines()
            if not line.startswith("EBUILD ")
        }
        if manifest_path.exists()
        else set()
    )

    for ebuild in ebuilds:
        lines.add(entry("EBUILD", ebuild.name, ebuild.read_bytes()))

    if version is not None:
        distfile = f"glsa-oval-{version}.tar.gz"
        lines = {line for line in lines if not line.startswith(f"DIST {distfile} ")}
        lines.add(entry("DIST", distfile, download_source(version)))

    manifest_path.write_text("\n".join(sorted(lines)) + "\n")


if __name__ == "__main__":
    main()
