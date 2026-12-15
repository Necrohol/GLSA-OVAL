"""Settings from glsa.toml files."""

import os
import sys
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib


def config_paths() -> list:
    """Lowest priority first; a later file overrides keys set by an earlier one."""
    home = Path.home()  # %USERPROFILE% on Windows
    paths = [Path("/etc/GLSA-OVAL/glsa.toml"), home / "glsa.toml", home / ".GLSA-OVAL" / "glsa.toml"]
    if os.getenv("GLSA_CONFIG"):
        paths.append(Path(os.environ["GLSA_CONFIG"]))
    return paths


def load_config() -> dict:
    merged: dict = {}
    for path in config_paths():
        if not path.is_file():
            continue
        try:
            with open(path, "rb") as f:
                data = tomllib.load(f)
        except (tomllib.TOMLDecodeError, OSError) as e:
            raise SystemExit(f"cannot read {path}: {e}")
        for section, values in data.items():
            if isinstance(values, dict):
                merged.setdefault(section, {}).update(values)
    return merged
