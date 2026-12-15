"""Chooses the Gentoo mirrors to download from."""

import os
import random

import lxml.etree as ET
import requests

from .config import load_config

MIRRORS_XML = "https://api.gentoo.org/mirrors/distfiles.xml"
# used when nothing else is configured, and as the last resort
BUILTIN = [
    "https://distfiles.gentoo.org/",
    "https://gentoo.osuosl.org/",
    "https://mirror.leaseweb.com/gentoo/",
    "https://ftp.fau.de/gentoo/",
]


def parse_mirrors(xml: bytes, countries=(), regions=(), https_only: bool = True) -> list:
    """Base URLs of complete HTTP(S) mirrors in the official list, filtered."""
    countries = {c.upper() for c in countries}
    regions = {r.lower() for r in regions}
    protocols = {"https"} if https_only else {"https", "http"}
    root = ET.fromstring(xml, ET.XMLParser(resolve_entities=False, no_network=True))
    found = []
    for group in root.findall("mirrorgroup"):
        if countries and group.get("country", "").upper() not in countries:
            continue
        if regions and group.get("region", "").lower() not in regions:
            continue
        for uri in group.findall("mirror/uri"):
            url = (uri.text or "").strip()
            if uri.get("protocol") in protocols and uri.get("partial") != "y" and url:
                found.append(url)
    return found


def official_mirrors(settings: dict) -> list:
    try:
        resp = requests.get(MIRRORS_XML, timeout=30)
        resp.raise_for_status()
        found = parse_mirrors(
            resp.content,
            settings.get("country", []),
            settings.get("region", []),
            settings.get("https_only", True),
        )
    except (requests.RequestException, ET.XMLSyntaxError) as e:
        print(f"[!] Official mirror list unavailable: {e}")
        return []
    if not found:
        print("[!] No mirror in the official list matches the country/region filter")
    return random.sample(found, min(len(found), settings.get("max", 5)))


def mirror_bases() -> list:
    """$GENTOO_MIRRORS, then configured urls, then the official list, then built-ins."""
    settings = load_config().get("mirrors", {})
    for key in ("urls", "country", "region"):
        if not isinstance(settings.get(key, []), list):
            raise SystemExit(f"glsa.toml: mirrors.{key} must be a list")
    own = os.getenv("GENTOO_MIRRORS", "").split() + settings.get("urls", [])
    own = [m for m in own if m.startswith(("http://", "https://"))]
    if settings.get("only"):
        if not own:
            raise SystemExit("glsa.toml: mirrors.only is set but there is no http(s) mirror in urls")
        return list(dict.fromkeys(own))
    listed = official_mirrors(settings) if settings.get("official_list") else []
    return list(dict.fromkeys(own + listed + random.sample(BUILTIN, len(BUILTIN))))
