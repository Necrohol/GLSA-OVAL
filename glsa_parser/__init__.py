# glsa_parser/__init__.py

"""GLSA-OVAL: Automated Gentoo Linux Security Advisory to SCAP OVAL 5.11.1 converter."""

__version__ = "0.2.0"
__author__ = "necrose99"
# This allows: from glsa_parser import sync_glsa, generate_oval
from .enrichment import CVEEnricher
from .glsa_to_oval import generate_oval, sync_glsa

__all__ = ["__version__", "CVEEnricher", "generate_oval", "sync_glsa"]




