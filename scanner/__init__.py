"""MosNIC scanner package — real nmap only, no shell, no fake results."""
from .nmap_runner import build_nmap_args, parse_nmap_xml, run_scan, validate_targets
from .xml_parser import parse_nmap_xml as parse_xml  # noqa: F401

__all__ = ["build_nmap_args", "parse_nmap_xml", "run_scan", "validate_targets"]
