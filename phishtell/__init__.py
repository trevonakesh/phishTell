"""PhishTell: check links for warning signs without opening them."""

__version__ = "0.1.0"

from .analyzer import Report, analyze
from .checks import Finding
from .link import InvalidLink, Link, parse_link

__all__ = ["Finding", "InvalidLink", "Link", "Report", "analyze", "parse_link"]
