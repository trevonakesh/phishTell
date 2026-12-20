"""Turns text into a Link, reading it the way a web browser would.

Scammers rely on people reading a link differently from their browser, so the
parsing here matters as much as the checks. Nothing in this file uses the network.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from typing import Optional, Union
from urllib.parse import unquote, urlsplit

from .data import DANGEROUS_SCHEMES, TWO_PART_SUFFIXES, USER_CONTENT_SUFFIXES

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

_WEB_SCHEME = re.compile(r"^(https?):[/\\]*", re.IGNORECASE)
_ANY_SCHEME = re.compile(r"^([a-z][a-z0-9+.\-]*)://", re.IGNORECASE)
_NON_WEB_SCHEME = re.compile(
    r"^(" + "|".join(sorted(DANGEROUS_SCHEMES)) + r"|mailto|tel|sms|blob|about):",
    re.IGNORECASE,
)
_BAD_HOST_CHARS = re.compile(r"[\s/?#@:%<>^|\\\[\]\"'`{}(),;!$&*+=~]")


class InvalidLink(ValueError):
    """The text is not a web link this tool can check."""


@dataclass(frozen=True)
class Link:
    original: str
    scheme: str
    scheme_given: bool = True
    host: str = ""
    domain: str = ""  # the part someone registered, such as example.co.uk
    suffix: str = ""  # the ending, such as co.uk
    port: Optional[int] = None
    path: str = ""
    query: str = ""
    has_userinfo: bool = False
    has_backslash: bool = False
    has_invisible: bool = False
    has_encoded_host: bool = False
    ip: Optional[IPAddress] = None
    ip_is_disguised: bool = False

    @property
    def name(self) -> str:
        """The domain without its ending: 'example' for example.co.uk."""
        return self.domain[: -len(self.suffix) - 1] if self.suffix else self.domain

    @property
    def subdomain(self) -> str:
        """Whatever comes before the domain: 'www' for www.example.com."""
        return self.host[: -len(self.domain) - 1] if self.host != self.domain else ""

    @property
    def is_local(self) -> bool:
        if self.ip is not None:
            return self.ip.is_private or self.ip.is_loopback
        return self.host == "localhost" or self.host.endswith(".localhost")


def parse_link(text: str) -> Link:
    """Parse a link, accepting missing schemes and 'defanged' links like hxxp://a[.]com."""
    original = text.strip().strip("\ufeff").strip("<>\"' \t\r\n")
    if not original:
        raise InvalidLink("No link was given.")

    # Browsers silently drop tabs and line breaks inside a link.
    url = re.sub(r"[\t\r\n]", "", original)
    visible = "".join(c for c in url if unicodedata.category(c) not in ("Cf", "Cc"))
    has_invisible = visible != url
    url = _refang(visible)

    web = _WEB_SCHEME.match(url)
    if web:
        scheme, scheme_given = web.group(1).lower(), True
        rest = url[web.end():]
    else:
        other = _NON_WEB_SCHEME.match(url) or _ANY_SCHEME.match(url)
        if other:
            scheme = other.group(1).lower()
            if scheme in DANGEROUS_SCHEMES:
                return Link(original, scheme, has_invisible=has_invisible)
            raise InvalidLink(f"Only web links can be checked, not {scheme}: links.")
        scheme, scheme_given = "https", False
        rest = url.lstrip("/\\")

    # Browsers treat \ as / everywhere before the query.
    cut = re.search(r"[?#]", rest)
    end = cut.start() if cut else len(rest)
    has_backslash = "\\" in rest[:end] or (web is not None and "\\" in web.group(0))
    rest = rest[:end].replace("\\", "/") + rest[end:]

    try:
        parts = urlsplit(f"{scheme}://{rest}")
        raw_host, port = parts.hostname or "", parts.port
    except ValueError as error:
        raise InvalidLink("The address in this link is not valid.") from error

    host = _clean_host(raw_host)
    ip, disguised = _parse_ip(host)
    if ip is not None:
        host = str(ip)
        domain, suffix = host, ""
    else:
        if not host or _BAD_HOST_CHARS.search(host) or ".." in host or host[0] == ".":
            raise InvalidLink("This does not look like a web link.")
        if not scheme_given and "." not in host and host != "localhost":
            raise InvalidLink("This does not look like a web link.")
        domain, suffix = split_domain(host)

    return Link(
        original=original,
        scheme=scheme,
        scheme_given=scheme_given,
        host=host,
        domain=domain,
        suffix=suffix,
        port=port,
        path=parts.path,
        query=parts.query,
        has_userinfo="@" in parts.netloc,
        has_backslash=has_backslash,
        has_invisible=has_invisible,
        has_encoded_host="%" in raw_host and ":" not in raw_host,
        ip=ip,
        ip_is_disguised=disguised,
    )


def split_domain(host: str) -> tuple[str, str]:
    """Return (registered domain, ending) for a host name."""
    labels = host.split(".")
    if len(labels) == 1:
        return host, ""
    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_SUFFIXES or last_two in USER_CONTENT_SUFFIXES:
        if len(labels) == 2:
            return host, labels[-1]
        return ".".join(labels[-3:]), last_two
    return last_two, labels[-1]


def to_ascii(host: str) -> str:
    """The xn-- form that computers use for a host with non-English letters."""
    return ".".join(
        label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")
        for label in host.split(".")
    )


def _refang(url: str) -> str:
    """Undo the edits security people make so that a bad link cannot be clicked."""
    url = re.sub(r"^hxxp", "http", url, flags=re.IGNORECASE)
    for safe, real in (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("[:]", ":")):
        url = url.replace(safe, real)
    return url


def _clean_host(host: str) -> str:
    if ":" in host:  # IPv6
        return host
    host = unicodedata.normalize("NFKC", unquote(host)).lower()
    host = re.sub("[\u3002\uff0e\uff61]", ".", host)
    if host.endswith("."):
        host = host[:-1]
    return ".".join(_decode_punycode(label) for label in host.split("."))


def _decode_punycode(label: str) -> str:
    if not label.startswith("xn--"):
        return label
    try:
        return label[4:].encode("ascii").decode("punycode").lower()
    except (ValueError, OverflowError):
        return label


def _parse_ip(host: str) -> tuple[Optional[IPAddress], bool]:
    """Read an IP address, including odd spellings like 3232235777 or 0x7f.1."""
    try:
        return ipaddress.ip_address(host), False
    except ValueError:
        pass

    parts = host.split(".")
    if len(parts) > 4:
        return None, False
    numbers = []
    for part in parts:
        if re.fullmatch(r"0x[0-9a-f]*", part):
            numbers.append(int(part[2:] or "0", 16))
        elif re.fullmatch(r"0[0-7]+", part):
            numbers.append(int(part, 8))
        elif re.fullmatch(r"[0-9]{1,10}", part) and part.isascii():
            numbers.append(int(part))
        else:
            return None, False

    *first, last = numbers
    if any(n > 255 for n in first) or last >= 256 ** (4 - len(first)):
        raise InvalidLink("The address in this link is not valid.")
    value = last
    for position, number in enumerate(first):
        value += number << (8 * (3 - position))
    return ipaddress.IPv4Address(value), True
