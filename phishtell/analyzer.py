"""Runs every check on a link and turns the findings into a score."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Iterator
from urllib.parse import parse_qsl

from .checks import CHECKS, Finding
from .link import InvalidLink, Link, parse_link

LEVELS = ("none", "low", "medium", "high")
_MAX_REDIRECT_DEPTH = 3


@dataclass(frozen=True)
class Report:
    link: Link
    score: int  # 0 to 100
    findings: tuple[Finding, ...]

    @property
    def level(self) -> str:
        if self.score >= 50:
            return "high"
        if self.score >= 25:
            return "medium"
        return "low" if self.score else "none"

    def to_dict(self) -> dict:
        return {
            "link": self.link.original,
            "host": self.link.host,
            "domain": self.link.domain,
            "level": self.level,
            "score": self.score,
            "findings": [asdict(finding) for finding in self.findings],
        }


def analyze(text: str) -> Report:
    """Check one link without opening it. Raises InvalidLink if it is not a web link."""
    return _analyze(parse_link(text), depth=0)


def _analyze(link: Link, depth: int) -> Report:
    if not link.host:
        findings = [
            Finding(
                "dangerous-scheme",
                80,
                "Not a normal web link",
                f"{link.scheme}: links can run code or open files instead of visiting a site.",
            )
        ]
    else:
        findings = [finding for check in CHECKS for finding in check(link)]
        if depth < _MAX_REDIRECT_DEPTH:
            findings.extend(_check_forwarding(link, depth))
    findings.sort(key=lambda finding: -finding.points)
    return Report(link, min(100, sum(f.points for f in findings)), tuple(findings))


def _check_forwarding(link: Link, depth: int) -> Iterator[Finding]:
    """Find another link tucked inside this one, and check that link too."""
    worst = None
    for _, value in parse_qsl(link.query):
        if not value.lower().startswith(("http:", "https:", "//", "javascript:", "data:")):
            continue
        try:
            inner = parse_link(value)
        except InvalidLink:
            continue
        if inner.domain == link.domain:
            continue
        report = _analyze(inner, depth + 1)
        if worst is None or report.score > worst.score:
            worst = report

    if worst is None:
        return
    target = worst.link.host or f"a {worst.link.scheme}: link"
    if worst.level in ("medium", "high"):
        reason = worst.findings[0]
        yield Finding(
            "forwards-to-suspicious",
            worst.score,
            "May forward you to a suspicious link",
            f"It contains a link to {target}. {reason.title}: {reason.detail}",
        )
    else:
        yield Finding(
            "forwards",
            5,
            "May forward you to another site",
            f"It contains a link to {target}. Sign-in pages often do this legitimately.",
        )
