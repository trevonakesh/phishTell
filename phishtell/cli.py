"""The command-line interface."""

from __future__ import annotations

import argparse
import json
import locale
import os
import sys
import textwrap
from typing import Iterable, Optional, Sequence

from . import __version__
from .analyzer import LEVELS, Report, analyze
from .link import InvalidLink, to_ascii

_HEADLINES = {
    "none": "NO WARNING SIGNS FOUND",
    "low": "LOW RISK",
    "medium": "MEDIUM RISK",
    "high": "HIGH RISK",
}
_COLORS = {"none": "32", "low": "36", "medium": "33", "high": "31"}
_ADVICE = {
    "none": "This is not a guarantee. If you did not expect the link, check with the sender.",
    "low": "Probably fine if you expected it. Otherwise, check with the sender first.",
    "medium": "Be careful. Type the company's address yourself instead of using this link.",
    "high": "Do not open it. If it claims to be a company, go to their site yourself.",
}


def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # never crash on letters a console cannot show
            stream.reconfigure(errors="backslashreplace")

    args = _build_parser().parse_args(argv)
    try:
        links = _collect_links(args)
    except (OSError, UnicodeError) as error:
        print(f"phishtell: could not read {args.file}: {error}", file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        return 2
    if not links:
        print("phishtell: no links to check", file=sys.stderr)
        return 2

    reports: list[Report] = []
    output: list[dict] = []
    failed = False
    color = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
    for text in links:
        try:
            report = analyze(text)
        except InvalidLink as error:
            failed = True
            output.append({"link": text, "error": str(error)})
            if not args.json:
                print(f"phishtell: {_printable(text)}: {error}", file=sys.stderr)
            continue
        reports.append(report)
        output.append(report.to_dict())
        if not args.json:
            print(format_report(report, color))

    if args.json:
        print(json.dumps(output, indent=2))
    if failed:
        return 2
    if args.fail_on:
        limit = LEVELS.index(args.fail_on)
        return int(any(LEVELS.index(report.level) >= limit for report in reports))
    return 0


def format_report(report: Report, color: bool = False) -> str:
    link = report.link
    headline = f"{_HEADLINES[report.level]}  (score {report.score}/100)"
    if color:
        headline = f"\033[1;{_COLORS[report.level]}m{headline}\033[0m"

    lines = ["", headline, f"  Link:     {_printable(link.original)}"]
    if link.host:
        destination = _printable(link.host)
        if not link.host.isascii():
            destination += f"  ({to_ascii(link.host)})"
        lines.append(f"  Goes to:  {destination}")
        if link.domain != link.host:
            lines.append(f"  Owned by: whoever registered {_printable(link.domain)}")
    for finding in report.findings:
        lines += ["", f"  [+{finding.points}] {_printable(finding.title)}"]
        lines += _wrap(finding.detail, "       ")
    lines += ["", *_wrap(_ADVICE[report.level], "  ")]
    return "\n".join(lines)


def _wrap(text: str, indent: str) -> Iterable[str]:
    return textwrap.wrap(
        _printable(text), 78, initial_indent=indent, subsequent_indent=indent
    )


def _printable(text: str) -> str:
    """Show control and invisible characters as codes so a link cannot alter the screen."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in text)


def _collect_links(args: argparse.Namespace) -> list[str]:
    links = list(args.links)
    if args.file == "-":
        links += _clean_lines(_decode(sys.stdin.buffer.read()))
    elif args.file:
        with open(args.file, "rb") as file:
            links += _clean_lines(_decode(file.read()))
    elif not links:
        if sys.stdin.isatty():
            links = _clean_lines([input("Paste a link to check: ")])
        else:
            links = _clean_lines(_decode(sys.stdin.buffer.read()))
    return links


def _decode(data: bytes) -> list[str]:
    """Read text as UTF-8, or as whatever older Windows programs may have written."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16").splitlines()
    try:
        return data.decode("utf-8-sig").splitlines()
    except UnicodeDecodeError:
        encoding = locale.getpreferredencoding(False)
        return data.decode(encoding, errors="replace").splitlines()


def _clean_lines(lines: Iterable[str]) -> list[str]:
    stripped = (line.strip() for line in lines)
    return [line for line in stripped if line and not line.startswith("#")]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishtell",
        description="Check links for warning signs without opening them.",
        epilog="Put quotes around links, because characters like & mean something to "
        "your terminal. With no links, phishtell asks you to paste one.",
    )
    parser.add_argument("links", nargs="*", metavar="LINK", help="link to check")
    parser.add_argument(
        "-f", "--file", help="read links from a file, one per line (- for standard input)"
    )
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    parser.add_argument(
        "--fail-on",
        choices=LEVELS[1:],
        help="exit with code 1 if any link is at this level or above",
    )
    parser.add_argument("--no-color", action="store_true", help="turn off colors")
    parser.add_argument("--version", action="version", version=f"phishtell {__version__}")
    return parser
