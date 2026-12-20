"""The warning-sign checks.

Each check takes a Link and yields a Finding for every problem it sees. To add
one, write a function here and put it in CHECKS at the bottom of the file.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Iterator, Optional
from urllib.parse import unquote

from .data import (
    BRANDS,
    DOCUMENT_EXTENSIONS,
    GENERIC_CC_TLDS,
    HOMOGLYPHS,
    NOT_TYPOS,
    OFFICIAL_DOMAINS,
    PROGRAM_EXTENSIONS,
    RISKY_TLDS,
    SCAM_WORDS,
    SHORTENERS,
    USER_CONTENT_HOSTS,
    USER_CONTENT_SUFFIXES,
    Brand,
)
from .link import Link


@dataclass(frozen=True)
class Finding:
    id: str
    points: int
    title: str
    detail: str


def check_userinfo(link: Link) -> Iterator[Finding]:
    if link.has_userinfo:
        yield Finding(
            "at-sign",
            40,
            "Hides the real site behind an @ sign",
            f"Browsers ignore everything before the @. This link really goes to {link.host}.",
        )


def check_ip_address(link: Link) -> Iterator[Finding]:
    if link.ip is None:
        return
    if link.ip_is_disguised:
        yield Finding(
            "disguised-ip",
            50,
            "Uses a disguised number address",
            f"The address is written in an unusual way to hide that it is {link.ip}.",
        )
    elif not link.is_local:
        yield Finding(
            "ip-address",
            35,
            "Uses a number instead of a name",
            "Real companies almost never send links to a bare IP address.",
        )


def check_imitation(link: Link) -> Iterator[Finding]:
    """Look for a trusted name being used by a site that does not belong to it."""
    if link.ip is not None or link.domain in OFFICIAL_DOMAINS:
        return
    found = [f for f in (_imitates(link, brand) for brand in BRANDS) if f]
    if found:
        yield max(found, key=lambda finding: finding.points)


def _imitates(link: Link, brand: Brand) -> Optional[Finding]:
    really = f"The site is actually {link.domain}, which is not a known {brand.name} site."

    for domain in brand.domains:
        if f".{domain}." in f".{link.subdomain}." or f".{domain}-" in f".{link.host}":
            return Finding(
                "brand-in-subdomain",
                50,
                f"Pretends to be {brand.name}",
                f'"{domain}" at the start of the address is only decoration. {really}',
            )

    name, key = link.name, brand.key
    plain, plain_key = _skeleton(name), _skeleton(key)
    tokens = re.split(r"[-_.]", name)
    plain_tokens = [_skeleton(token) for token in tokens]
    scam_words = SCAM_WORDS.intersection(tokens)

    if name == key:
        last = link.suffix.split(".")[-1]
        is_country = len(last) == 2 and last not in GENERIC_CC_TLDS | RISKY_TLDS
        return Finding(
            "brand-other-ending",
            10 if is_country or brand.common_word else 30,
            f"Uses the name {brand.name} with a different ending",
            f"{link.domain} is not on this tool's list of {brand.name} sites. It could be "
            "a regional site, or someone else using the name.",
        )

    if len(key) >= 4:
        for token, plain_token in zip([name, *tokens], [plain, *plain_tokens]):
            if plain_token == plain_key and token != key:
                return Finding(
                    "lookalike",
                    50,
                    f"Swaps letters to look like {brand.name}",
                    f'"{token}" is written to look like "{key}". {really}',
                )

    if key in tokens and (scam_words or not brand.common_word):
        return Finding(
            "brand-in-name",
            35,
            f"Puts {brand.name} in the name of an unrelated site",
            really,
        )

    for word in SCAM_WORDS:
        if plain in (plain_key + _skeleton(word), _skeleton(word) + plain_key):
            return Finding(
                "brand-in-name",
                35,
                f'Joins {brand.name} with the word "{word}"',
                really,
            )

    if len(key) >= 6 and name not in NOT_TYPOS and _one_edit_apart(plain, plain_key):
        return Finding(
            "typo",
            35,
            f"One letter away from {brand.name}",
            f'"{name}" is very close to "{key}". {really}',
        )

    sub_tokens = re.split(r"[-_.]", link.subdomain)
    if len(key) >= 4:
        for token in sub_tokens:
            if token != key and _skeleton(token) == plain_key:
                return Finding(
                    "lookalike",
                    40,
                    f"Swaps letters to look like {brand.name}",
                    f'"{token}" is written to look like "{key}". {really}',
                )
    sounds_official = bool(SCAM_WORDS.intersection(sub_tokens + tokens))
    if key in sub_tokens and (sounds_official or not brand.common_word):
        return Finding(
            "brand-in-subdomain",
            35 if sounds_official else 20,
            f"Mentions {brand.name} but belongs to another site",
            really,
        )
    return None


def check_foreign_letters(link: Link) -> Iterator[Finding]:
    if link.host.isascii():
        return
    for label in link.host.split("."):
        scripts = {_script(c) for c in label if c.isalpha()}
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            yield Finding(
                "mixed-alphabets",
                40,
                "Mixes letters from different alphabets",
                f'"{label}" combines English letters with lookalikes from another alphabet.',
            )
            return
    yield Finding(
        "foreign-letters",
        5,
        "Uses non-English letters",
        "This is normal for many languages, but check that the name is the one you expect.",
    )


def check_hidden_tricks(link: Link) -> Iterator[Finding]:
    if link.has_invisible:
        yield Finding(
            "invisible-characters",
            40,
            "Contains invisible characters",
            "Hidden characters can make a link look different from where it goes.",
        )
    if link.has_encoded_host:
        yield Finding(
            "encoded-host",
            30,
            "Scrambles the site name",
            f"The site name is written in code. Decoded, it is {link.host}.",
        )
    if link.has_backslash:
        yield Finding(
            "backslash",
            25,
            "Uses backslashes in the address",
            "Normal links never do this. It can trick people and filters about the real site.",
        )


def check_scam_words(link: Link) -> Iterator[Finding]:
    if link.ip is not None or link.domain in OFFICIAL_DOMAINS:
        return
    words = [w for w in re.split(r"[-_.]", link.host) if w in SCAM_WORDS]
    words = list(dict.fromkeys(words))
    if len(words) >= 2:
        quoted = ", ".join(f'"{word}"' for word in words)
        yield Finding(
            "scam-words",
            20,
            "Uses words meant to sound official or urgent",
            f"The site name includes {quoted}.",
        )


def check_shortener(link: Link) -> Iterator[Finding]:
    if link.domain in SHORTENERS:
        yield Finding(
            "shortener",
            20,
            "Hides its destination with a link shortener",
            "You cannot tell where this leads until it is opened.",
        )


def check_risky_ending(link: Link) -> Iterator[Finding]:
    if link.ip is None and "." in link.host:
        ending = link.host.rsplit(".", 1)[-1]
        if ending in RISKY_TLDS:
            yield Finding(
                "risky-ending",
                15,
                f"Ends in .{ending}",
                "Plenty of honest sites use this ending, but it is also popular with scammers.",
            )


def check_many_subdomains(link: Link) -> Iterator[Finding]:
    if link.ip is None and link.subdomain.count(".") >= 3:
        yield Finding(
            "many-subdomains",
            15,
            "Has an unusually long site name",
            f"Long names can push the real site, {link.domain}, out of view on phones.",
        )


def check_user_content(link: Link) -> Iterator[Finding]:
    if link.host in USER_CONTENT_HOSTS or (
        link.suffix in USER_CONTENT_SUFFIXES and link.host != link.suffix
    ):
        yield Finding(
            "user-content",
            5,
            "Anyone can publish here",
            "The hosting service is well known, but the page itself could be by anyone.",
        )


def check_program_download(link: Link) -> Iterator[Finding]:
    filename = unquote(link.path).rsplit("/", 1)[-1].lower()
    pieces = filename.split(".")
    if len(pieces) < 2 or pieces[-1] not in PROGRAM_EXTENSIONS:
        return
    if len(pieces) > 2 and pieces[-2].strip() in DOCUMENT_EXTENSIONS:
        yield Finding(
            "disguised-download",
            45,
            "Downloads a program disguised as a document",
            f"The file looks like a .{pieces[-2].strip()} but is really a .{pieces[-1]} program.",
        )
    else:
        yield Finding(
            "program-download",
            15,
            "Downloads a program",
            f"It points to a .{pieces[-1]} file. Only run it if you trust the source.",
        )


def check_connection(link: Link) -> Iterator[Finding]:
    if link.is_local:
        return
    if link.scheme == "http" and link.scheme_given:
        yield Finding(
            "no-https",
            10,
            "Not encrypted",
            "It uses http instead of https, so others on the network could read or change it.",
        )
    if link.port not in (None, 80, 443, 8080, 8443):
        yield Finding(
            "unusual-port",
            10,
            "Uses an unusual port",
            f"Public websites rarely need a port number like :{link.port}.",
        )


def _skeleton(text: str) -> str:
    """Reduce text so that names which look alike come out the same."""
    text = text.translate(HOMOGLYPHS)
    text = "".join(
        c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c)
    )
    text = text.replace("rn", "m").replace("vv", "w")
    return text.translate(str.maketrans("013457i", "oleastl"))


def _script(char: str) -> str:
    return unicodedata.name(char, "UNKNOWN").split()[0]


def _one_edit_apart(a: str, b: str) -> bool:
    """True if one added, missing, changed or swapped letter separates a and b."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) != len(b):
        short, long = sorted((a, b), key=len)
        return long[i + 1:] == short[i:]
    if a[i + 1:] == b[i + 1:]:
        return True
    return a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:]


CHECKS = (
    check_userinfo,
    check_ip_address,
    check_imitation,
    check_foreign_letters,
    check_hidden_tricks,
    check_scam_words,
    check_shortener,
    check_risky_ending,
    check_many_subdomains,
    check_user_content,
    check_program_download,
    check_connection,
)
