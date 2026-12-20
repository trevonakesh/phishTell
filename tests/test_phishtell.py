import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from phishtell import InvalidLink, analyze, parse_link
from phishtell.cli import main


def ids(link):
    return {finding.id for finding in analyze(link).findings}


class OrdinaryLinks(unittest.TestCase):
    """False alarms make people ignore the tool, so these matter most."""

    def test_no_warnings(self):
        for link in (
            "https://www.google.com/search?q=cats",
            "https://accounts.google.com/signin",
            "https://www.paypal.com/signin",
            "https://www.amazon.co.uk/gp/help",
            "https://github.com/python/cpython",
            "https://en.wikipedia.org/wiki/Phishing",
            "https://www.bbc.co.uk/news",
            "https://medium.com/@someone/a-post",
            "https://example.com/paypal",
            "https://www.cloud.com",
            "https://finance.yahoo.com",
            "https://switch.com",
            "https://goggle.com",
            "https://twitchy.com",
            "https://pineapple.com",
            "https://startups.com",
            "https://car-chase.com",
            "example.com:8080/path",
            "http://localhost:3000",
            "http://192.168.1.1/",
        ):
            with self.subTest(link=link):
                self.assertEqual(analyze(link).findings, ())

    def test_at_most_low(self):
        for link in (
            "https://www.google.pt",
            "https://python.github.io/peps/",
            "https://münchen.de",
            "https://例え.jp",
            "https://bit.ly/abc",
            "https://docs.google.com/document/d/1",
            "https://accounts.google.com/o/oauth2/auth?redirect_uri=https://example.com/cb",
            "https://github.com/a/b/releases/download/v1/setup.exe",
            "http://example.com",
        ):
            with self.subTest(link=link):
                self.assertIn(analyze(link).level, ("none", "low"))


class Imitation(unittest.TestCase):
    def test_lookalike_letters(self):
        for link in (
            "https://paypa1.com",
            "https://paypai.com",
            "https://g00gle.com",
            "https://rnicrosoft.com",
            "https://linkedln.com",
            "https://p\u0430ypal.com",  # Cyrillic a
            "https://xn--pypal-4ve.com",  # the same, as computers write it
            "https://\u0430\u0440\u0440\u04cf\u0435.com",  # "apple", all Cyrillic
            "https://paypa1-login.com",
        ):
            with self.subTest(link=link):
                self.assertIn("lookalike", ids(link))
                self.assertEqual(analyze(link).level, "high")

    def test_real_domain_used_as_subdomain(self):
        self.assertEqual(analyze("https://coinbase.com-login.net").level, "high")
        report = analyze("https://paypal.com.login-check.xyz/")
        self.assertEqual(report.level, "high")
        self.assertEqual(report.link.domain, "login-check.xyz")
        self.assertEqual(report.findings[0].id, "brand-in-subdomain")

    def test_brand_in_name(self):
        for link in (
            "https://paypal-login.com",
            "https://paypallogin.com",
            "https://secureapple.com",
            "https://chase-verify.com",
            "https://appleid-verify.com",
            "https://discord-nitro.gift",
            "https://amazon-prize.shop",
            "https://netflix-billing.web.app",
        ):
            with self.subTest(link=link):
                self.assertIn("brand-in-name", ids(link))

    def test_typos(self):
        for link in ("https://gogle.com", "https://facebok.com", "https://netflxi.com",
                     "https://steamcommunnity.com"):
            with self.subTest(link=link):
                self.assertIn("typo", ids(link))

    def test_brand_with_other_ending(self):
        self.assertEqual(analyze("https://paypal.xyz").level, "medium")


class Tricks(unittest.TestCase):
    def test_at_sign(self):
        report = analyze("https://www.paypal.com@evil.example/login")
        self.assertIn("at-sign", {f.id for f in report.findings})
        self.assertEqual(report.link.host, "evil.example")

    def test_backslash_is_read_like_a_browser(self):
        report = analyze("https://evil.example\\@paypal.com")
        self.assertEqual(report.link.host, "evil.example")
        self.assertIn("backslash", {f.id for f in report.findings})

    def test_ip_addresses(self):
        self.assertIn("ip-address", ids("https://93.184.216.34/login"))
        self.assertIn("ip-address", ids("https://[2606:4700::1111]/"))
        for disguised in ("1572395042", "0x5d.0xb8.0xd8.0x22", "0135.0270.0330.042"):
            with self.subTest(disguised=disguised):
                report = analyze(f"https://{disguised}/")
                self.assertEqual(report.link.host, "93.184.216.34")
                self.assertEqual(report.level, "high")

    def test_invisible_and_encoded(self):
        self.assertIn("invisible-characters", ids("https://exam\u200bple.com"))
        self.assertIn("encoded-host", ids("https://%65xample.com"))

    def test_forwarding(self):
        bad = "https://www.google.com/url?q=https%3A%2F%2Fpaypa1.com%2Flogin"
        self.assertEqual(analyze(bad).level, "high")
        self.assertIn("forwards-to-suspicious", ids(bad))

    def test_deeply_nested_forwarding_stops(self):
        from urllib.parse import quote

        link = "https://a0.example"
        for n in range(1, 8):
            link = f"https://a{n}.example{n}/?u={quote(link, safe='')}"
        analyze(link)

    def test_downloads(self):
        self.assertIn("disguised-download", ids("https://example.com/invoice.pdf.exe"))
        self.assertIn("program-download", ids("https://example.com/setup.msi"))

    def test_dangerous_schemes(self):
        for link in ("javascript:alert(1)", "java\tscript:alert(1)", "data:text/html,hi"):
            with self.subTest(link=link):
                self.assertEqual(analyze(link).level, "high")

    def test_other_signs(self):
        self.assertIn("scam-words", ids("https://secure-account-verify.com"))
        self.assertIn("many-subdomains", ids("https://a.b.c.d.example.com"))
        self.assertIn("unusual-port", ids("https://example.com:4444"))
        self.assertIn("no-https", ids("http://example.com"))


class Parsing(unittest.TestCase):
    def test_domains(self):
        for host, domain in (
            ("www.example.com", "example.com"),
            ("a.b.example.co.uk", "example.co.uk"),
            ("me.github.io", "me.github.io"),
            ("github.io", "github.io"),
            ("EXAMPLE.com.", "example.com"),
        ):
            with self.subTest(host=host):
                self.assertEqual(parse_link(f"https://{host}/").domain, domain)

    def test_defanged(self):
        self.assertEqual(parse_link("hxxps://evil[.]example/x").host, "evil.example")

    def test_broken_punycode_does_not_crash(self):
        parse_link("https://xn--a9999999999999999999999.com")

    def test_sloppy_slashes(self):
        for link in ("https:example.com", "https:/example.com", "//example.com"):
            with self.subTest(link=link):
                self.assertEqual(parse_link(link).host, "example.com")

    def test_rejects_non_links(self):
        for text in (
            "", "   ", "hello", "hello world.", "https://", "mailto:a@b.com", "ftp://a.com",
            "https://a..com", "https://a.com:99999", "https://[::1", "https://999.1.1.1",
            "https://a b.com", "https://a%2fb.com",
        ):
            with self.subTest(text=text), self.assertRaises(InvalidLink):
                parse_link(text)


class CommandLine(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes(self):
        self.assertEqual(self.run_cli("https://paypa1.com")[0], 0)
        self.assertEqual(self.run_cli("--fail-on", "high", "https://paypa1.com")[0], 1)
        self.assertEqual(self.run_cli("--fail-on", "high", "https://example.com")[0], 0)
        self.assertEqual(self.run_cli("nonsense")[0], 2)
        self.assertEqual(self.run_cli("--file", "does-not-exist.txt")[0], 2)

    def test_json(self):
        _, out, _ = self.run_cli("--json", "https://paypa1.com", "nonsense")
        bad, invalid = json.loads(out)
        self.assertEqual(bad["level"], "high")
        self.assertIn("error", invalid)

    def test_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "links.txt"
            path.write_text("\ufeffhttps://a.com\n\n# note\nhttps://b.com\n", "utf-8")
            _, out, _ = self.run_cli("--json", "--file", str(path))
        self.assertEqual([r["host"] for r in json.loads(out)], ["a.com", "b.com"])

    def test_text_encodings(self):
        text = "https://p\u0430ypal.com\r\n"  # Cyrillic a
        for encoding in ("utf-8", "utf-8-sig", "utf-16"):
            stdin = io.TextIOWrapper(io.BytesIO(text.encode(encoding)), encoding="cp1252")
            with self.subTest(encoding=encoding), mock.patch("sys.stdin", stdin):
                _, out, _ = self.run_cli("--json", "--file", "-")
                self.assertEqual(json.loads(out)[0]["level"], "high")

    def test_never_claims_a_link_is_safe(self):
        _, out, _ = self.run_cli("https://example.com")
        self.assertIn("NO WARNING SIGNS FOUND", out)
        self.assertIn("not a guarantee", out)

    def test_link_cannot_send_terminal_codes(self):
        _, out, _ = self.run_cli("https://example.com/\x1b[2J\u202e")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)


if __name__ == "__main__":
    unittest.main()
