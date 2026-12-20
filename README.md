# PhishTell

[![Tests](https://github.com/trevonakesh/phishTell/actions/workflows/tests.yml/badge.svg)](https://github.com/trevonakesh/phishTell/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Spot the tells in a suspicious link.**

Check a link for phishing warning signs **without opening it**, and find out why it looks
suspicious in plain English.

```
> phishtell "http://paypal.com.login-check.xyz/verify"

HIGH RISK  (score 75/100)
  Link:     http://paypal.com.login-check.xyz/verify
  Goes to:  paypal.com.login-check.xyz
  Owned by: whoever registered login-check.xyz

  [+50] Pretends to be PayPal
       "paypal.com" at the start of the address is only decoration. The site
       is actually login-check.xyz, which is not a known PayPal site.
  ...
  Do not open it. If it claims to be a company, go to their site yourself.
```

- **Private.** Everything runs on your computer. Links are never opened or sent anywhere.
- **Explains itself.** Every warning says what is wrong and how much it counts.
- **No dependencies.** It only needs Python 3.10 or newer.

## Use it

```
git clone https://github.com/trevonakesh/phishTell.git
cd phishTell
python -m phishtell "https://example.com"
```

Put quotes around the link. Run it with no link and it will ask you to paste one.

To get a `phishtell` command that works from any folder (this needs Git):

```
python -m pip install git+https://github.com/trevonakesh/phishTell.git
```

| Option | What it does |
| --- | --- |
| `--file links.txt` | Check a list of links, one per line (`-` for standard input) |
| `--json` | Print results as JSON for other programs |
| `--fail-on high` | Exit with code 1 if any link is at this level (`low`, `medium`, `high`) or above |
| `--no-color` | Turn off colors |

Exit codes: `0` finished, `1` a link reached the `--fail-on` level, `2` something could not
be checked.

From Python:

```python
from phishtell import analyze

report = analyze("https://paypa1.com")
print(report.level, report.score, [finding.title for finding in report.findings])
```

## What it looks for

- Names that imitate well-known companies: swapped letters (`paypa1.com`), lookalike letters
  from other alphabets, typos, and real names used as decoration (`paypal.com.example.xyz`)
- Tricks that hide the real site: `@` signs, backslashes, invisible characters, encoded
  names, and disguised IP addresses
- Links that forward to another suspicious link
- Link shorteners, program downloads, and programs disguised as documents
- Weaker signs, such as risky endings, missing encryption, and urgent-sounding words

## What it cannot do

**"No warning signs found" does not mean a link is safe.** PhishTell only reads the text of a
link, so it cannot tell when:

- a normal-looking site has been hacked, or a scam site has an ordinary name
- a brand being imitated is not on its list in [`data.py`](phishtell/data.py)
- a short link leads somewhere bad, because it never opens the link to find out

It can also flag honest sites. The score is a rule of thumb, not a probability. It uses a
short built-in list of country endings, so the "Owned by" line can be wrong for rare ones.

## Contributing

Everyone is welcome, including first-time contributors. Good places to start:

- [Report a missed scam or a false alarm](https://github.com/trevonakesh/phishTell/issues/new/choose)
- Add a company that scammers imitate, which takes one line in [`data.py`](phishtell/data.py)
- Improve an explanation so it is easier to understand

[CONTRIBUTING.md](CONTRIBUTING.md) walks through making a change. Please also read the
[code of conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE)
