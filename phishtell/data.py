"""Lists the checks rely on. Most contributions only need to touch this file."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Brand:
    """A company that scammers like to imitate."""

    name: str
    key: str  # how the name is written in a domain
    domains: frozenset[str]  # registrable domains the company really uses
    common_word: bool = False  # also an ordinary word, so match it more carefully


def _brand(name: str, key: str, domains: str, common_word: bool = False) -> Brand:
    return Brand(name, key, frozenset(domains.split()), common_word)


BRANDS = (
    _brand("Adobe", "adobe", "adobe.com adobelogin.com"),
    _brand(
        "Amazon",
        "amazon",
        "amazon.com amazon.co.uk amazon.de amazon.fr amazon.it amazon.es amazon.nl "
        "amazon.se amazon.pl amazon.ca amazon.com.mx amazon.com.br amazon.in "
        "amazon.co.jp amazon.com.au amazon.sg amazon.ae amazon.jobs amazon.dev "
        "amazonaws.com amzn.to",
        common_word=True,
    ),
    _brand("American Express", "americanexpress", "americanexpress.com"),
    _brand("Apple", "apple", "apple.com", common_word=True),
    _brand("Apple ID", "appleid", "apple.com"),
    _brand("Bank of America", "bankofamerica", "bankofamerica.com"),
    _brand("Binance", "binance", "binance.com binance.us"),
    _brand("Chase", "chase", "chase.com", common_word=True),
    _brand("Coinbase", "coinbase", "coinbase.com"),
    _brand("DHL", "dhl", "dhl.com dhl.de"),
    _brand(
        "Discord",
        "discord",
        "discord.com discord.gg discord.gift discordapp.com discord.dev",
        common_word=True,
    ),
    _brand("DocuSign", "docusign", "docusign.com docusign.net"),
    _brand("Dropbox", "dropbox", "dropbox.com dropboxusercontent.com"),
    _brand(
        "eBay",
        "ebay",
        "ebay.com ebay.co.uk ebay.de ebay.fr ebay.it ebay.es ebay.ca ebay.com.au",
    ),
    _brand("Facebook", "facebook", "facebook.com fb.com fb.me facebookmail.com"),
    _brand("FedEx", "fedex", "fedex.com"),
    _brand("GitHub", "github", "github.com github.io githubusercontent.com github.dev"),
    _brand(
        "Google",
        "google",
        "google.com google.co.uk google.de google.fr google.it google.es google.nl "
        "google.ca google.co.in google.com.au google.co.jp google.com.br google.dev "
        "google-analytics.com googleusercontent.com googleapis.com gmail.com goo.gl "
        "forms.gle",
    ),
    _brand("iCloud", "icloud", "icloud.com"),
    _brand("Instagram", "instagram", "instagram.com"),
    _brand("LinkedIn", "linkedin", "linkedin.com lnkd.in"),
    _brand("MetaMask", "metamask", "metamask.io"),
    _brand(
        "Microsoft",
        "microsoft",
        "microsoft.com microsoftonline.com live.com office.com office365.com "
        "sharepoint.com windows.com azure.com msn.com 1drv.ms",
    ),
    _brand("Netflix", "netflix", "netflix.com"),
    _brand("Outlook", "outlook", "outlook.com", common_word=True),
    _brand("PayPal", "paypal", "paypal.com paypal.me paypalobjects.com"),
    _brand("Reddit", "reddit", "reddit.com redd.it"),
    _brand("Roblox", "roblox", "roblox.com"),
    _brand("Spotify", "spotify", "spotify.com"),
    _brand(
        "Steam",
        "steam",
        "steampowered.com steamcommunity.com steamgames.com",
        common_word=True,
    ),
    _brand("Steam Community", "steamcommunity", "steamcommunity.com"),
    _brand("Telegram", "telegram", "telegram.org t.me", common_word=True),
    _brand("TikTok", "tiktok", "tiktok.com"),
    _brand("Twitch", "twitch", "twitch.tv"),
    _brand("USPS", "usps", "usps.com"),
    _brand("Venmo", "venmo", "venmo.com"),
    _brand("Walmart", "walmart", "walmart.com"),
    _brand("Wells Fargo", "wellsfargo", "wellsfargo.com"),
    _brand("WhatsApp", "whatsapp", "whatsapp.com whatsapp.net wa.me"),
    _brand("YouTube", "youtube", "youtube.com youtu.be"),
)

OFFICIAL_DOMAINS = frozenset(domain for brand in BRANDS for domain in brand.domains)

# Real words and companies that are one letter away from a brand above.
NOT_TYPOS = frozenset(
    "cloud discard finance goggle papal paypay switch twitchy".split()
)

# Words scammers put in a domain to make it sound official or urgent.
SCAM_WORDS = frozenset(
    "account accounts airdrop alert auth billing bonus claim confirm customer delivery gift giveaway "
    "invoice login logon nitro password payment prize recover recovery refund reward rewards "
    "secure security service signin support tracking unlock unusual update validate "
    "verification verify wallet webscr winner".split()
)

# Endings that are cheap or free to register in bulk and show up often in abuse reports.
RISKY_TLDS = frozenset(
    "bond buzz cf cfd click country cyou ga gq icu link live loan lol men mom monster "
    "mov quest rest sbs shop stream tk top vip work xyz zip ml".split()
)

# Two-letter endings that are mostly used as general endings, not for one country.
GENERIC_CC_TLDS = frozenset("ai cc co fm gg io is la ly me sh to tv ws".split())

# Link shorteners hide the real destination.
SHORTENERS = frozenset(
    "adf.ly amzn.to bit.ly bl.ink buff.ly cutt.ly goo.gl is.gd lnkd.in ow.ly "
    "rb.gy rebrand.ly s.id shorturl.at shorte.st t.co t.ly tiny.cc tinyurl.com "
    "trib.al v.gd".split()
)

# Places where anyone can publish a page under a well-known name.
USER_CONTENT_HOSTS = frozenset(
    "docs.google.com drive.google.com sites.google.com forms.gle".split()
)
USER_CONTENT_SUFFIXES = frozenset(
    "blogspot.com firebaseapp.com fly.dev github.io gitlab.io glitch.me herokuapp.com "
    "netlify.app ngrok-free.app ngrok.io onrender.com pages.dev r2.dev replit.app "
    "surge.sh trycloudflare.com vercel.app web.app weebly.com wixsite.com "
    "wordpress.com workers.dev".split()
)

# Country endings made of two parts. This is a short list, not the full Public Suffix List.
TWO_PART_SUFFIXES = frozenset(
    "ac.uk co.uk gov.uk org.uk me.uk com.au net.au org.au gov.au edu.au co.nz org.nz "
    "govt.nz co.jp ne.jp or.jp ac.jp go.jp co.kr or.kr com.br net.br org.br gov.br "
    "com.mx org.mx gob.mx com.ar com.co com.pe com.ve com.cn net.cn org.cn gov.cn "
    "com.hk com.tw com.sg com.my com.ph com.vn com.pk com.bd co.in net.in org.in "
    "gov.in ac.in co.id or.id go.id co.th co.za org.za gov.za com.ng gov.ng com.gh "
    "co.ke com.eg com.sa com.tr gov.tr com.ua co.il com.pl com.pt com.es "
    "com.jm gov.jm com.tt".split()
)

PROGRAM_EXTENSIONS = frozenset(
    "apk bat cmd dmg exe hta iso jar lnk msi pkg ps1 scr vbs".split()
)
DOCUMENT_EXTENSIONS = frozenset(
    "csv doc docx gif jpeg jpg mp3 mp4 pdf png ppt pptx txt xls xlsx zip".split()
)

# Link types that can run code or open local files instead of visiting a website.
DANGEROUS_SCHEMES = frozenset("data file javascript ms-msdt search-ms vbscript".split())

# Letters from other alphabets that look like English letters.
HOMOGLYPHS = str.maketrans(
    {
        # Cyrillic
        "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "һ": "h", "і": "i",
        "ј": "j", "к": "k", "ӏ": "l", "м": "m", "н": "h", "о": "o", "р": "p",
        "ԛ": "q", "ѕ": "s", "т": "t", "у": "y", "ѵ": "v", "ԝ": "w", "х": "x",
        # Greek
        "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
        "τ": "t", "υ": "u", "χ": "x",
        # Latin letters that do not break down into a plain letter plus an accent
        "ı": "i", "ł": "l", "ø": "o", "đ": "d", "ɡ": "g", "ɑ": "a", "ʟ": "l",
    }
)
