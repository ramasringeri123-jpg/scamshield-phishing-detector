"""
src/xray.py — Threat X-Ray

Goes beyond "is it spam?" and shows HOW a scam message works:

  1. Manipulation radar  — six psychological levers scored 0-100
  2. Attack chain        — Hook -> Pressure -> Ask -> Payload, with evidence
  3. What they want      — the concrete actions the sender is pushing for
  4. Link dissection     — every link split into parts and checked offline
                           (bare IP, shortener, lookalike/impersonated brand,
                           risky domain ending, no HTTPS, punycode, odd structure)
  5. Safe copy           — a "defanged" version that can be forwarded to report
                           the message without anyone being able to click it

Everything here is pure text analysis: no link is ever opened.
"""

import re
from urllib.parse import urlsplit

# --------------------------------------------------------------------------- tactics
TACTICS = {
    "urgency": {
        "label": "Urgency",
        "blurb": "Rushes you so you act before you think.",
        "patterns": [r"urgent(?:ly)?", r"immediately", r"right away", r"asap", r"hurry", r"act (?:fast|now)",
                     r"today", r"tonight", r"now", r"within \d+\s*(?:hours?|hrs?|minutes?|mins?|days?)",
                     r"\d+\s*(?:hours?|hrs)", r"expir(?:e|es|ed|ing|y)", r"last (?:chance|day|date|warning)",
                     r"final (?:notice|warning|reminder)", r"limited (?:time|period)", r"deadline", r"before it'?s too late"],
    },
    "fear": {
        "label": "Fear",
        "blurb": "Threatens a loss, a penalty or trouble with the law.",
        "patterns": [r"suspend(?:ed)?", r"block(?:ed)?", r"deactivat\w*", r"terminat\w*", r"lock(?:ed)?",
                     r"frozen", r"freez\w*", r"unauthori[sz]ed", r"unusual (?:activity|sign-?in|login|transaction)",
                     r"compromised", r"legal action", r"arrest(?:ed)?", r"digital arrest", r"warrant", r"penalty",
                     r"fine of", r"police", r"court", r"illegal", r"disconnect\w*", r"case (?:registered|filed)",
                     r"seized", r"cancel(?:l)?ed", r"warning", r"alert"],
    },
    "greed": {
        "label": "Greed",
        "blurb": "Dangles a prize, refund or easy money.",
        "patterns": [r"won", r"winner", r"win", r"prize", r"lottery", r"jackpot", r"reward", r"bonus", r"cashback",
                     r"refund", r"free", r"gift", r"congratulations", r"selected", r"lucky", r"claim",
                     r"double your", r"guaranteed (?:returns?|profit)", r"profit", r"airdrop", r"bitcoin", r"crypto",
                     r"earn (?:rs|₹|\d)", r"work from home", r"(?:rs\.?|inr|₹|\$|£)\s?\d[\d,]*"],
    },
    "authority": {
        "label": "Fake authority",
        "blurb": "Poses as a bank, company or government body you trust.",
        "patterns": [r"sbi", r"hdfc", r"icici", r"axis bank", r"kotak", r"rbi", r"reserve bank", r"paytm", r"phonepe",
                     r"google pay", r"gpay", r"amazon", r"flipkart", r"paypal", r"apple", r"microsoft", r"netflix",
                     r"whatsapp", r"instagram", r"facebook", r"irctc", r"uidai", r"aadhaar", r"income tax", r"customs",
                     r"cbi", r"trai", r"government", r"govt", r"bank", r"officer", r"department", r"courier",
                     r"fedex", r"dhl", r"blue ?dart", r"india post", r"electricity board", r"official"],
    },
    "data": {
        "label": "Data grab",
        "blurb": "Asks for codes, passwords or identity details.",
        "patterns": [r"otp", r"one[- ]time password", r"password", r"pin", r"cvv", r"card (?:number|details)",
                     r"account (?:number|details)", r"bank details", r"kyc", r"verify", r"verification",
                     r"aadhaar (?:number|details)", r"pan (?:card|number)", r"login", r"credentials", r"upi (?:id|pin)",
                     r"update your (?:details|kyc|account|pan)", r"confirm your"],
    },
    "action": {
        "label": "Push to act",
        "blurb": "Pushes you to click, call, pay or install something.",
        "patterns": [r"click", r"tap", r"call", r"dial", r"reply", r"text", r"download", r"install", r"apk",
                     r"visit", r"open (?:the )?link", r"scan (?:the )?qr", r"pay", r"transfer", r"send (?:money|rs|₹)",
                     r"link below", r"follow (?:the|this) link", r"log ?in"],
    },
}
_TACTIC_RE = {k: re.compile(r"(?<![\w])(?:" + "|".join(v["patterns"]) + r")(?![\w])", re.IGNORECASE)
              for k, v in TACTICS.items()}

# --------------------------------------------------------------------------- links
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
                  "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "v.gd", "bitly.com"}
SUSPICIOUS_TLDS = {"xyz", "top", "click", "link", "tk", "ml", "ga", "cf", "gq", "work", "loan", "zip", "mov",
                   "country", "kim", "rest", "support", "help", "live", "online", "site", "shop", "vip",
                   "club", "win", "cc", "icu", "buzz", "monster", "cyou", "sbs", "cfd", "lol"}
SECOND_LEVEL = {"co", "com", "gov", "org", "net", "ac", "edu", "bank", "nic", "res", "firm", "gen", "ind"}
BRANDS = {  # brand token -> (display name, official registered domains)
    "sbi": ("SBI", {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbicard.com"}),
    "hdfc": ("HDFC Bank", {"hdfcbank.com", "hdfc.bank.in", "hdfc.com", "hdfcbank.in"}),
    "icici": ("ICICI Bank", {"icicibank.com", "icici.bank.in", "icicidirect.com"}),
    "axisbank": ("Axis Bank", {"axisbank.com", "axis.bank.in"}),
    "kotak": ("Kotak", {"kotak.com", "kotak.bank.in", "kotaksecurities.com"}),
    "paytm": ("Paytm", {"paytm.com", "paytm.in", "paytmbank.com"}),
    "phonepe": ("PhonePe", {"phonepe.com"}),
    "amazon": ("Amazon", {"amazon.in", "amazon.com", "amzn.to", "amzn.in", "amazon.co.uk"}),
    "flipkart": ("Flipkart", {"flipkart.com", "fkrt.it"}),
    "paypal": ("PayPal", {"paypal.com", "paypal.me"}),
    "google": ("Google", {"google.com", "google.co.in", "g.co", "goo.gl", "youtube.com"}),
    "apple": ("Apple", {"apple.com", "icloud.com"}),
    "microsoft": ("Microsoft", {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"}),
    "netflix": ("Netflix", {"netflix.com"}),
    "whatsapp": ("WhatsApp", {"whatsapp.com", "wa.me"}),
    "instagram": ("Instagram", {"instagram.com"}),
    "facebook": ("Facebook", {"facebook.com", "fb.com", "fb.me"}),
    "irctc": ("IRCTC", {"irctc.co.in"}),
    "uidai": ("UIDAI / Aadhaar", {"uidai.gov.in"}),
    "aadhaar": ("UIDAI / Aadhaar", {"uidai.gov.in"}),
    "incometax": ("Income Tax Dept", {"incometax.gov.in"}),
    "indiapost": ("India Post", {"indiapost.gov.in"}),
}
_HOMOGLYPHS = [("0", "o"), ("3", "e"), ("5", "s"), ("$", "s"), ("@", "a"), ("4", "a"), ("rn", "m"), ("vv", "w")]

_TLD_ALT = r"(?:com|net|org|in|co|io|info|biz|app|me|ly|gl|to|us|uk|cc|ru|cn|pk|bd|xyz|top|click|link|online|site|live|shop|vip|club|win|tk|ml|ga|cf|gq|work|loan|support|help|icu|buzz|cyou|sbs|cfd|lol|sbi|gy|at|id|it|gd)"
URL_RE = re.compile(
    r"(?:https?://[^\s<>\"'{}|\\^`]+"
    r"|www\.[^\s<>\"'{}|\\^`]+"
    r"|(?<![\w@.-])(?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?/[^\s<>\"'{}|\\^`]*"
    r"|(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+" + _TLD_ALT + r"(?![\w-])(?:/[^\s<>\"'{}|\\^`]*)?)",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.IGNORECASE)
PHONE_RE = re.compile(r"(?<![\w+])(?:\+?\d[\d\s-]{8,15}\d)(?!\d)")
IP_RE = re.compile(r"^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$")

ASKS = [
    ("link", "Click a link", r"click|tap|visit|open (?:the )?link|link below|follow (?:the|this) link"),
    ("call", "Call or text a number", r"call|dial|whatsapp (?:us|me)|reply|text|sms"),
    ("secret", "Share an OTP, PIN or password", r"otp|one[- ]time password|password|\bpin\b|cvv|upi pin"),
    ("identity", "Hand over identity or bank details",
     r"kyc|aadhaar|\bpan\b|account (?:number|details)|card (?:number|details)|bank details|verify|update your"),
    ("money", "Pay or transfer money", r"\bpay\b|payment|transfer|deposit|fee|charges|send (?:money|rs|₹)"),
    ("install", "Install an app or file", r"download|install|\bapk\b|\.apk"),
]


# --------------------------------------------------------------------------- helpers
def _strip_trailing(url):
    while url and url[-1] in ".,;:!?)]}'\"":
        url = url[:-1]
    return url


def _registered_domain(host):
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) <= 3:
        return ".".join(labels[-3:]), ".".join(labels[-2:])
    if len(labels) >= 2:
        return ".".join(labels[-2:]), labels[-1]
    return host, ""


def _normalise_variants(text):
    base = text.lower()
    for a, b in _HOMOGLYPHS:
        base = base.replace(a, b)
    return {base.replace("1", "l"), base.replace("1", "i")}


def _find_brand(host, path):
    """Return (brand_key, how) where how is 'exact' | 'lookalike' | 'path', or (None, None)."""
    raw_tokens = [t for t in re.split(r"[.\-_]", host.lower()) if t]
    for variant_host, how in [(host.lower(), "exact")] + [(v, "lookalike") for v in _normalise_variants(host)]:
        tokens = [t for t in re.split(r"[.\-_]", variant_host) if t]
        for key in BRANDS:
            for tok in tokens:
                hit = key in tok if len(key) >= 5 else (tok.startswith(key) or tok.endswith(key))
                if hit:
                    # a lookalike only counts if the raw spelling didn't already contain the brand
                    if how == "lookalike" and any((key in t if len(key) >= 5 else (t.startswith(key) or t.endswith(key)))
                                                  for t in raw_tokens):
                        how = "exact"
                    return key, how
    p = path.lower()
    for key in BRANDS:
        if len(key) >= 4 and re.search(r"(?<![a-z])" + re.escape(key) + r"(?![a-z])", p):
            return key, "path"
    return None, None


def dissect_link(raw):
    """Split a link into parts and run offline safety checks on it."""
    has_scheme = bool(re.match(r"https?://", raw, re.IGNORECASE))
    parts = urlsplit(raw if has_scheme else "http://" + raw)
    scheme = parts.scheme.lower() if has_scheme else ""
    host = (parts.hostname or "").lower()
    path = raw[raw.lower().find(host) + len(host):] if host and host in raw.lower() else (parts.path or "")
    is_ip = bool(IP_RE.match(host))

    if is_ip:
        reg, tld = host, ""
        sub = ""
    else:
        reg, tld = _registered_domain(host)
        sub = host[: -len(reg)].rstrip(".") if host.endswith(reg) and host != reg else ""
    domain_name = reg[: -len(tld) - 1] if tld and reg.endswith("." + tld) else reg

    brand_key, how = (None, None) if is_ip else _find_brand(host, path)
    brand_name = BRANDS[brand_key][0] if brand_key else None
    official = brand_key is not None and reg in BRANDS[brand_key][1]
    impersonation = brand_key is not None and not official

    checks, critical = [], []

    def check(label, ok, detail, crit=False, warn_only=False, info=False):
        status = "info" if info else ("pass" if ok else ("warn" if warn_only else "fail"))
        checks.append({"label": label, "ok": ok, "status": status, "detail": detail})
        if crit and not ok:
            critical.append(detail)

    check("Uses a domain name", not is_ip,
          "Points to a bare IP address instead of a name." if is_ip else f"Domain: {reg}", crit=True)
    shortener = reg in URL_SHORTENERS or host in URL_SHORTENERS
    check("Shows where it really goes", not shortener,
          "A URL shortener hides the real destination." if shortener else "Not a shortened link.")
    if brand_key:
        if official:
            check(f"Genuine {brand_name} address", True, f"{reg} is an official {brand_name} domain.")
        elif how == "lookalike":
            check(f"Not imitating {brand_name}", False,
                  f"Lookalike spelling of {brand_name} on {reg}, which {brand_name} doesn't own.", crit=True)
        elif how == "path":
            check(f"Not imitating {brand_name}", False,
                  f"Mentions {brand_name} in the link, but the site is {reg}.", warn_only=True)
        else:
            check(f"Not imitating {brand_name}", False,
                  f"Uses the {brand_name} name, but the real site is {reg}, not {brand_name}.", crit=True)
    bad_tld = tld in SUSPICIOUS_TLDS
    check("Ordinary domain ending", not bad_tld,
          f".{tld} is a cheap ending that scam sites use a lot." if bad_tld else f".{tld or 'ip'} ending.",
          warn_only=True)
    check("Secure connection (https)", scheme == "https",
          "Uses https." if scheme == "https" else
          ("Uses plain http: anything you type can be read in transit." if scheme == "http"
           else "No https:// shown, so the connection type is unknown."),
          warn_only=True, info=scheme == "")
    odd = []
    if "xn--" in host:
        odd.append("punycode letters that can disguise another site")
    if "@" in raw.split("//", 1)[-1].split("/", 1)[0]:
        odd.append("an @ sign that hides the real address")
    if len(sub.split(".")) >= 3 and sub:
        odd.append("an unusually deep chain of subdomains")
    if host.count("-") >= 3 or len(host) > 40:
        odd.append("a long, hyphen-heavy name")
    has_at = "@" in raw.split("//", 1)[-1].split("/", 1)[0]
    check("Simple, readable address", not odd,
          ("Contains " + ", ".join(odd) + ".") if odd else "Nothing unusual in its structure.",
          crit="xn--" in host or has_at)

    flagged = [c for c in checks if c["status"] in {"fail", "warn"}]
    verdict = "dangerous" if critical else ("suspicious" if flagged else "clean")
    return {
        "raw": raw,
        "segments": {"scheme": (parts.scheme + "://") if has_scheme else "", "sub": (sub + ".") if sub else "",
                     "domain": domain_name, "tld": ("." + tld) if tld else "", "path": path},
        "host": host,
        "registered_domain": reg,
        "brand": brand_name if impersonation else None,
        "verdict": verdict,
        "checks": checks,
        "critical": critical,
    }


def _extract_links(text):
    found = []
    emails = [m.span() for m in EMAIL_RE.finditer(text)]
    for m in URL_RE.finditer(text):
        if any(a <= m.start() < b for a, b in emails):
            continue
        raw = _strip_trailing(m.group(0))
        if raw and raw.lower() not in {x["raw"].lower() for x in found}:
            found.append({"raw": raw, "start": m.start(), "end": m.start() + len(raw)})
    return found


def defang(text, links, emails):
    """Make links and emails unclickable: hxxps://evil[.]com, user[@]mail[.]com."""
    spans = [(l["start"], l["end"], "link") for l in links] + [(a, b, "email") for a, b in emails]
    spans.sort()
    out, pos = [], 0
    for start, end, kind in spans:
        if start < pos:
            continue
        piece = text[start:end]
        if kind == "link":
            piece = re.sub(r"^http", "hxxp", piece, flags=re.IGNORECASE)
            scheme_end = piece.find("://") + 3 if "://" in piece else 0
            host_end = piece.find("/", scheme_end)
            host_end = len(piece) if host_end == -1 else host_end
            piece = piece[:scheme_end] + piece[scheme_end:host_end].replace(".", "[.]") + piece[host_end:]
        else:
            piece = piece.replace("@", "[@]").replace(".", "[.]")
        out.append(text[pos:start])
        out.append(piece)
        pos = end
    out.append(text[pos:])
    return "".join(out)


# --------------------------------------------------------------------------- main entry
def analyze(text):
    text = text if isinstance(text, str) else ""
    links_found = _extract_links(text)
    links = [dissect_link(l["raw"]) for l in links_found]
    email_spans = [m.span() for m in EMAIL_RE.finditer(text)]
    emails = []
    for a, b in email_spans:
        address = text[a:b]
        domain = address.rsplit("@", 1)[-1].lower()
        reg = _registered_domain(domain)[0]
        key, how = _find_brand(domain, "")
        fake = BRANDS[key][0] if key and reg not in BRANDS[key][1] and how != "path" else None
        emails.append({"address": address, "domain": reg, "brand": fake})

    no_links = text
    for l in sorted(links_found, key=lambda x: -x["start"]):
        no_links = no_links[: l["start"]] + " " + no_links[l["end"]:]
    phones = []
    for m in PHONE_RE.finditer(no_links):
        digits = re.sub(r"\D", "", m.group(0))
        if 10 <= len(digits) <= 13 and m.group(0).strip() not in phones:
            phones.append(m.group(0).strip())

    # manipulation radar
    tactics = []
    for key, meta in TACTICS.items():
        terms = []
        for m in _TACTIC_RE[key].finditer(text):
            t = m.group(0)
            if t.lower() not in {x.lower() for x in terms}:
                terms.append(t)
        hits = len(terms)
        if key == "authority" and (any(l["brand"] for l in links) or any(e["brand"] for e in emails)):
            hits += 2
        if key == "action" and (links or phones):
            hits += 1
        score = 0 if hits == 0 else min(100, 35 + 22 * (hits - 1))
        tactics.append({"key": key, "label": meta["label"], "blurb": meta["blurb"], "score": score, "terms": terms[:6]})
    t = {x["key"]: x for x in tactics}

    # what they want
    low = text.lower()
    asks = []
    for key, label, pattern in ASKS:
        hit = re.search(pattern, low) is not None
        if key == "link" and links:
            hit = True
        if key == "call" and phones:
            hit = hit or True
        if hit:
            asks.append({"key": key, "label": label})

    # attack chain
    payload_bits = [f"{len(links)} link{'s' if len(links) != 1 else ''}"] if links else []
    if phones:
        payload_bits.append(f"{len(phones)} phone number{'s' if len(phones) != 1 else ''}")
    if any(a["key"] == "install" for a in asks):
        payload_bits.append("a file to install")
    chain = [
        {"stage": "hook", "title": "Hook", "text": "Grabs attention with a reward or a threat.",
         "found": bool(t["greed"]["terms"] or t["fear"]["terms"] or t["authority"]["terms"]),
         "evidence": (t["greed"]["terms"] + t["fear"]["terms"] + t["authority"]["terms"])[:4]},
        {"stage": "pressure", "title": "Pressure", "text": "Takes away your time to think.",
         "found": bool(t["urgency"]["terms"]), "evidence": t["urgency"]["terms"][:4]},
        {"stage": "ask", "title": "Ask", "text": "Asks for your data, codes or money.",
         "found": any(a["key"] in {"secret", "identity", "money"} for a in asks),
         "evidence": [a["label"] for a in asks if a["key"] in {"secret", "identity", "money"}]},
        {"stage": "payload", "title": "Payload", "text": "Gives you a way to act on it right now.",
         "found": bool(payload_bits), "evidence": payload_bits},
    ]

    critical = [c for l in links for c in l["critical"]]
    impersonating = sorted({l["brand"] for l in links if l["brand"]} | {e["brand"] for e in emails if e["brand"]})
    return {
        "tactics": tactics,
        "chain": chain,
        "chain_complete": all(c["found"] for c in chain),
        "asks": asks,
        "links": links,
        "phones": phones,
        "emails": emails,
        "impersonating": impersonating,
        "critical": critical,
        "defanged": defang(text, links_found, email_spans),
    }
