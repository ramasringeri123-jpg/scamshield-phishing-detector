"""
src/feature_extraction.py  —  Member 3 (Feature Architect)

Regex Context Heuristic Engine.
Scans the RAW message (before cleaning, so links are still intact) for
structural and psychological red flags and returns a 0-100 heuristic score.

Rules (each rule category adds its penalty once):
    Urgency keywords ............ +25
    Financial bait .............. +20
    Raw IP address URL .......... +35
    URL shortener ............... +20
"""

import re

URGENCY_KEYWORDS = ["urgent", "immediately", "suspended", "blocked",
                    "action required", "warning", "alert"]
FINANCIAL_BAIT_KEYWORDS = ["lottery", "winner", "cash prize", "claim your",
                           "free money", "bitcoin"]
URL_SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly"]

URGENCY_PENALTY = 25
FINANCIAL_PENALTY = 20
RAW_IP_PENALTY = 35
SHORTENER_PENALTY = 20


def _keyword_regex(words):
    return re.compile(r"\b(" + "|".join(re.escape(w) for w in words) + r")\b",
                      re.IGNORECASE)


URGENCY_REGEX = _keyword_regex(URGENCY_KEYWORDS)
FINANCIAL_REGEX = _keyword_regex(FINANCIAL_BAIT_KEYWORDS)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_IP = rf"{_OCTET}(?:\.{_OCTET}){{3}}"
# A raw IP counts as a LINK only if it looks like one:
#   http://45.77.12.9  |  45.77.12.9/invoice  |  45.77.12.9:8080
# so version numbers ("Python 3.10.12.1") and times ("10.30.45.2") are ignored.
RAW_IP_REGEX = re.compile(
    rf"(?:https?://{_IP}(?![\d.])(?::\d+)?(?:/\S*)?"
    rf"|(?<![\w.]){_IP}(?![\d.])(?::\d+(?:/\S*)?|/\S*))",
    re.IGNORECASE,
)
# bit.ly/abc, www.tinyurl.com/x  — but not "habit.ly" or "t.com"
SHORTENER_REGEX = re.compile(
    r"(?<![\w.-])(?:https?://)?(?:www\.)?(?:" + "|".join(re.escape(s) for s in URL_SHORTENERS) + r")(?![\w-])(?:/\S*)?",
    re.IGNORECASE,
)


def _unique(matches):
    seen, out = set(), []
    for m in matches:
        key = m.lower()
        if key not in seen:
            seen.add(key)
            out.append(m)
    return out


def analyze_context(text):
    """Return {"flags": [...], "heuristic_score": 0-100, "matches": {...}}.

    `flags`            human-readable red flags (shown in the UI)
    `heuristic_score`  capped penalty sum, 0-100
    `matches`          exact matched strings per category (used to
                       highlight the evidence inside the message)
    """
    if not isinstance(text, str):
        text = ""

    flags = []
    risk_penalty = 0
    matches = {"urgency": [], "financial": [], "raw_ip": [], "shortener": []}

    urgency = _unique(m.group(0) for m in URGENCY_REGEX.finditer(text))
    if urgency:
        risk_penalty += URGENCY_PENALTY
        matches["urgency"] = urgency
        flags.append(f"⚠️ Artificial urgency / pressure tactics: {', '.join(repr(u) for u in urgency)} (+{URGENCY_PENALTY})")

    financial = _unique(m.group(0) for m in FINANCIAL_REGEX.finditer(text))
    if financial:
        risk_penalty += FINANCIAL_PENALTY
        matches["financial"] = financial
        flags.append(f"💰 Financial bait / reward lure: {', '.join(repr(f) for f in financial)} (+{FINANCIAL_PENALTY})")

    raw_ips = _unique(m.group(0) for m in RAW_IP_REGEX.finditer(text))
    if raw_ips:
        risk_penalty += RAW_IP_PENALTY
        matches["raw_ip"] = raw_ips
        flags.append(f"🌐 Link points to a raw IP address instead of a domain: {', '.join(raw_ips)} (+{RAW_IP_PENALTY})")

    shorteners = _unique(m.group(0) for m in SHORTENER_REGEX.finditer(text))
    if shorteners:
        risk_penalty += SHORTENER_PENALTY
        matches["shortener"] = shorteners
        flags.append(f"🔗 URL shortener hides the real destination: {', '.join(shorteners)} (+{SHORTENER_PENALTY})")

    return {
        "flags": flags,
        "heuristic_score": min(risk_penalty, 100),
        "matches": matches,
    }


if __name__ == "__main__":
    for sample in [
        "Hey, are we still meeting at the library at 5 for the DBMS assignment?",
        "URGENT: Your SBI account is suspended. Verify immediately at bit.ly/sbi-kyc",
        "Invoice #4471 attached. Download here: http://45.77.12.9/invoice.pdf",
    ]:
        print(sample, "\n ->", analyze_context(sample), "\n")
