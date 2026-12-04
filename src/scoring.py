"""
src/scoring.py  —  Member 3 (Feature Architect)

Hybrid risk scoring shared by the web server (app.py) and the tests.

    Final Risk = min(0.6 × ML spam probability (%) + 0.4 × Heuristic score, 100)
    > 60 High Risk   |   > 30 Medium Risk   |   <= 30 Low Risk

Safety floor (zero-day override): some signals are critical on their own, so
if one is present the final score never drops below CRITICAL_FLOOR (Medium
Risk), even when the wording is brand-new and fools the ML model:
  - a link to a raw IP address (legitimate services use domain names)
  - a link or sender address imitating a known brand (Threat X-Ray)
  - a punycode or @-masked link that disguises its real destination
If such a critical signal appears together with the complete scam playbook
(Threat X-Ray finds Hook, Pressure, Ask and Payload), the floor rises to
PLAYBOOK_FLOOR (High Risk).
"""

import html
import re

from src.feature_extraction import analyze_context
from src.preprocessing import clean_text
from src.deobfuscate import normalize
from src.xray import analyze as xray_analyze

ML_WEIGHT = 0.6
HEURISTIC_WEIGHT = 0.4
HIGH_THRESHOLD = 60
MEDIUM_THRESHOLD = 30
CRITICAL_FLOOR = 40
PLAYBOOK_FLOOR = 65   # critical signal + the full Hook -> Pressure -> Ask -> Payload chain = High Risk

# What each heuristic rule means, in plain words (used by the website)
RULES = {
    "urgency": {"label": "Pressure tactics", "points": 25,
                "why": "Scammers rush you so you act before you think."},
    "financial": {"label": "Money or prize bait", "points": 20,
                  "why": "Promises of prizes or easy money are the classic lure."},
    "raw_ip": {"label": "Link to a bare IP address", "points": 35,
               "why": "Real companies use domain names, not numeric addresses."},
    "shortener": {"label": "Shortened link", "points": 20,
                  "why": "Shorteners hide where the link really goes."},
}


def risk_level(score):
    """Return (label, css_class, icon) for a 0-100 risk score."""
    if score > HIGH_THRESHOLD:
        return "High Risk", "v-high", "🚨"
    if score > MEDIUM_THRESHOLD:
        return "Medium Risk", "v-med", "⚠️"
    return "Low Risk", "v-low", "✅"


def combine(ml_spam_prob, heuristic_score, critical=False, playbook=False):
    """ml_spam_prob is a percentage (0-100). critical=True applies the safety floor;
    playbook=True (critical signal + full scam chain) raises it to High Risk."""
    score = min((ml_spam_prob * ML_WEIGHT) + (heuristic_score * HEURISTIC_WEIGHT), 100)
    if critical:
        score = max(score, PLAYBOOK_FLOOR if playbook else CRITICAL_FLOOR)
    return score


def score_message(text, model, vectorizer, decode=True):
    """Score a message. decode=True runs the Disguise Decoder first (l33t, dotted letters,
    hidden characters, lookalike letters) so disguised words can't slip past."""
    text = text if isinstance(text, str) else ""
    decoded, disguises = normalize(text) if decode else (text, [])
    cleaned = clean_text(decoded)
    ml_spam_prob = float(model.predict_proba(vectorizer.transform([cleaned]))[0][1]) * 100
    context = analyze_context(decoded)
    heuristic_score = context["heuristic_score"]
    xray = xray_analyze(decoded)
    reasons = []
    if context.get("matches", {}).get("raw_ip"):
        reasons.append("it links to a bare IP address")
    for brand in xray["impersonating"]:
        reasons.append(f"it imitates {brand}")
    if any("punycode" in c or "@ sign" in c for c in xray["critical"]):
        reasons.append("a link disguises its real address")
    critical = bool(reasons)
    playbook = critical and xray["chain_complete"]
    if playbook:
        reasons.append("it follows the complete scam playbook")
    weighted = combine(ml_spam_prob, heuristic_score)
    final = combine(ml_spam_prob, heuristic_score, critical=critical, playbook=playbook)
    return {
        "cleaned": cleaned,
        "ml_spam_prob": ml_spam_prob,
        "heuristic_score": heuristic_score,
        "weighted_score": weighted,
        "final_risk_score": final,
        "override_applied": final > weighted,
        "override_reasons": reasons,
        "xray": xray,
        "decoded": decoded,
        "disguises": disguises,
        "flags": context["flags"],
        "matches": context.get("matches", {}),
    }


def evidence_spans(text, matches):
    """Non-overlapping (start, end, category) spans of heuristic evidence in `text`."""
    spans = []
    for category, items in matches.items():
        for item in items:
            for m in re.finditer(re.escape(item), text, flags=re.IGNORECASE):
                spans.append((m.start(), m.end(), category))
    spans.sort()
    out, pos = [], 0
    for start, end, category in spans:
        if start < pos:          # overlapping match, skip
            continue
        out.append((start, end, category))
        pos = end
    return out


def highlight(text, matches):
    """HTML-escape the message and wrap every piece of heuristic evidence in <mark>."""
    out, pos = [], 0
    for start, end, category in evidence_spans(text, matches):
        out.append(html.escape(text[pos:start]))
        out.append(f'<mark class="{category}">{html.escape(text[start:end])}</mark>')
        pos = end
    out.append(html.escape(text[pos:]))
    return "".join(out)


def _evidence_matches(result):
    """Rule-engine matches plus Threat X-Ray evidence (risky links, phone numbers) for highlighting."""
    matches = {k: list(v) for k, v in result["matches"].items()}
    covered = " ".join(t for v in matches.values() for t in v).lower()
    xr = result.get("xray") or {}
    risky = [l["raw"] for l in xr.get("links", []) if l["verdict"] != "clean" and l["raw"].lower() not in covered]
    if risky:
        matches["xlink"] = risky
    if xr.get("phones"):
        matches["phone"] = list(xr["phones"])
    disguised = [d["from"] for d in result.get("disguises", []) if d["kind"] != "invisible"]
    if disguised:
        matches["disguise"] = disguised
    return matches


def _segments(text, matches):
    """Split the message into [{"text", "category"|None}] pieces (emoji-safe for JS)."""
    out, pos = [], 0
    for start, end, category in evidence_spans(text, matches):
        if start > pos:
            out.append({"text": text[pos:start], "category": None})
        out.append({"text": text[start:end], "category": category})
        pos = end
    if pos < len(text):
        out.append({"text": text[pos:], "category": None})
    return out


def explain(text, result):
    """JSON-ready explanation of a score_message() result, for the web API."""
    label = risk_level(result["final_risk_score"])[0]
    flags = [
        {"category": cat, "label": RULES[cat]["label"], "why": RULES[cat]["why"],
         "points": RULES[cat]["points"], "terms": terms}
        for cat, terms in result["matches"].items() if terms
    ]
    return {
        "score": round(result["final_risk_score"], 1),
        "weighted_score": round(result["weighted_score"], 1),
        "level": label,
        "level_key": label.split()[0].lower(),          # high | medium | low
        "ml_probability": round(result["ml_spam_prob"], 1),
        "heuristic_score": result["heuristic_score"],
        "ml_part": round(result["ml_spam_prob"] * ML_WEIGHT, 1),
        "heuristic_part": round(result["heuristic_score"] * HEURISTIC_WEIGHT, 1),
        "override": result["override_applied"],
        "override_reasons": result["override_reasons"],
        "xray": result["xray"],
        "disguises": result.get("disguises", []),
        "decoded": result.get("decoded", text),
        "flags": flags,
        "segments": _segments(text, _evidence_matches(result)),
        "cleaned": result["cleaned"],
    }
