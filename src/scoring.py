"""
src/scoring.py  —  Member 3 (Feature Architect)

Hybrid risk scoring shared by the website (app.py) and the tests.

    Final Risk = min(0.6 × ML spam probability (%) + 0.4 × Heuristic score, 100)
    > 60 High Risk   |   > 30 Medium Risk   |   <= 30 Low Risk

Zero-day override: a link to a raw IP address (http://185.243.115.84/...) is a
critical indicator. Legitimate services always use domain names, so if one is
present the final score never drops below CRITICAL_FLOOR (Medium Risk), even
when the wording is brand-new and fools the ML model.
"""

import html
import re

from src.feature_extraction import analyze_context
from src.preprocessing import clean_text

ML_WEIGHT = 0.6
HEURISTIC_WEIGHT = 0.4
HIGH_THRESHOLD = 60
MEDIUM_THRESHOLD = 30
CRITICAL_FLOOR = 40


def risk_level(score):
    """Return (label, css_class, icon) for a 0-100 risk score."""
    if score > HIGH_THRESHOLD:
        return "High Risk", "v-high", "🚨"
    if score > MEDIUM_THRESHOLD:
        return "Medium Risk", "v-med", "⚠️"
    return "Low Risk", "v-low", "✅"


def combine(ml_spam_prob, heuristic_score, critical=False):
    """ml_spam_prob is a percentage (0-100). critical=True applies the zero-day floor."""
    score = min((ml_spam_prob * ML_WEIGHT) + (heuristic_score * HEURISTIC_WEIGHT), 100)
    return max(score, CRITICAL_FLOOR) if critical else score


def score_message(text, model, vectorizer):
    text = text if isinstance(text, str) else ""
    cleaned = clean_text(text)
    ml_spam_prob = float(model.predict_proba(vectorizer.transform([cleaned]))[0][1]) * 100
    context = analyze_context(text)
    heuristic_score = context["heuristic_score"]
    critical = bool(context.get("matches", {}).get("raw_ip"))
    weighted = combine(ml_spam_prob, heuristic_score)
    final = combine(ml_spam_prob, heuristic_score, critical=critical)
    return {
        "cleaned": cleaned,
        "ml_spam_prob": ml_spam_prob,
        "heuristic_score": heuristic_score,
        "weighted_score": weighted,
        "final_risk_score": final,
        "override_applied": final > weighted,
        "flags": context["flags"],
        "matches": context.get("matches", {}),
    }


def highlight(text, matches):
    """HTML-escape the message and wrap every piece of heuristic evidence in <mark>."""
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
        out.append(html.escape(text[pos:start]))
        out.append(f'<mark class="{category}">{html.escape(text[start:end])}</mark>')
        pos = end
    out.append(html.escape(text[pos:]))
    return "".join(out)
