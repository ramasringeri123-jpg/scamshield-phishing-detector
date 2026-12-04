"""
src/explain.py — AI Thought Map + Scammer Simulator

AI Thought Map
    Opens up the Naive Bayes model: for every word it reports how strongly it
    pushed the decision towards "scam" or "safe", using the model's own learned
    log-probabilities (contribution = tf-idf weight x [log P(word|spam) - log P(word|ham)]).

Scammer Simulator (evasion test)
    Attacks the verdict the way real scammers dodge filters: l33t spelling,
    dotted-out letters, fresh wording, a swapped-in bare-IP link, and all of them
    at once. Each disguised copy is scored twice: by a plain ML spam filter
    (no decoder, no rule engine, no X-Ray) and by the full ScamShield pipeline.
"""

import re


from src.deobfuscate import normalize
from src.preprocessing import clean_text

# ---------------------------------------------------------------------------- Thought Map
def thought_map(text, model, vectorizer, top=10):
    decoded, _ = normalize(text)
    cleaned = clean_text(decoded)
    x = vectorizer.transform([cleaned]).tocoo()
    names = vectorizer.get_feature_names_out()
    delta = model.feature_log_prob_[1] - model.feature_log_prob_[0]

    per_token, terms = {}, []
    for j, v in zip(x.col, x.data):
        c = float(v * delta[j])
        term = names[j]
        terms.append({"term": term, "weight": round(c, 3)})
        parts = term.split()
        for p in parts:
            per_token[p] = per_token.get(p, 0.0) + c / len(parts)

    segments = []
    for piece in re.split(r"(\s+)", text):
        if not piece:
            continue
        if piece.isspace():
            segments.append({"text": piece, "weight": None})
            continue
        toks = clean_text(normalize(piece)[0]).split()
        w = sum(per_token.get(t, 0.0) for t in toks) if toks else None
        segments.append({"text": piece, "weight": None if w is None or abs(w) < 1e-9 else round(w, 3)})

    known = [abs(s["weight"]) for s in segments if s["weight"] is not None]
    scale = max(known) if known else 1.0
    for s in segments:
        s["strength"] = None if s["weight"] is None else round(s["weight"] / scale, 3)

    terms.sort(key=lambda t: -abs(t["weight"]))
    scam_terms = [t for t in terms if t["weight"] > 0][:top]
    safe_terms = [t for t in terms if t["weight"] < 0][:top]
    return {"segments": segments, "scam_terms": scam_terms, "safe_terms": safe_terms,
            "known_words": len(known)}


# ---------------------------------------------------------------------------- mutations
_LEET = str.maketrans({"a": "4", "e": "3", "o": "0", "i": "1", "s": "5", "A": "4", "E": "3", "O": "0", "I": "1", "S": "5"})
_URL = re.compile(r"(?:https?://\S+|www\.\S+|\b[\w-]+\.(?:com|net|org|in|co\.uk|biz|info|xyz|top|ly|gl)\b\S*)", re.IGNORECASE)
_SYNONYMS = {
    "free": "complimentary", "win": "bag", "won": "bagged", "winner": "chosen one", "prize": "reward package",
    "claim": "collect", "cash": "money", "urgent": "time-critical", "urgently": "without delay", "call": "ring",
    "txt": "msg", "text": "msg", "mobile": "handset", "reply": "respond", "now": "straight away",
    "guaranteed": "assured", "award": "gift", "congratulations": "great news", "offer": "deal",
    "immediately": "without delay", "suspended": "paused", "blocked": "on hold", "verify": "reconfirm",
    "account": "profile", "lottery": "lucky draw", "click": "press", "selected": "picked", "bonus": "extra",
}


def _words(text, fn, min_len=4):
    """Apply fn to words (not links/emails/numbers)."""
    out, pos = [], 0
    for m in _URL.finditer(text):
        out.append(re.sub(r"[A-Za-z]{%d,}" % min_len, lambda w: fn(w.group(0)), text[pos:m.start()]))
        out.append(m.group(0))
        pos = m.end()
    out.append(re.sub(r"[A-Za-z]{%d,}" % min_len, lambda w: fn(w.group(0)), text[pos:]))
    return "".join(out)


def leet(text):
    return _words(text, lambda w: w.translate(_LEET))


def dotted(text):
    return _words(text, lambda w: ".".join(w) if len(w) >= 5 else w, min_len=5)


def reword(text):
    def swap(w):
        rep = _SYNONYMS.get(w.lower())
        if rep is None:
            return w
        return rep.upper() if w.isupper() else (rep.capitalize() if w[0].isupper() else rep)
    return _words(text, swap, min_len=2)


def swap_link(text):
    new = _URL.sub("http://103.21.58.7/claim", text)
    return new if new != text else text.rstrip() + " http://103.21.58.7/claim"


MUTATIONS = [
    ("leet", "l33t spelling", "Swaps letters for numbers so filters can't read the words.", leet),
    ("dotted", "Dotted letters", "Breaks words apart with dots: F.R.E.E, c.l.a.i.m.", dotted),
    ("reword", "Fresh wording", "Rewrites trigger words with synonyms the model never saw.", reword),
    ("link", "Bare-IP link", "Points the link at a raw server address.", swap_link),
    ("combo", "Everything at once", "Fresh wording, l33t spelling and a bare-IP link together.",
     lambda t: swap_link(leet(reword(t)))),
]


def plain_ml_probability(text, model, vectorizer):
    """What an ordinary ML spam filter would say: no decoder, no rules, no X-Ray."""
    return float(model.predict_proba(vectorizer.transform([clean_text(text)]))[0][1]) * 100


def scammer_simulator(text, model, vectorizer, score_fn):
    """score_fn(text) -> (score, level_key). Returns a row per attack."""
    rows = []
    base_ml = plain_ml_probability(text, model, vectorizer)
    base_score, base_level = score_fn(text)
    rows.append({"key": "original", "name": "Original message", "how": "The message as you pasted it.",
                 "text": text, "ml": round(base_ml, 1), "ml_caught": base_ml >= 50,
                 "shield": round(base_score, 1), "level_key": base_level, "shield_caught": base_level != "low"})
    for key, name, how, fn in MUTATIONS:
        t = fn(text)
        ml = plain_ml_probability(t, model, vectorizer)
        sc, lvl = score_fn(t)
        rows.append({"key": key, "name": name, "how": how, "text": t, "ml": round(ml, 1), "ml_caught": ml >= 50,
                     "shield": round(sc, 1), "level_key": lvl, "shield_caught": lvl != "low"})
    attacks = rows[1:]
    return {
        "rows": rows,
        "ml_held": sum(r["ml_caught"] for r in attacks),
        "shield_held": sum(r["shield_caught"] for r in attacks),
        "attacks": len(attacks),
    }


def robustness_benchmark(spam_texts, model, vectorizer, score_fn):
    """Detection rate on known spam under each attack: plain ML filter vs ScamShield."""
    out = []
    for key, name, how, fn in [("original", "No disguise", "", lambda t: t)] + MUTATIONS:
        ml = shield = 0
        for t in spam_texts:
            m = fn(t)
            ml += plain_ml_probability(m, model, vectorizer) >= 50
            shield += score_fn(m)[1] != "low"
        n = max(1, len(spam_texts))
        out.append({"key": key, "name": name, "ml": round(ml / n, 4), "shield": round(shield / n, 4)})
    return out
