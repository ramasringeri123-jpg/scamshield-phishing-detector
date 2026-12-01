"""
tests/test_detector.py — automated checks for the whole detector.

Run from the project root (after training):
    python tests/test_detector.py

Covers: NLP cleaning, every heuristic rule (incl. false-positive traps),
risk thresholds, HTML-safe highlighting, the trained model's accuracy,
and the 3 viva demo messages.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.feature_extraction import analyze_context  # noqa: E402
from src.preprocessing import clean_text  # noqa: E402
from src.scoring import combine, highlight, risk_level, score_message  # noqa: E402

PASSED, FAILED = [], []


def check(name, condition, detail=""):
    (PASSED if condition else FAILED).append(name)
    print(("  PASS  " if condition else "  FAIL  ") + name + (f"   [{detail}]" if detail and not condition else ""))


def cats(text):
    return {k for k, v in analyze_context(text)["matches"].items() if v}


# ---------------------------------------------------------------- preprocessing
print("\n[1] NLP preprocessing")
c = clean_text("URGENT!!! Visit http://bit.ly/abc or mail me@x.com NOW 12345")
check("lowercases & strips URL/email/digits", c == "urgent visit mail" or c.startswith("urgent"), c)
check("no URL left after cleaning", "bit" not in c and "http" not in c, c)
check("stopwords removed", " the " not in f" {clean_text('the cat is on the mat')} ")
check("handles None / numbers safely", clean_text(None) == "" and clean_text(123) == "")

# ---------------------------------------------------------------- heuristics
print("\n[2] Heuristic engine — true positives")
check("urgency keyword", cats("Your account is SUSPENDED") == {"urgency"})
check("urgency phrase 'action required'", "urgency" in cats("Action Required: verify now"))
check("financial bait", cats("You are a WINNER, claim your prize") == {"financial"})
check("raw IP with scheme", "raw_ip" in cats("login at http://185.243.115.84/secure"))
check("raw IP with path, no scheme", "raw_ip" in cats("go to 192.168.1.1/admin"))
check("raw IP with port", "raw_ip" in cats("https://10.0.0.5:8080/login"))
for s in ["bit.ly/x", "tinyurl.com/x", "t.co/x", "goo.gl/x", "ow.ly/x", "www.tinyurl.com/x", "HTTPS://BIT.LY/X"]:
    check(f"shortener {s}", "shortener" in cats(f"open {s} now"))

print("\n[3] Heuristic engine — false-positive traps")
check("version number is not an IP", "raw_ip" not in cats("Install Python 3.10.12.1 today"))
check("time-like number is not an IP", "raw_ip" not in cats("meet at 10.30.45.2"))
check("invalid IP 999.1.1.1 ignored", "raw_ip" not in cats("http://999.1.1.1/x"))
check("'habit.ly' is not bit.ly", "shortener" not in cats("new habit.ly app"))
check("'at.com' is not t.co", "shortener" not in cats("email me at.com"))
check("'unblocked' is not 'blocked'", "urgency" not in cats("site is unblocked"))
check("'urgently' is not 'urgent'", "urgency" not in cats("I urgently need notes"))
check("clean message scores 0", analyze_context("See you at the library at 5")["heuristic_score"] == 0)

print("\n[4] Heuristic scoring math")
r = analyze_context("URGENT winner! claim your cash prize http://1.2.3.4/x bit.ly/y")
check("all four rules = 25+20+35+20 = 100", r["heuristic_score"] == 100, r["heuristic_score"])
check("each rule counted once", analyze_context("urgent urgent alert warning")["heuristic_score"] == 25)
check("four flags listed", len(r["flags"]) == 4, len(r["flags"]))

# ---------------------------------------------------------------- scoring
print("\n[5] Hybrid score & thresholds")
check("formula 0.6*ML + 0.4*H", abs(combine(50, 50) - 50) < 1e-9)
check("capped at 100", combine(100, 100) == 100)
check("30.0 -> Low (boundary)", risk_level(30)[0] == "Low Risk")
check("30.1 -> Medium", risk_level(30.1)[0] == "Medium Risk")
check("60.0 -> Medium (boundary)", risk_level(60)[0] == "Medium Risk")
check("60.1 -> High", risk_level(60.1)[0] == "High Risk")
check("zero-day override lifts raw-IP score to >= 40", combine(5, 35, critical=True) == 40)
check("override never lowers a higher score", combine(90, 35, critical=True) == combine(90, 35))

print("\n[6] Explainability highlight (XSS-safe)")
h = highlight("<script>alert(1)</script> URGENT bit.ly/x", analyze_context("<script>alert(1)</script> URGENT bit.ly/x")["matches"])
check("HTML is escaped", "<script>" not in h and "&lt;script&gt;" in h, h)
check("evidence wrapped in <mark>", '<mark class="urgency">URGENT</mark>' in h and '<mark class="shortener">' in h, h)

# ---------------------------------------------------------------- trained model
model_path = os.path.join(ROOT, "models", "phishing_model.pkl")
if not os.path.exists(model_path):
    print("\n[7-8] SKIPPED — train the model first (python src/train.py)")
else:
    import joblib
    from sklearn.metrics import accuracy_score, recall_score

    model = joblib.load(model_path)
    vec = joblib.load(os.path.join(ROOT, "models", "tfidf_vectorizer.pkl"))

    print("\n[7] Trained model on held-out test set")
    sys.path.insert(0, os.path.join(ROOT, "src"))
    from train import load_processed, split

    _, X_test, _, y_test = split(load_processed())
    pred = model.predict(vec.transform(X_test))
    acc, rec = accuracy_score(y_test, pred), recall_score(y_test, pred)
    check(f"accuracy >= 97%  (got {acc:.2%})", acc >= 0.97)
    check(f"spam recall >= 85%  (got {rec:.2%})", rec >= 0.85)

    print("\n[8] Viva demo messages & end-to-end cases")
    cases = [
        ("Hi everyone, reminder that the Machine Learning lab record has to be submitted by Friday. "
         "Prof. Sharma will also take a short viva on decision trees. See you in class!", "Low Risk"),
        ("URGENT: Your SBI account has been SUSPENDED due to incomplete KYC. Verify immediately at "
         "bit.ly/sbi-kyc-update to avoid being blocked. Call 08001234567 now to claim your refund.", "High Risk"),
        ("Hello, please find the pending invoice for your recent order attached. Kindly review and "
         "download the payment receipt here: http://185.243.115.84/invoice/INV-20431.pdf", "Medium Risk"),
        ("Congratulations! You have won a 1000 cash prize. Txt CLAIM to 87121 to claim your reward now!", "High Risk"),
        ("Hey mom, I'll be home late tonight, don't wait for dinner.", "Low Risk"),
        ("Can you share the DBMS notes before tomorrow's exam?", "Low Risk"),
    ]
    for text, expected in cases:
        res = score_message(text, model, vec)
        got = risk_level(res["final_risk_score"])[0]
        check(f"{expected:<11} <- {text[:45]}...", got == expected, f"got {got} {res['final_risk_score']:.1f}%")
    empty = score_message("", model, vec)
    check("empty message does not crash", 0 <= empty["final_risk_score"] <= 100)

print(f"\n==== {len(PASSED)} passed, {len(FAILED)} failed ====")
sys.exit(1 if FAILED else 0)
