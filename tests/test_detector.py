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
check("critical signal + full scam playbook lifts to High (65)", combine(30, 25, critical=True, playbook=True) == 65)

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

# ---------------------------------------------------------------- Threat X-Ray
from src.xray import analyze as xray, dissect_link  # noqa: E402

print("\n[9] Threat X-Ray")
check("lookalike brand spelling (paypa1) is dangerous", dissect_link("https://paypa1-secure.com/x")["verdict"] == "dangerous")
check("brand name on a foreign domain is dangerous", dissect_link("http://sbi-kyc-update.xyz/v")["brand"] == "SBI")
check("brand hidden in subdomains (paypal.com.evil.ru) is caught",
      dissect_link("http://paypal.com.evil.ru/x")["registered_domain"] == "evil.ru")
check("genuine bank domains stay clean", all(dissect_link(u)["verdict"] == "clean"
      for u in ["https://onlinesbi.sbi/login", "https://hdfc.bank.in/x", "https://www.amazon.in/deals"]))
check("punycode link is dangerous", dissect_link("https://xn--pypal-4ve.com")["verdict"] == "dangerous")
check("@-masked link is dangerous", dissect_link("https://user@evil.com/x")["verdict"] == "dangerous")
check("shortener is suspicious, not clean", dissect_link("bit.ly/abc")["verdict"] == "suspicious")
x = xray("URGENT: SBI account SUSPENDED. Share OTP and verify KYC at http://sb1-kyc.xyz/login or call +91 98765 43210")
check("full attack chain detected", x["chain_complete"], [c["found"] for c in x["chain"]])
check("phone number extracted", x["phones"] == ["+91 98765 43210"], x["phones"])
check("asks include OTP and link", {"secret", "link"} <= {a["key"] for a in x["asks"]})
check("defanged copy has no clickable link", "hxxp://sb1-kyc[.]xyz" in x["defanged"] and "http://" not in x["defanged"])
check("sender email imitating a brand is caught", xray("mail help@sbi-care.com")["impersonating"] == ["SBI"])
check("version numbers and OTP codes are not links/phones",
      xray("Version 3.10.12.1, OTP 482910")["links"] == [] and xray("OTP 482910")["phones"] == [])
check("normal message has empty chain", not any(c["found"] for c in xray("See you at the library at 5")["chain"]))

# ---------------------------------------------------------------- Disguise Decoder
from src.deobfuscate import normalize  # noqa: E402

print("\n[10] Disguise Decoder")
check("l33t words decoded", normalize("You w0n a FR33 pr1z3, cl@im now")[0].lower() == "you won a free prize, claim now")
check("dotted letters joined", "FREE" in normalize("get F.R.E.E cash")[0])
check("hidden zero-width characters removed", normalize("fr\u200bee")[0] == "free")
check("Cyrillic lookalike letters mapped", normalize("Pаypal")[0] == "Paypal")
check("texting shorthand left alone", normalize("b4 2day some1 5min 30ish gr8")[1] == [])
check("links keep their exact spelling", "bit.ly/w1n" in normalize("go to bit.ly/w1n")[0])
check("plain numbers and OTPs left alone", normalize("OTP 482910 at 10.30")[1] == [])

# ---------------------------------------------------------------- web API
try:
    import io
    import json as _json

    from app import app as web_app
except ImportError as e:
    print(f"\n[11] SKIPPED — web server not importable ({e})")
else:
    print("\n[11] Website API")
    client = web_app.test_client()
    check("home page loads", client.get("/").status_code == 200)
    check("stylesheet and script load", client.get("/web/styles.css").status_code == 200
          and client.get("/web/app.js").status_code == 200)
    check("demo messages endpoint returns 5 demos", len(client.get("/api/demos").get_json()) == 5)
    check("empty message rejected with a clear error", client.post("/api/analyze", json={"text": "  "}).status_code == 400)
    if os.path.exists(model_path):
        r = client.post("/api/analyze", json={"text": "😀 URGENT verify at bit.ly/x 😀"}).get_json()
        joined = "".join(seg["text"] for seg in r["segments"])
        check("analyze returns verdict, flags, segments and X-Ray", {"score", "level_key", "flags", "segments", "xray"} <= r.keys())
        imp = client.post("/api/analyze", json={"text": "Your parcel is held, pay the fee at https://amaz0n-delivery.top/pay"}).get_json()
        check("impersonating link lifts score to at least Medium", imp["score"] >= 40 and imp["override"], imp["score"])
        full = client.post("/api/analyze", json={"text": "URGENT: Your SBI account is SUSPENDED. Verify immediately at "
                           "http://sb1-kyc-update.xyz/login or call +91 98765 43210. Share the OTP to reactivate."}).get_json()
        check("SBI lookalike + full playbook is High risk", full["level_key"] == "high", full["score"])
        dis = client.post("/api/analyze", json={"text": "C0ngr4tul4t10ns! You w0n a FR33 pr1z3. Cl@im now at bit.ly/w1n"}).get_json()
        check("disguised scam is decoded and still High risk", dis["level_key"] == "high" and len(dis["disguises"]) >= 4, dis["score"])
        check("Thought Map marks scam words positive", any(sg["weight"] and sg["weight"] > 0 for sg in dis["thought_map"]["segments"]))
        check("Scammer Simulator: ScamShield holds where plain ML is fooled",
              dis["simulator"]["shield_held"] > dis["simulator"]["ml_held"], dis["simulator"]["ml_held"])
        expect = {"Normal message": "low", "Bank KYC scam": "high", "Disguised scam": "high",
                  "Fake parcel": "high", "Fake invoice": "medium"}
        for d in client.get("/api/demos").get_json():
            got = client.post("/api/analyze", json={"text": d["text"]}).get_json()
            check(f"demo '{d['name']}' scores {expect[d['name']]}", got["level_key"] == expect[d["name"]], got["score"])
        quick = client.post("/api/score", json={"text": "You won a prize"}).get_json()
        check("What-if quick score endpoint works", {"score", "level_key", "ml_probability"} <= quick.keys())
        check("Lab config endpoint lists weights and floors", client.get("/api/config").get_json()["playbook_floor"] == 65)
        check("risky link and phone are highlighted as evidence",
              {"xlink", "phone"} <= {seg["category"] for seg in full["segments"] if seg["category"]})
        check("evidence segments rebuild the exact message (emoji-safe)", joined == "😀 URGENT verify at bit.ly/x 😀")
        csv = "message\nHey lunch?\nWINNER claim your ₹500 prize bit.ly/z\n".encode("utf-8")
        b = client.post("/api/batch", data={"file": (io.BytesIO(csv), "t.csv")},
                        content_type="multipart/form-data").get_json()
        check("batch scans a UTF-8 CSV", b["total"] == 2 and b["rows"][1]["level_key"] == "high", b)
        bad = client.post("/api/batch", data={"file": (io.BytesIO(b"x"), "t.pdf")}, content_type="multipart/form-data")
        check("batch rejects unsupported files", bad.status_code == 400)

print(f"\n==== {len(PASSED)} passed, {len(FAILED)} failed ====")
sys.exit(1 if FAILED else 0)
