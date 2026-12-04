"""
app.py — ScamShield web server (Flask).

Serves the website in web/ and a small JSON API backed by the hybrid detector:

    POST /api/analyze   {"text": "..."}            -> risk score, explanation, Threat X-Ray,
                                                       AI Thought Map and Scammer Simulator
    POST /api/score     {"text": "..."}            -> quick re-score (What-if Lab)
    POST /api/batch     multipart file (.csv/.txt)  -> scores for every message
    GET  /api/metrics                               -> Lab page benchmark (reports/metrics.json)
    GET  /api/config                                -> scoring weights, thresholds and rules
    GET  /api/demos                                 -> demo messages for the viva
    GET  /api/health                                -> is the model trained?

Run from the project root:
    python app.py          (opens http://localhost:8501)
"""

import io
import json
import logging
import os
import threading
import webbrowser

import joblib
import pandas as pd
from flask import Flask, jsonify, request, send_from_directory

from src.explain import scammer_simulator, thought_map
from src.scoring import (CRITICAL_FLOOR, HEURISTIC_WEIGHT, HIGH_THRESHOLD, MEDIUM_THRESHOLD, ML_WEIGHT,
                         PLAYBOOK_FLOOR, RULES, explain, risk_level, score_message)

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
WEB_DIR = os.path.join(ROOT_DIR, "web")
MODEL_PATH = os.path.join(ROOT_DIR, "models", "phishing_model.pkl")
VECTORIZER_PATH = os.path.join(ROOT_DIR, "models", "tfidf_vectorizer.pkl")
METRICS_PATH = os.path.join(ROOT_DIR, "reports", "metrics.json")

PORT = int(os.environ.get("PORT", 8501))
MAX_TEXT_CHARS = 5000
MAX_BATCH_ROWS = 5000

# Demo messages for the viva, written for this project (not taken from the dataset).
# Each one shows off a different part of ScamShield.
DEMOS = [
    {"name": "Normal message", "shows": "Low risk",
     "text": "Hi everyone, reminder that the Machine Learning lab record has to be submitted by Friday. "
             "Prof. Sharma will also take a short viva on decision trees. See you in class!"},
    {"name": "Bank KYC scam", "shows": "Threat X-Ray",
     "text": "URGENT: Your SBI account has been SUSPENDED due to incomplete KYC. Verify immediately at "
             "http://sbi-kyc-update.xyz/login or your account will be blocked within 24 hours. "
             "Share the OTP sent to you or call +91 98765 43210."},
    {"name": "Disguised scam", "shows": "Disguise Decoder",
     "text": "C0ngr4tul4t10ns! You w0n a FR33 pr1z3 of Rs 50,000. Cl@im y0ur c.a.s.h now at "
             "bit.ly/w1n-n0w before it expires today!"},
    {"name": "Fake parcel", "shows": "Lookalike link",
     "text": "Your Amazon parcel could not be delivered due to an unpaid customs fee of Rs 49. "
             "Pay now at https://amaz0n-delivery.top/pay to avoid return of your package."},
    {"name": "Fake invoice", "shows": "Bare-IP link",
     "text": "Hello, please find the pending invoice for your recent order attached. Kindly review and "
             "download the payment receipt here: http://185.243.115.84/invoice/INV-20431.pdf"},
]

app = Flask(__name__, static_folder=None)
app.json.ensure_ascii = False
app.json.sort_keys = False   # keep metric/model order as written
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB uploads
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0           # always serve the latest frontend files

_model_cache = {"key": None, "model": None, "vectorizer": None}
_lock = threading.Lock()


def load_models():
    """Load the trained model; reloads automatically after retraining."""
    if not (os.path.exists(MODEL_PATH) and os.path.exists(VECTORIZER_PATH)):
        return None, None
    key = (os.path.getmtime(MODEL_PATH), os.path.getmtime(VECTORIZER_PATH))
    with _lock:
        if _model_cache["key"] != key:
            _model_cache.update(key=key, model=joblib.load(MODEL_PATH),
                                vectorizer=joblib.load(VECTORIZER_PATH))
    return _model_cache["model"], _model_cache["vectorizer"]


def no_model():
    return jsonify(error="The model isn't trained yet. Run retrain.bat (or python src/train.py), "
                         "then reload this page."), 503


# ---------------------------------------------------------------- pages
@app.get("/")
def index():
    return send_from_directory(WEB_DIR, "index.html")


@app.get("/web/<path:filename>")
def web_files(filename):
    return send_from_directory(WEB_DIR, filename)


# ---------------------------------------------------------------- API
@app.get("/api/health")
def health():
    model, _ = load_models()
    return jsonify(model_ready=model is not None)


@app.get("/api/demos")
def demos():
    return jsonify(DEMOS)


@app.post("/api/analyze")
def analyze():
    model, vectorizer = load_models()
    if model is None:
        return no_model()
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    if not isinstance(text, str) or not text.strip():
        return jsonify(error="Paste a message to check it."), 400
    text = text[:MAX_TEXT_CHARS]
    out = explain(text, score_message(text, model, vectorizer))
    out["thought_map"] = thought_map(text, model, vectorizer)
    out["simulator"] = scammer_simulator(text, model, vectorizer, lambda t: _quick(t, model, vectorizer)[:2])
    return jsonify(out)


def _quick(text, model, vectorizer):
    r = score_message(text, model, vectorizer)
    level = risk_level(r["final_risk_score"])[0].split()[0].lower()
    return r["final_risk_score"], level, r


@app.post("/api/score")
def quick_score():
    model, vectorizer = load_models()
    if model is None:
        return no_model()
    text = ((request.get_json(silent=True) or {}).get("text") or "")[:MAX_TEXT_CHARS]
    if not text.strip():
        return jsonify(score=0, level_key="low", ml_probability=0, heuristic_score=0)
    score, level, r = _quick(text, model, vectorizer)
    return jsonify(score=round(score, 1), level_key=level, ml_probability=round(r["ml_spam_prob"], 1),
                   heuristic_score=r["heuristic_score"])


@app.get("/api/config")
def config():
    return jsonify(ml_weight=ML_WEIGHT, heuristic_weight=HEURISTIC_WEIGHT, high=HIGH_THRESHOLD,
                   medium=MEDIUM_THRESHOLD, critical_floor=CRITICAL_FLOOR, playbook_floor=PLAYBOOK_FLOOR,
                   rules=RULES)


@app.get("/api/metrics")
def metrics():
    if not os.path.exists(METRICS_PATH):
        return jsonify(error="No benchmark yet. Run retrain.bat to generate it."), 404
    with open(METRICS_PATH, encoding="utf-8") as f:
        return jsonify(json.load(f))


def _read_messages(upload):
    raw = upload.read()
    name = (upload.filename or "").lower()
    if name.endswith(".txt"):
        try:
            content = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            content = raw.decode("latin-1")
        return [line.strip() for line in content.splitlines() if line.strip()]
    try:
        df = pd.read_csv(io.BytesIO(raw), encoding="utf-8-sig")
    except UnicodeDecodeError:
        df = pd.read_csv(io.BytesIO(raw), encoding="latin-1")
    if df.empty:
        return []
    cols = {str(c).strip().lower(): c for c in df.columns}
    col = next((cols[c] for c in ("text", "message", "msg", "sms", "body", "v2") if c in cols), None)
    if col is None:  # fall back to the column with the longest average text
        col = max(df.columns, key=lambda c: df[c].astype(str).str.len().mean())
    return [str(t) for t in df[col].dropna().tolist() if str(t).strip()]


@app.post("/api/batch")
def batch():
    model, vectorizer = load_models()
    if model is None:
        return no_model()
    upload = request.files.get("file")
    if upload is None or not upload.filename:
        return jsonify(error="Choose a .csv or .txt file to scan."), 400
    if not upload.filename.lower().endswith((".csv", ".txt")):
        return jsonify(error="Only .csv and .txt files can be scanned."), 400
    try:
        messages = _read_messages(upload)
    except Exception:
        return jsonify(error="This file couldn't be read. Save it as a CSV with a 'text' column, "
                             "or a .txt file with one message per line."), 400
    if not messages:
        return jsonify(error="No messages found in this file."), 400

    truncated = len(messages) > MAX_BATCH_ROWS
    rows = []
    for i, text in enumerate(messages[:MAX_BATCH_ROWS]):
        r = score_message(text[:MAX_TEXT_CHARS], model, vectorizer)
        label = risk_level(r["final_risk_score"])[0]
        rows.append({
            "id": i + 1,
            "text": text,
            "score": round(r["final_risk_score"], 1),
            "level_key": label.split()[0].lower(),
            "ml_probability": round(r["ml_spam_prob"], 1),
            "heuristic_score": r["heuristic_score"],
            "flags": [RULES[c]["label"] for c, t in r["matches"].items() if t]
                     + [f"Imitates {b}" for b in r["xray"]["impersonating"]]
                     + (["Disguised words"] if any(d["kind"] != "invisible" for d in r["disguises"]) else []),
            "links": len(r["xray"]["links"]),
            "chain_complete": r["xray"]["chain_complete"],
        })
    return jsonify(filename=upload.filename, total=len(messages), truncated=truncated, rows=rows)


if __name__ == "__main__":
    logging.getLogger("werkzeug").setLevel(logging.ERROR)   # quiet console: no dev-server banner or request log
    load_models()
    url = f"http://localhost:{PORT}"
    print(f"\n  ScamShield is running at {url}\n  Press Ctrl+C to stop.\n")
    if os.environ.get("NO_BROWSER") != "1":
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    app.run(host="127.0.0.1", port=PORT, debug=False)
