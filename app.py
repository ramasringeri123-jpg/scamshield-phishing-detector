"""
app.py  —  Member 4 (UI & Deployment Engineer)

ScamShield · Context-Aware Phishing & Spam Detector (Streamlit website)

    Final Risk = 0.6 × ML spam probability (%)  +  0.4 × Heuristic score
    > 60  High Risk   |   > 30  Medium Risk   |   <= 30  Low Risk

Run from the project root:
    streamlit run app.py
"""

import html
import io
import json
import os

import joblib
import pandas as pd
import streamlit as st

from src.scoring import (CRITICAL_FLOOR, HEURISTIC_WEIGHT, ML_WEIGHT, highlight,
                         risk_level, score_message)

# ----------------------------------------------------------------------------
# Streamlit version compatibility (works on the pinned 1.32 AND on new releases,
# where use_column_width was removed and use_container_width is deprecated)
# ----------------------------------------------------------------------------
_ST_VERSION = tuple(int(p) for p in st.__version__.split(".")[:2] if p.isdigit())
if _ST_VERSION >= (1, 50):
    FULL_WIDTH = {"width": "stretch"}
    IMAGE_FULL_WIDTH = {"width": "stretch"}
elif _ST_VERSION >= (1, 40):
    FULL_WIDTH = {"use_container_width": True}
    IMAGE_FULL_WIDTH = {"use_container_width": True}
else:
    FULL_WIDTH = {"use_container_width": True}
    IMAGE_FULL_WIDTH = {"use_column_width": True}

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(ROOT_DIR, "models", "phishing_model.pkl")
VECTORIZER_PATH = os.path.join(ROOT_DIR, "models", "tfidf_vectorizer.pkl")
REPORTS_DIR = os.path.join(ROOT_DIR, "reports")

SAMPLES = {
    "✅ Safe academic message": (
        "Hi everyone, reminder that the Machine Learning lab record has to be submitted "
        "by Friday. Prof. Sharma will also take a short viva on decision trees. "
        "See you in class!"
    ),
    "🚨 Urgent bank + bit.ly": (
        "URGENT: Your SBI account has been SUSPENDED due to incomplete KYC. "
        "Verify immediately at bit.ly/sbi-kyc-update to avoid being blocked. "
        "Call 08001234567 now to claim your refund."
    ),
    "🕵️ Zero-day raw IP invoice": (
        "Hello, please find the pending invoice for your recent order attached. "
        "Kindly review and download the payment receipt here: "
        "http://185.243.115.84/invoice/INV-20431.pdf"
    ),
}

# ----------------------------------------------------------------------------
# Page setup & styling
# ----------------------------------------------------------------------------
st.set_page_config(page_title="ScamShield · Phishing & Spam Detector",
                   page_icon="🛡️", layout="wide")

st.markdown(
    """
<style>
.block-container {padding-top: 1.6rem; max-width: 1200px;}
.hero {
    background: linear-gradient(120deg, #0f172a 0%, #1e3a8a 55%, #2563eb 100%);
    color: #fff; padding: 1.8rem 2rem; border-radius: 16px; margin-bottom: 1.2rem;
}
.hero h1 {color: #fff; margin: 0; font-size: 2.1rem;}
.hero p {color: #cbd5e1; margin: .4rem 0 0 0; font-size: 1.02rem;}
.pill {display: inline-block; background: rgba(255,255,255,.12); color: #e2e8f0;
       border: 1px solid rgba(255,255,255,.25); padding: .15rem .7rem;
       border-radius: 999px; font-size: .8rem; margin: .7rem .35rem 0 0;}
.verdict {border-radius: 14px; padding: 1.2rem 1.4rem; margin: .4rem 0 1rem 0;}
.verdict h2 {margin: 0; font-size: 1.6rem;}
.verdict p {margin: .3rem 0 0 0; font-size: .98rem;}
.v-high {background: #fef2f2; border: 2px solid #ef4444; color: #7f1d1d;}
.v-med  {background: #fffbeb; border: 2px solid #f59e0b; color: #78350f;}
.v-low  {background: #f0fdf4; border: 2px solid #22c55e; color: #14532d;}
.flag {background: #fff; border-left: 5px solid #ef4444; padding: .6rem .9rem;
       margin-bottom: .5rem; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,.08);
       color: #1f2937;}
.ok {background: #f0fdf4; border-left: 5px solid #22c55e; padding: .6rem .9rem;
     border-radius: 8px; color: #14532d;}
.msgbox {background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px;
         padding: .9rem 1rem; line-height: 1.7; color: #0f172a; white-space: pre-wrap;}
mark.urgency   {background: #fde68a; padding: 0 3px; border-radius: 4px;}
mark.financial {background: #bbf7d0; padding: 0 3px; border-radius: 4px;}
mark.raw_ip    {background: #fecaca; padding: 0 3px; border-radius: 4px;}
mark.shortener {background: #ddd6fe; padding: 0 3px; border-radius: 4px;}
.bar {display: flex; height: 26px; border-radius: 8px; overflow: hidden;
      background: #e5e7eb; font-size: .78rem; color: #fff; font-weight: 600;}
.bar div {display: flex; align-items: center; justify-content: center; white-space: nowrap;}
.cmp table {width: 100%; border-collapse: collapse; font-size: .95rem;}
.cmp th {background: #1e3a8a; color: #fff; padding: .7rem; text-align: left;}
.cmp td {padding: .7rem; border-bottom: 1px solid #e5e7eb; vertical-align: top; color: #1f2937; background: #ffffff;}
.cmp td:first-child {font-weight: 700; width: 18%; background: #f8fafc;}
.cmp td:nth-child(2) {color: #4b5563; width: 34%;}
.cmp td:nth-child(3) {background: #eff6ff;}
.step {background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 1rem;
       height: 100%; color: #1f2937; box-shadow: 0 1px 3px rgba(0,0,0,.05);}
.step b {color: #1e3a8a;}
</style>
""",
    unsafe_allow_html=True,
)


# ----------------------------------------------------------------------------
# Model loading & scoring
# ----------------------------------------------------------------------------
@st.cache_resource
def _load_models(model_mtime, vec_mtime):
    return joblib.load(MODEL_PATH), joblib.load(VECTORIZER_PATH)


def load_models():
    # file times are part of the cache key, so retraining is picked up automatically
    return _load_models(os.path.getmtime(MODEL_PATH), os.path.getmtime(VECTORIZER_PATH))


def set_sample(name):
    st.session_state["message"] = SAMPLES[name]


# ----------------------------------------------------------------------------
# Header
# ----------------------------------------------------------------------------
st.markdown(
    """
<div class="hero">
  <h1>🛡️ ScamShield</h1>
  <p>Context-Aware Phishing &amp; Spam Detector — Hybrid Explainable AI that tells you
  <b>how risky</b> a message is and <b>exactly why</b>.</p>
  <span class="pill">NLP · TF-IDF + Naive Bayes (60%)</span>
  <span class="pill">Regex Context Heuristic Engine (40%)</span>
  <span class="pill">0–100% Scam Risk Score</span>
  <span class="pill">Explainable red flags</span>
</div>
""",
    unsafe_allow_html=True,
)

models_ready = os.path.exists(MODEL_PATH) and os.path.exists(VECTORIZER_PATH)

tab_scan, tab_batch, tab_perf, tab_diff, tab_how = st.tabs(
    ["🔍 Analyze Message", "📂 Batch Scan", "📊 Model Performance",
     "⚖️ How We're Different", "🧠 How It Works"]
)

# ----------------------------------------------------------------------------
# Tab 1 — Analyze a single message
# ----------------------------------------------------------------------------
with tab_scan:
    if not models_ready:
        st.error("Trained model not found. From the project folder run:\n\n"
                 "`python src/preprocessing.py`  then  `python src/train.py`")
    else:
        model, vectorizer = load_models()

    st.markdown("**Try a demo message:**")
    cols = st.columns(len(SAMPLES))
    for col, name in zip(cols, SAMPLES):
        col.button(name, on_click=set_sample, args=(name,), **FULL_WIDTH)

    message = st.text_area("Paste an SMS, email or chat message",
                           key="message", height=150,
                           placeholder="e.g. Congratulations! You are a lottery WINNER. Claim your cash prize at bit.ly/xyz")
    analyze = st.button("🔍 Analyze Risk", type="primary", **FULL_WIDTH)

    if analyze and not message.strip():
        st.warning("Please type or paste a message first.")
    elif analyze and models_ready:
        r = score_message(message, model, vectorizer)
        label, css, icon = risk_level(r["final_risk_score"])
        advice = {
            "High Risk": "Do NOT click any links, reply, or share OTPs/passwords. Report and delete this message.",
            "Medium Risk": "Be careful. Verify the sender through an official channel before acting on it.",
            "Low Risk": "No strong scam indicators found. Still, never share OTPs or passwords over messages.",
        }[label]

        st.markdown(
            f'<div class="verdict {css}"><h2>{icon} {label} — {r["final_risk_score"]:.1f}%</h2>'
            f"<p>{advice}</p></div>",
            unsafe_allow_html=True,
        )
        st.progress(int(round(r["final_risk_score"])) / 100)

        m1, m2, m3 = st.columns(3)
        m1.metric("Final Scam Risk Score", f'{r["final_risk_score"]:.1f}%')
        m2.metric("ML Spam Probability", f'{r["ml_spam_prob"]:.1f}%', help="TF-IDF + Naive Bayes on cleaned text")
        m3.metric("Heuristic Penalty", f'{r["heuristic_score"]}/100', help="Regex Context Heuristic Engine on raw text")

        ml_part = r["ml_spam_prob"] * ML_WEIGHT
        h_part = r["heuristic_score"] * HEURISTIC_WEIGHT
        st.markdown("**How the score was built**")
        st.markdown(
            f'<div class="bar">'
            f'<div style="width:{ml_part}%;background:#2563eb">{"ML " + format(ml_part, ".1f") if ml_part >= 9 else ""}</div>'
            f'<div style="width:{h_part}%;background:#f97316">{"Heuristic " + format(h_part, ".1f") if h_part >= 12 else ""}</div>'
            f"</div>"
            f'<p style="font-size:.85rem;color:#64748b;margin-top:.3rem">'
            f'0.6 × {r["ml_spam_prob"]:.1f} (ML) + 0.4 × {r["heuristic_score"]} (heuristics) = '
            f'<b>{r["weighted_score"]:.1f}%</b>'
            + (f' → raised to <b>{r["final_risk_score"]:.0f}%</b> by the <b>zero-day override</b> '
               f'(raw IP link = critical indicator)' if r["override_applied"] else '')
            + '</p>',
            unsafe_allow_html=True,
        )

        left, right = st.columns([1, 1])
        with left:
            st.markdown("#### 🚩 Red flags detected")
            if r["flags"]:
                for flag in r["flags"]:
                    st.markdown(f'<div class="flag">{html.escape(flag)}</div>', unsafe_allow_html=True)
            else:
                st.markdown('<div class="ok">No structural or psychological red flags found by the heuristic engine.</div>',
                            unsafe_allow_html=True)
            if r["ml_spam_prob"] >= 50:
                st.markdown(f'<div class="flag">🤖 Language pattern resembles known spam '
                            f'(ML probability {r["ml_spam_prob"]:.1f}%)</div>', unsafe_allow_html=True)
        with right:
            st.markdown("#### 🔎 Evidence in the message")
            st.markdown(f'<div class="msgbox">{highlight(message, r["matches"])}</div>', unsafe_allow_html=True)
            st.caption("🟨 urgency  🟩 financial bait  🟥 raw IP link  🟪 URL shortener")

        with st.expander("Show ML Backend Details"):
            st.write("**Cleaned text fed to the model:**")
            st.code(r["cleaned"] or "(empty after cleaning)", language=None)
            st.write(f"**Pure ML spam probability:** {r['ml_spam_prob']:.2f}%")
            st.write(f"**Heuristic penalty:** {r['heuristic_score']} / 100")
            st.write(f"**Weights:** ML {ML_WEIGHT:.0%} · Heuristics {HEURISTIC_WEIGHT:.0%}")

# ----------------------------------------------------------------------------
# Tab 2 — Batch scan a CSV
# ----------------------------------------------------------------------------
with tab_batch:
    st.markdown("Upload a **CSV** with a `text` column (or a **.txt** file with one message per line) "
                "to scan many messages at once.")
    upload = st.file_uploader("Upload file", type=["csv", "txt"])
    if upload is not None and not models_ready:
        st.error("Train the model first (`python src/train.py`).")
    elif upload is not None:
        model, vectorizer = load_models()
        if upload.name.lower().endswith(".csv"):
            raw = upload.getvalue()
            try:
                df_in = pd.read_csv(io.BytesIO(raw), encoding="utf-8")
            except UnicodeDecodeError:
                df_in = pd.read_csv(io.BytesIO(raw), encoding="latin-1")
            cols_lower = {c.lower(): c for c in df_in.columns}
            col = next((cols_lower[c] for c in ("text", "message", "v2", "sms") if c in cols_lower),
                       df_in.columns[-1])
            texts = df_in[col].dropna().astype(str).tolist()
        else:
            texts = [ln.strip() for ln in upload.getvalue().decode("utf-8", "ignore").splitlines() if ln.strip()]

        rows = []
        for t in texts[:2000]:
            r = score_message(t, model, vectorizer)
            rows.append({
                "message": t,
                "risk_score": round(r["final_risk_score"], 1),
                "verdict": risk_level(r["final_risk_score"])[0],
                "ml_prob": round(r["ml_spam_prob"], 1),
                "heuristic": r["heuristic_score"],
                "red_flags": len(r["flags"]),
            })
        out = pd.DataFrame(rows).sort_values("risk_score", ascending=False)
        c1, c2, c3 = st.columns(3)
        c1.metric("🚨 High Risk", int((out.verdict == "High Risk").sum()))
        c2.metric("⚠️ Medium Risk", int((out.verdict == "Medium Risk").sum()))
        c3.metric("✅ Low Risk", int((out.verdict == "Low Risk").sum()))
        st.dataframe(out, use_container_width=True, hide_index=True)
        st.download_button("⬇️ Download results CSV", out.to_csv(index=False).encode("utf-8"),
                           "scan_results.csv", "text/csv")

# ----------------------------------------------------------------------------
# Tab 3 — Model performance (from src/evaluator.py)
# ----------------------------------------------------------------------------
with tab_perf:
    metrics_path = os.path.join(REPORTS_DIR, "metrics.json")
    if not os.path.exists(metrics_path):
        st.info("No benchmark results yet. Run `python src/evaluator.py` and refresh this page.")
    else:
        with open(metrics_path) as f:
            data = json.load(f)
        st.markdown(f"Benchmarked on a held-out test set of **{data['test_size']}** messages "
                    f"(trained on {data['train_size']}). Production model: **{data['production_model']}**.")
        table = pd.DataFrame(data["models"]).T
        st.dataframe(table.style.format("{:.4f}").highlight_max(
                         axis=0, props="background-color:#2563eb;color:#ffffff;font-weight:700"),
                     **FULL_WIDTH)
        st.caption("Blue cell = best score in that column.")
        for img, caption in [("model_comparison.png", "Model comparison"),
                             ("confusion_matrices.png", "Confusion matrices"),
                             ("roc_curves.png", "ROC curves")]:
            p = os.path.join(REPORTS_DIR, img)
            if os.path.exists(p):
                st.image(p, caption=caption, **IMAGE_FULL_WIDTH)
        ml_only = table.drop(index=[i for i in table.index if i.startswith("Hybrid")], errors="ignore")
        best = {m: ml_only[m].idxmax() for m in ml_only.columns}
        nb = ml_only.loc["Naive Bayes"] if "Naive Bayes" in ml_only.index else None
        st.markdown("**Best model per metric:** " + " · ".join(f"{m}: *{b}*" for m, b in best.items()))
        if nb is not None:
            st.caption(
                f"Why Naive Bayes in production? It is within "
                f"{(ml_only['Accuracy'].max() - nb['Accuracy']) * 100:.2f} accuracy points of the best model, "
                f"has {'the best' if best['ROC-AUC'] == 'Naive Bayes' else 'a near-best'} ROC-AUC "
                f"({nb['ROC-AUC']:.3f}), so its probabilities rank risk well, which is what the 0-100% score needs. "
                "It trains in seconds on CPU and is simple to explain. Settings: word + word-pair TF-IDF, "
                "alpha = 0.05, chosen by 5-fold cross-validation. 'Hybrid System' = what the website flags as "
                "Medium or High Risk."
            )

# ----------------------------------------------------------------------------
# Tab 4 — How we differ from standard spam apps
# ----------------------------------------------------------------------------
with tab_diff:
    st.markdown("### How this project differs from standard spam apps")
    st.markdown(
        """
<div class="cmp"><table>
<tr><th>Feature</th><th>Standard Spam Apps / Basic Projects</th><th>Our Context-Aware Hybrid System</th></tr>
<tr><td>Detection Method</td>
    <td>Relies purely on a single ML model (e.g., Naive Bayes) or static keyword blacklists.</td>
    <td><b>Hybrid Architecture:</b> combines ML text probabilities (60%) with a Regex Heuristic Context Engine (40%).</td></tr>
<tr><td>Handling of Links</td>
    <td>Strips out URLs during text cleaning, completely ignoring where the link leads.</td>
    <td><b>Structural Link Inspection:</b> specifically flags raw IP addresses (http://192.168...) and URL shorteners (bit.ly, tinyurl) used to mask malicious sites.</td></tr>
<tr><td>Psychological Analysis</td>
    <td>Treats every word as an isolated token without understanding intent.</td>
    <td><b>Social Engineering Detection:</b> actively scans for artificial urgency ("account suspended", "act immediately") and financial bait.</td></tr>
<tr><td>Output &amp; Transparency</td>
    <td>Gives a binary "Spam" or "Not Spam" label with no explanation ("Black Box").</td>
    <td><b>Explainable AI (XAI):</b> generates a continuous 0–100% Scam Risk Score and lists the exact red flags triggered so the user can make an informed decision.</td></tr>
<tr><td>Zero-Day Resilience</td>
    <td>Fails if an attacker uses brand-new phrasing that wasn't in the training dataset.</td>
    <td>Even if the wording is new, the heuristic engine catches the suspicious link structure or urgency triggers.</td></tr>
</table></div>
""",
        unsafe_allow_html=True,
    )
    st.info("💡 Try the **🕵️ Zero-day raw IP invoice** demo on the Analyze tab: the wording looks like a normal "
            "invoice, but the raw IP link still raises the risk score.")

# ----------------------------------------------------------------------------
# Tab 5 — How it works
# ----------------------------------------------------------------------------
with tab_how:
    st.markdown("### Pipeline")
    steps = [
        ("1 · Input", "User pastes an SMS / email / chat message."),
        ("2 · NLP Cleaning", "Lowercase, remove URLs, emails &amp; symbols, drop stopwords, lemmatize (NLTK)."),
        ("3 · ML Branch (60%)", "TF-IDF (words + word pairs) → Multinomial Naive Bayes → spam probability."),
        ("4 · Heuristic Branch (40%)", "Regex engine on the <i>raw</i> text: urgency, financial bait, raw IP links, URL shorteners."),
        ("5 · Explainable Output", "0–100% Scam Risk Score, verdict, red-flag list and highlighted evidence."),
    ]
    for col, (title, body) in zip(st.columns(len(steps)), steps):
        col.markdown(f'<div class="step"><b>{title}</b><br><br>{body}</div>', unsafe_allow_html=True)

    st.markdown("### Scoring formula")
    st.latex(r"\text{Risk} = \min\big(0.6 \times P_{ML}(\%) + 0.4 \times H_{score},\ 100\big)")
    st.markdown(
        "| Heuristic rule | Examples | Penalty |\n|---|---|---|\n"
        "| Urgency keywords | urgent, immediately, suspended, blocked, action required, warning, alert | +25 |\n"
        "| Financial bait | lottery, winner, cash prize, claim your, free money, bitcoin | +20 |\n"
        "| Raw IP address URL | `http://185.243.115.84/...` | +35 |\n"
        "| URL shortener | `bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `ow.ly` | +20 |\n\n"
        "**Verdict:** > 60 → High Risk · > 30 → Medium Risk · ≤ 30 → Low Risk\n\n"
        f"**Zero-day override:** a raw IP link is a critical indicator, so the score never drops "
        f"below **{CRITICAL_FLOOR}%** (Medium Risk) when one is present, even if the wording is new "
        "and fools the ML model."
    )


st.markdown("---")
st.caption("ScamShield · Context-Aware Phishing & Spam Detector · Mini-project · Dataset: Kaggle SMS Spam Collection")
