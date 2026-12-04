"""
src/evaluator.py  —  Member 2 (ML Lead)

Benchmarks three classifiers on the SAME split and TF-IDF features used by
train.py, then saves charts + metrics for the report, PPT and the website's
"Model Performance" page.

    Naive Bayes (production model)  vs  Linear SVM  vs  Random Forest

Outputs (in reports/):
    metrics.json                  accuracy / precision / recall / F1 / ROC-AUC
    model_comparison.png          grouped bar chart of all metrics
    confusion_matrices.png        one confusion matrix per model
    roc_curves.png                ROC curves with AUC

Run from the project root (after preprocessing):
    python src/evaluator.py
"""

import json
import os
import sys

import matplotlib

matplotlib.use("Agg")  # no GUI window needed
import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score,
                             roc_curve)
from sklearn.naive_bayes import MultinomialNB
from sklearn.svm import LinearSVC

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from train import NB_ALPHA, ROOT_DIR, build_vectorizer, load_processed, split  # noqa: E402

REPORTS_DIR = os.path.join(ROOT_DIR, "reports")


def get_models():
    return {
        "Naive Bayes": MultinomialNB(alpha=NB_ALPHA),
        # LinearSVC has no predict_proba, so we calibrate it to get probabilities
        "Linear SVM": CalibratedClassifierCV(LinearSVC(random_state=42), cv=5),
        "Random Forest": RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1),
    }


def main():
    os.makedirs(REPORTS_DIR, exist_ok=True)
    df = load_processed()
    X_train, X_test, y_train, y_test = split(df)

    vectorizer = build_vectorizer()
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    results, cms, rocs, models_fitted = {}, {}, {}, {}
    for name, model in get_models().items():
        print(f"Training {name} ...")
        model.fit(X_train_vec, y_train)
        models_fitted[name] = model
        y_pred = model.predict(X_test_vec)
        y_prob = model.predict_proba(X_test_vec)[:, 1]

        results[name] = {
            "Accuracy": round(accuracy_score(y_test, y_pred), 4),
            "Precision": round(precision_score(y_test, y_pred, zero_division=0), 4),
            "Recall": round(recall_score(y_test, y_pred, zero_division=0), 4),
            "F1-Score": round(f1_score(y_test, y_pred, zero_division=0), 4),
            "ROC-AUC": round(roc_auc_score(y_test, y_prob), 4),
        }
        cms[name] = confusion_matrix(y_test, y_pred)
        fpr, tpr, _ = roc_curve(y_test, y_prob)
        rocs[name] = (fpr, tpr, results[name]["ROC-AUC"])
        print("   ", results[name])

    # ---------- full hybrid system (ML 60% + heuristics 40% + zero-day override) ----------
    # A message is "flagged" when the website would show Medium or High Risk (> 30).
    from src.scoring import MEDIUM_THRESHOLD, score_message
    nb, vec = models_fitted["Naive Bayes"], vectorizer
    raw_test = df.loc[X_test.index, "text"].astype(str)
    hybrid_scores = np.array([score_message(t, nb, vec)["final_risk_score"] for t in raw_test])
    hybrid_pred = (hybrid_scores > MEDIUM_THRESHOLD).astype(int)
    results["Hybrid System (NB + Heuristics)"] = {
        "Accuracy": round(accuracy_score(y_test, hybrid_pred), 4),
        "Precision": round(precision_score(y_test, hybrid_pred, zero_division=0), 4),
        "Recall": round(recall_score(y_test, hybrid_pred, zero_division=0), 4),
        "F1-Score": round(f1_score(y_test, hybrid_pred, zero_division=0), 4),
        "ROC-AUC": round(roc_auc_score(y_test, hybrid_scores), 4),
    }
    print("    Hybrid:", results["Hybrid System (NB + Heuristics)"])

    # ---------- metrics.json ----------
    hybrid_name = "Hybrid System (NB + Heuristics)"
    cms[hybrid_name] = confusion_matrix(y_test, hybrid_pred)
    fpr_h, tpr_h, _ = roc_curve(y_test, hybrid_scores)
    rocs[hybrid_name] = (fpr_h, tpr_h, results[hybrid_name]["ROC-AUC"])

    # ---------- robustness: known scams disguised the way real scammers dodge filters ----------
    from src.explain import robustness_benchmark
    from src.scoring import risk_level

    def _level(t):
        r = score_message(t, nb, vec)
        return r["final_risk_score"], risk_level(r["final_risk_score"])[0].split()[0].lower()

    spam_test = [t for t, y in zip(raw_test, y_test) if y == 1]
    robustness = robustness_benchmark(spam_test, nb, vec, _level)
    print("    Robustness:", [(r["name"], r["ml"], r["shield"]) for r in robustness])

    def _thin(fpr, tpr, n=80):
        """Keep the ROC curve small for the website: at most ~n points."""
        idx = np.unique(np.linspace(0, len(fpr) - 1, min(n, len(fpr))).astype(int))
        return {"fpr": [round(float(fpr[i]), 4) for i in idx], "tpr": [round(float(tpr[i]), 4) for i in idx]}

    payload = {
        "models": results,
        "robustness": robustness,
        "roc": {name: {**_thin(f, t), "auc": a} for name, (f, t, a) in rocs.items()},
        "test_size": int(len(y_test)),
        "train_size": int(len(y_train)),
        "production_model": "Naive Bayes",
        "confusion_matrices": {k: v.tolist() for k, v in cms.items()},
    }
    with open(os.path.join(REPORTS_DIR, "metrics.json"), "w") as f:
        json.dump(payload, f, indent=2)

    sns.set_theme(style="whitegrid")
    palette = ["#2563eb", "#f59e0b", "#10b981", "#7c3aed"]

    # ---------- grouped bar chart ----------
    metrics = list(next(iter(results.values())).keys())
    x = np.arange(len(metrics))
    width = 0.8 / len(results)
    fig, ax = plt.subplots(figsize=(10, 5))
    for i, (name, vals) in enumerate(results.items()):
        bars = ax.bar(x + (i - (len(results) - 1) / 2) * width, [vals[m] for m in metrics], width,
                      label=name, color=palette[i])
        ax.bar_label(bars, fmt="%.3f", fontsize=7, padding=2)
    ax.set_xticks(x, metrics)
    ax.set_ylim(0.5, 1.05)
    ax.set_ylabel("Score")
    ax.set_title("Model Comparison on Held-out Test Set")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.08), ncol=len(results), fontsize=8, frameon=False)
    fig.tight_layout()
    fig.savefig(os.path.join(REPORTS_DIR, "model_comparison.png"), dpi=150)
    plt.close(fig)

    # ---------- confusion matrices ----------
    fig, axes = plt.subplots(1, len(cms), figsize=(4.7 * len(cms), 4.2))
    for ax, (name, cm) in zip(axes, cms.items()):
        sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", cbar=False, ax=ax,
                    xticklabels=["Ham", "Spam"], yticklabels=["Ham", "Spam"])
        ax.set_title(name.replace(" (NB + Heuristics)", ""))
        ax.set_xlabel("Predicted")
        ax.set_ylabel("Actual")
    fig.suptitle("Confusion Matrices")
    fig.tight_layout()
    fig.savefig(os.path.join(REPORTS_DIR, "confusion_matrices.png"), dpi=150)
    plt.close(fig)

    # ---------- ROC curves ----------
    fig, ax = plt.subplots(figsize=(6.5, 5.5))
    for i, (name, (fpr, tpr, auc)) in enumerate(rocs.items()):
        ax.plot(fpr, tpr, label=f"{name} (AUC = {auc:.3f})", color=palette[i], lw=2)
    ax.plot([0, 1], [0, 1], "--", color="grey", lw=1)
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curves")
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(os.path.join(REPORTS_DIR, "roc_curves.png"), dpi=150)
    plt.close(fig)

    print(f"\nSaved metrics and charts to {REPORTS_DIR}")


if __name__ == "__main__":
    main()
