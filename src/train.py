"""
src/train.py  —  Member 2 (ML Lead)

Trains the production model used by the website:
    TF-IDF (3000 features)  ->  Multinomial Naive Bayes
and exports both artifacts to models/.

Run from the project root (after preprocessing):
    python src/train.py
"""

import os

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.naive_bayes import MultinomialNB

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROCESSED_PATH = os.path.join(ROOT_DIR, "data", "processed_dataset.csv")
MODELS_DIR = os.path.join(ROOT_DIR, "models")
MODEL_PATH = os.path.join(MODELS_DIR, "phishing_model.pkl")
VECTORIZER_PATH = os.path.join(MODELS_DIR, "tfidf_vectorizer.pkl")

TEST_SIZE = 0.2
RANDOM_STATE = 42

# Hyperparameters chosen by 5-fold cross-validation on the TRAINING set only
# (grid: max_features {3000, 5000, all} x ngrams {1, 1-2} x alpha {0.01-1.0}).
#   Baseline (3000 unigrams, alpha=1.0): test acc 97.2%, spam recall 79%, F1 0.88
#   Tuned   (all uni+bigrams, alpha=0.05): test acc 98.4%, spam recall 91%, F1 0.93
MAX_FEATURES = None        # keep the full vocabulary
NGRAM_RANGE = (1, 2)       # words + word pairs ("claim prize", "account suspended")
NB_ALPHA = 0.05            # Laplace smoothing


def build_vectorizer():
    return TfidfVectorizer(max_features=MAX_FEATURES, ngram_range=NGRAM_RANGE)


def load_processed(path=PROCESSED_PATH):
    if not os.path.exists(path):
        raise FileNotFoundError(f"{path} not found. Run `python src/preprocessing.py` first.")
    df = pd.read_csv(path)
    df["cleaned_text"] = df["cleaned_text"].fillna("").astype(str)
    df = df[df["cleaned_text"].str.strip() != ""]          # drop empty cleaned rows
    return df.reset_index(drop=True)


def split(df):
    return train_test_split(
        df["cleaned_text"], df["label"],
        test_size=TEST_SIZE, random_state=RANDOM_STATE, stratify=df["label"],
    )


def main():
    df = load_processed()
    X_train, X_test, y_train, y_test = split(df)
    print(f"Train: {len(X_train)}  |  Test: {len(X_test)}")

    vectorizer = build_vectorizer()
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    model = MultinomialNB(alpha=NB_ALPHA)
    model.fit(X_train_vec, y_train)

    y_pred = model.predict(X_test_vec)
    print(f"\nAccuracy: {accuracy_score(y_test, y_pred):.4f}\n")
    print(classification_report(y_test, y_pred, target_names=["Ham (Safe)", "Spam"]))

    os.makedirs(MODELS_DIR, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)
    print(f"Saved model      -> {MODEL_PATH}")
    print(f"Saved vectorizer -> {VECTORIZER_PATH}")


if __name__ == "__main__":
    main()
