"""
src/preprocessing.py  —  Member 1 (Data Engineer)

Loads the Kaggle SMS Spam Collection dataset, cleans every message with
NLP preprocessing, and saves the result to data/processed_dataset.csv.

Run from the project root:
    python src/preprocessing.py
"""

import os
import re

import pandas as pd

# ----------------------------------------------------------------------------
# Paths (always relative to the project root, wherever the script is run from)
# ----------------------------------------------------------------------------
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW_PATH = os.path.join(ROOT_DIR, "data", "raw_spam_dataset.csv")
PROCESSED_PATH = os.path.join(ROOT_DIR, "data", "processed_dataset.csv")

# ----------------------------------------------------------------------------
# NLTK resources (stopwords + WordNet lemmatizer)
# Downloaded once automatically. If the machine is offline, we fall back to
# scikit-learn's built-in English stop-word list so the project still runs.
# ----------------------------------------------------------------------------
try:
    import nltk
    from nltk.corpus import stopwords
    from nltk.stem import WordNetLemmatizer

    for _res, _path in [("stopwords", "corpora/stopwords"),
                        ("wordnet", "corpora/wordnet"),
                        ("omw-1.4", "corpora/omw-1.4")]:
        try:
            nltk.data.find(_path)
        except LookupError:
            nltk.download(_res, quiet=True)

    STOP_WORDS = set(stopwords.words("english"))
    _lemmatizer = WordNetLemmatizer()
    _lemmatizer.lemmatize("tests")  # forces WordNet to load now, not mid-demo
except Exception:  # nltk missing or resources could not be downloaded
    from sklearn.feature_extraction.text import ENGLISH_STOP_WORDS

    STOP_WORDS = set(ENGLISH_STOP_WORDS)
    _lemmatizer = None

URL_PATTERN = re.compile(r"(https?://\S+|www\.\S+|\b[\w-]+\.(com|net|org|ly|co|in|io|me)\b\S*)")
EMAIL_PATTERN = re.compile(r"\S+@\S+")
NON_ALPHA_PATTERN = re.compile(r"[^a-z\s]")


def clean_text(text):
    """Lowercase, strip URLs/emails/non-letters, drop stopwords, lemmatize.

    URLs are removed on purpose: the ML model learns *language*; links are
    inspected separately (and structurally) by src/feature_extraction.py.
    """
    if not isinstance(text, str):
        return ""
    text = text.lower()
    text = URL_PATTERN.sub(" ", text)
    text = EMAIL_PATTERN.sub(" ", text)
    text = NON_ALPHA_PATTERN.sub(" ", text)

    tokens = [t for t in text.split() if t not in STOP_WORDS and len(t) > 1]
    if _lemmatizer is not None:
        tokens = [_lemmatizer.lemmatize(t) for t in tokens]
    return " ".join(tokens)


def load_raw_dataset(path=RAW_PATH):
    """Read the Kaggle spam.csv (latin-1) and map v1/v2 -> label/text."""
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Dataset not found at {path}\n"
            "Download 'SMS Spam Collection Dataset' (spam.csv) from Kaggle and "
            "save it as data/raw_spam_dataset.csv"
        )
    df = pd.read_csv(path, encoding="latin-1")
    df = df[["v1", "v2"]].rename(columns={"v1": "label", "v2": "text"})
    df["label"] = df["label"].map({"ham": 0, "spam": 1})
    df = df.dropna(subset=["label", "text"]).drop_duplicates(subset="text")
    df["label"] = df["label"].astype(int)
    return df.reset_index(drop=True)


def main():
    df = load_raw_dataset()
    print(f"Loaded {len(df)} unique messages  "
          f"(ham={int((df.label == 0).sum())}, spam={int((df.label == 1).sum())})")

    df["cleaned_text"] = df["text"].apply(clean_text)
    os.makedirs(os.path.dirname(PROCESSED_PATH), exist_ok=True)
    df.to_csv(PROCESSED_PATH, index=False)

    print(f"Saved cleaned dataset -> {PROCESSED_PATH}")
    print("\nSample:")
    print(df[["label", "text", "cleaned_text"]].head(5).to_string())


if __name__ == "__main__":
    main()
