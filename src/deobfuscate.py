"""
src/deobfuscate.py — Disguise Decoder (anti-evasion)

Scammers disguise words so filters can't read them. Before scoring, ScamShield
undoes the common tricks so both the language model and the rule engine see
the real words again:

  - l33t spelling          fr33 pr1z3        -> free prize
  - dotted-out letters     F.R.E.E / c-a-s-h -> FREE / cash
  - invisible characters   zero-width spaces and joiners hidden inside words
  - lookalike letters      Cyrillic/Greek letters that look Latin (аррlе -> apple)

Using a disguise is itself suspicious, so every decoded word is reported.
Links, email addresses and plain numbers are left untouched.
"""

import re

ZERO_WIDTH = re.compile("[​‌‍⁠﻿­]")
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ρ": "p", "τ": "t", "υ": "u",
    "Ο": "O", "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ρ": "P", "Τ": "T",
})
LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
PROTECT = re.compile(r"(?:https?://|www\.)\S+|[\w.+-]+@[\w-]+(?:\.[\w-]+)+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/\S*)?", re.IGNORECASE)
SPACED = re.compile(r"(?<![\w])(?:[A-Za-z][.\-_*]){2,}[A-Za-z](?![\w])")
TOKEN = re.compile(r"[A-Za-z0-9@$]+")


def _decode_leet(word):
    """fr33 -> free, pr1ze -> prize, w0n -> won; leaves numbers and texting shorthand alone
    (5min, 30ish, some1, b4, PX3748 are not decoded)."""
    if len(word) < 3 or not word[0].isalpha() or re.search(r"[2689]|\d{3,}", word):
        return word
    if sum(c.isalpha() for c in word) < 2:
        return word
    idx = [i for i, c in enumerate(word) if c in LEET]
    if not idx:
        return word
    interior = any(0 < i < len(word) - 1 and word[i - 1].isalpha() and word[i + 1].isalpha() for i in idx)
    if not interior and len(idx) < 2:
        return word
    return "".join(LEET.get(c, c) for c in word)


def normalize(text):
    """Return (decoded_text, changes) where changes is a list of {"from", "to", "kind"}."""
    if not isinstance(text, str) or not text:
        return "" if not isinstance(text, str) else text, []
    changes = []

    stripped = ZERO_WIDTH.sub("", text)
    if stripped != text:
        changes.append({"from": "hidden characters", "to": f"{len(text) - len(stripped)} removed", "kind": "invisible"})
    text = stripped

    mapped = text.translate(CONFUSABLES)
    if mapped != text:
        for a, b in zip(re.findall(r"\S+", text), re.findall(r"\S+", mapped)):
            if a != b:
                changes.append({"from": a, "to": b, "kind": "lookalike"})
    text = mapped

    # protect links/emails so their exact spelling is preserved for link inspection
    protected = {}
    def _protect(m):
        key = f"\x00{len(protected)}\x00"
        protected[key] = m.group(0)
        return key
    text = PROTECT.sub(_protect, text)

    def _spaced(m):
        word = re.sub(r"[.\-_*]", "", m.group(0))
        changes.append({"from": m.group(0), "to": word, "kind": "spaced"})
        return word
    text = SPACED.sub(_spaced, text)

    def _leet(m):
        w = m.group(0)
        d = _decode_leet(w)
        if d != w:
            changes.append({"from": w, "to": d, "kind": "leet"})
        return d
    text = TOKEN.sub(_leet, text)

    for key, original in protected.items():
        text = text.replace(key, original)
    return text, changes
