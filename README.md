# ScamShield — check any message for scams

Paste an SMS, email or chat message and ScamShield gives it a **0–100 risk score**, highlights the exact words that gave it away, and explains every red flag.

```
Risk = 0.6 × language-model scam probability (%)  +  0.4 × red-flag points
       (TF-IDF + Naive Bayes, NLP)                    (rule engine on the raw text)

0–30 Low risk   ·   30–60 Medium risk   ·   above 60 High risk
Safety floor: a link to a bare IP address always scores at least 40.
```

## What makes it different
| Feature | What it does |
|---|---|
| **Hybrid scoring** | NLP language model (60%) + red-flag rule engine (40%) → 0–100 risk score, with safety floors for critical signals |
| **Disguise Decoder** | Undoes the tricks scammers use to dodge filters (`fr33 pr1z3`, `F.R.E.E`, hidden zero-width characters, Cyrillic lookalike letters) before scoring, and flags the disguise itself |
| **Threat X-Ray** | Manipulation radar (6 psychological levers), 4-step attack chain (Hook → Pressure → Ask → Payload), what the sender wants from you, offline dissection of every link (lookalike brands, fake-brand subdomains, bare IPs, shorteners, punycode, @ tricks), fake sender addresses |
| **AI Thought Map** | Word-level explanation of the language model: each word's pull towards scam or safe, from the model's learned log-probabilities |
| **What-if Lab** | Click any word to strike it out and watch the score recompute instantly |
| **Scammer Simulator** | Attacks its own verdict with l33t spelling, dotted letters, fresh wording and a bare-IP link, and compares ScamShield with an ordinary ML spam filter |
| **Safe copy + reporting** | Defanged copy of the message (`hxxp://evil[.]com`) and official reporting steps (Chakshu on sancharsaathi.gov.in, 1930, cybercrime.gov.in) |

## The website
| Page | What it does |
|---|---|
| **Scan** | Paste a message: UV-beam scan, risk score, evidence, red flags, Disguise Decoder, AI Thought Map + What-if Lab, Threat X-Ray, Scammer Simulator, safe copy |
| **Batch** | Upload your own CSV/TXT of up to 5,000 messages; animated summary, filter, search, sort, X-Ray any row, download results |
| **Lab** | Accuracy, disguise-attack benchmark, model comparison, confusion matrix, ROC curves, how the score works, what makes it different |

## Disguise attack benchmark (131 known scams in the test set)
| Scammer trick | Ordinary ML filter | ScamShield |
|---|---|---|
| No disguise | 90.8% | 90.8% |
| l33t spelling | 40.5% | **89.3%** |
| Dotted letters | 77.9% | **88.5%** |
| Fresh wording (synonyms) | 86.3% | 86.3% |
| Bare-IP link | 90.8% | **100%** |
| Everything at once | 37.4% | **100%** |

Synonym rewording affects both equally; that's the natural next step (future scope: a multilingual / transformer language model).

## Run it (Windows)
1. Download this repo (**Code → Download ZIP**) and unzip it, or `git clone` it.
2. Double-click **`setup_and_run.bat`**. The first run installs everything and trains the model (about 5 minutes). After that it starts in seconds.
3. The site opens at **http://localhost:8501**. Keep the black window open while you use it.

From a VS Code terminal instead:
```powershell
.\venv\Scripts\python.exe app.py
```
`retrain.bat` retrains the model, refreshes the benchmark and runs all 84 automated tests.

> Python 3.10–3.12 uses the pinned versions in `requirements.txt`. On Python 3.13+, `setup_and_run.bat` installs the latest compatible versions automatically.

## Project structure
```
phishing_detector/
├── app.py                    Flask web server + JSON API
├── web/                      Frontend: index.html, styles.css, app.js (no build step)
├── src/
│   ├── preprocessing.py      NLP cleaning: lowercase, strip URLs/emails/symbols, stopwords, lemmatize
│   ├── feature_extraction.py Red-flag rule engine: pressure tactics, money bait, bare-IP links, URL shorteners
│   ├── scoring.py            Hybrid 60/40 score, verdicts, safety floors, evidence highlighting
│   ├── xray.py               Threat X-Ray: manipulation radar, attack chain, link dissection, defanging
│   ├── deobfuscate.py        Disguise Decoder: l33t, dotted letters, hidden characters, lookalike letters
│   ├── explain.py            AI Thought Map + Scammer Simulator + robustness benchmark
│   ├── train.py              TF-IDF (words + word pairs) + Multinomial Naive Bayes
│   └── evaluator.py          Benchmarks NB vs SVM vs Random Forest vs the hybrid system
├── tests/test_detector.py    84 automated checks
├── data/raw_spam_dataset.csv SMS Spam Collection
├── setup_and_run.bat         One-click setup and launch
└── retrain.bat               Retrain + benchmark + tests
```

## API
| Endpoint | Purpose |
|---|---|
| `POST /api/analyze` `{"text": "..."}` | Score one message, with Threat X-Ray, AI Thought Map and Scammer Simulator |
| `POST /api/score` `{"text": "..."}` | Quick re-score (What-if Lab) |
| `GET /api/metrics` | Lab benchmark |
| `GET /api/config` | Weights, thresholds, rules |
| `POST /api/batch` (multipart `file`) | Score a CSV/TXT file |
| `GET /api/health` | Is the model trained? |

## Results (held-out test set, 1,032 messages)
| Model | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|
| **Naive Bayes (production)** | 98.35% | 95.2% | 91.6% | 0.934 | 0.995 |
| Linear SVM | 98.74% | 92.8% | 97.7% | 0.952 | 0.995 |
| Random Forest | 97.29% | 100% | 78.6% | 0.880 | 0.992 |
| Hybrid system (what the site flags) | 98.35% | 95.2% | 91.6% | 0.934 | 0.995 |

Naive Bayes settings were chosen by 5-fold cross-validation on the training set only. Numbers can shift slightly between library versions; the Lab page shows the latest run.

## Dataset & credit
SMS Spam Collection (5,574 messages) by Tiago A. Almeida and José María Gómez Hidalgo, UCI Machine Learning Repository, CC BY 4.0: https://archive.ics.uci.edu/dataset/228/sms+spam+collection
