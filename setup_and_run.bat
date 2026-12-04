@echo off
REM ScamShield - one-click setup and launch for Windows.
REM First run: creates a virtual environment, installs libraries and trains the model.
REM Later runs: starts the website in a few seconds.
cd /d "%~dp0"
title ScamShield

if not exist "data\raw_spam_dataset.csv" (
    echo [ERROR] data\raw_spam_dataset.csv not found.
    pause
    exit /b 1
)

set PY=python
where py >nul 2>nul && set PY=py

if not exist "venv\Scripts\python.exe" (
    echo Creating virtual environment...
    %PY% -m venv venv || (echo [ERROR] Python not found. Install Python 3.10+ from python.org & pause & exit /b 1)
)
call venv\Scripts\activate

python -c "import flask, sklearn, nltk, pandas, joblib, matplotlib, seaborn" 2>nul || (
    echo Installing libraries, this takes a few minutes the first time...
    python -m pip install --upgrade pip
    pip install -r requirements.txt || (
        echo Pinned versions need Python 3.10-3.12. Installing the latest compatible versions instead...
        pip install pandas numpy scikit-learn nltk flask joblib matplotlib seaborn || (pause & exit /b 1)
    )
)

if not exist "models\phishing_model.pkl" (
    echo Training the model...
    python src\preprocessing.py || (pause & exit /b 1)
    python src\train.py || (pause & exit /b 1)
)
findstr /c:"\"robustness\"" reports\metrics.json >nul 2>nul || (
    echo Benchmarking models and disguise attacks for the Lab page...
    python src\evaluator.py
)

REM stop an older ScamShield that may still be running on port 8501
for /f "tokens=5" %%p in ('netstat -ano ^| findstr ":8501" ^| findstr "LISTENING"') do taskkill /PID %%p /F >nul 2>nul

python app.py
pause
