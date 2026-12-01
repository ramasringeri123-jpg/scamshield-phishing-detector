@echo off
REM One-click setup for Windows: creates venv, installs libraries,
REM preprocesses data, trains + evaluates models, then opens the website.
cd /d "%~dp0"

if not exist "data\raw_spam_dataset.csv" (
    echo [ERROR] data\raw_spam_dataset.csv not found.
    echo Download spam.csv from Kaggle, rename it to raw_spam_dataset.csv and put it in the data folder.
    pause
    exit /b 1
)

REM Pick a Python launcher: prefer "py" (Windows launcher), fall back to "python"
set PY=python
where py >nul 2>nul && set PY=py

if not exist "venv\Scripts\python.exe" (
    echo Creating virtual environment...
    %PY% -m venv venv || (echo [ERROR] Python not found. Install Python 3.10+ from python.org & pause & exit /b 1)
)
call venv\Scripts\activate

if not exist "venv\.installed" (
    echo Installing libraries...
    python -m pip install --upgrade pip
    pip install -r requirements.txt || (
        echo.
        echo [WARN] Pinned versions failed - your Python is probably 3.13 or newer.
        echo        Installing latest compatible versions instead...
        pip install pandas numpy scikit-learn nltk streamlit joblib matplotlib seaborn || (pause & exit /b 1)
    )
    echo ok> venv\.installed
)

if not exist "models\phishing_model.pkl" (
    python src\preprocessing.py || (pause & exit /b 1)
    python src\train.py || (pause & exit /b 1)
    python src\evaluator.py
)

echo.
echo ===== Starting website at http://localhost:8501 =====
start "" cmd /c "timeout /t 6 >nul & start http://localhost:8501"
streamlit run app.py --server.headless true --browser.gatherUsageStats false
pause
