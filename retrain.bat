@echo off
REM Retrains the model, refreshes the benchmark and runs all automated tests.
cd /d "%~dp0"
call venv\Scripts\activate
python src\preprocessing.py || (pause & exit /b 1)
python src\train.py || (pause & exit /b 1)
python src\evaluator.py || (pause & exit /b 1)
echo.
echo ===================== AUTOMATED TESTS =====================
python tests\test_detector.py
echo.
echo Done. If the website is running, it picks up the new model automatically.
pause
