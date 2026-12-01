@echo off
REM Re-runs the ML pipeline and the automated tests (no reinstall).
cd /d "%~dp0"
call venv\Scripts\activate
python src\preprocessing.py || (pause & exit /b 1)
python src\train.py || (pause & exit /b 1)
python src\evaluator.py || (pause & exit /b 1)
echo.
echo ===================== AUTOMATED TESTS =====================
python tests\test_detector.py
echo.
echo Done. Refresh the website (F5) to use the new model.
pause
