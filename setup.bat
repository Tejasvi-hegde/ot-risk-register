@echo off
REM One-time setup: creates a virtual environment and installs the packages.
cd /d "%~dp0"
python -m venv .venv
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
echo.
echo Setup done. Next: run refresh_data.bat (needs internet), then run_app.bat
pause
