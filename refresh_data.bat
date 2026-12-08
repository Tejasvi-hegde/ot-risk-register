@echo off
REM Downloads the latest CISA advisories, KEV, EPSS and NVD data, then rescores the register.
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python -m src.ingest_all
python -m src.report_results
pause
