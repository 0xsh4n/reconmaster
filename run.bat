@echo off
REM ReconMaster launcher for Windows
cd /d "%~dp0"
python -m pip install -r requirements.txt >nul 2>&1
python app.py %*
