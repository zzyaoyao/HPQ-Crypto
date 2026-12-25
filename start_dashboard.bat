@echo off
cd /d "%~dp0"
python -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false --theme.base light --theme.primaryColor "#116C88"
if errorlevel 1 pause
