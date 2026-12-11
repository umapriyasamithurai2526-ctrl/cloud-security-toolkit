@echo off
cd /d "%~dp0backend"
py -m pip install -r requirements.txt
echo.
echo Open http://127.0.0.1:5000 in your browser
py app.py
pause
