#!/bin/bash
cd "$(dirname "$0")/backend"
pip3 install -r requirements.txt
echo
echo "Open http://127.0.0.1:5000 in your browser"
python3 app.py
