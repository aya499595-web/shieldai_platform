@echo off
title CyberAI Shield - Local Server
echo Starting CyberAI Shield on http://localhost:8080 ...
start "" "http://localhost:8080"
python -m http.server 8080
pause
