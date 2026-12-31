@echo off
cd /d "%~dp0"
title AegisVeil Studio v2.0 - Local Zero-Knowledge Server
echo ============================================================
echo   AegisVeil Studio v2.0 - AI Privacy Firewall ^& Threat X-Ray
echo   Dev Winter of Creativity Hackathon Edition
echo ============================================================
echo.
echo Serving folder: %CD%
echo Opening http://127.0.0.1:8765 ...
start "" powershell -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Milliseconds 700; Start-Process 'http://127.0.0.1:8765'"
python -m http.server 8765 --bind 127.0.0.1

