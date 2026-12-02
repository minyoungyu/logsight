@echo off
cd /d "%~dp0"
set PYTHONUTF8=1
set PYTHONDONTWRITEBYTECODE=1
title LogFinder
"%~dp0python\python.exe" "%~dp0start.py" %*
if errorlevel 1 pause
