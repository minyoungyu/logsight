@echo off
chcp 65001 >nul
cd /d "%~dp0"
title LogFinder 무대 시연
where python >nul 2>nul
if errorlevel 1 (
  echo [오류] Python이 필요합니다. https://www.python.org 에서 설치한 뒤 다시 실행하세요.
  pause & exit /b 1
)
if not exist .venv (
  echo [처음 실행] 가상환경과 필요한 패키지를 설치합니다. 1~2분 걸립니다...
  python -m venv .venv
  call .venv\Scripts\activate.bat
  python -m pip install -q --upgrade pip
  python -m pip install -q -e ".[web]" moto
) else (
  call .venv\Scripts\activate.bat
)
echo.
echo [시작] 시연 서버를 켭니다. 잠시 후 브라우저 두 개(대시보드 + 조종판)가 열립니다.
echo        창을 닫으려면 이 검은 창에서 Ctrl+C 를 누르세요.
echo.
python scripts\stage_demo.py --empty
pause
