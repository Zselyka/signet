@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0system\win11\launch-streamlit.ps1" %*
if errorlevel 1 (
  echo.
  echo Core Streamlit launcher exited with an error. Review the message above.
  pause
  exit /b 1
)
endlocal
