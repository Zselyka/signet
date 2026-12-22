@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0system\desktop\scripts\launch-windows.ps1" %*
if errorlevel 1 (
  echo.
  echo Signet launcher exited with an error. Review the message above.
  pause
  exit /b 1
)
endlocal
