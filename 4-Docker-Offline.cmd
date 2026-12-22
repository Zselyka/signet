@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0system\win11\docker-offline.ps1" %*
if errorlevel 1 (
  echo.
  echo Docker offline launcher exited with an error. Review the message above.
  pause
  exit /b 1
)
endlocal
