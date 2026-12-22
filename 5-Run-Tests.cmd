@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0system\win11\run-tests.ps1" %*
if errorlevel 1 (
  echo.
  echo Automated test runner exited with an error. Review the message above.
  pause
  exit /b 1
)
endlocal
