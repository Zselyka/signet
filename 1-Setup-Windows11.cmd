@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0system\win11\setup-windows11.ps1" %*
if errorlevel 1 (
  echo.
  echo Windows 11 setup exited with an error. Review the message above.
  pause
  exit /b 1
)
endlocal
