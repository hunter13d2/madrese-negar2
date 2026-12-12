@echo off
rem ============================================================
rem  School-Negar - admin console launcher
rem  1) Starts the server only if it is not already running
rem  2) Waits until the server answers
rem  3) Opens the admin console in the default browser
rem ============================================================
cd /d "%~dp0"
set "URL=http://localhost:3000"

curl -s -o nul -m 2 %URL%/api/me
if not %errorlevel%==0 start "School-Negar Server (keep this window open)" /min node server.js

set /a tries=0
:wait
curl -s -o nul -m 2 %URL%/api/me
if %errorlevel%==0 goto ready
set /a tries+=1
if %tries% geq 20 goto failed
ping -n 2 127.0.0.1 >nul
goto wait

:failed
echo.
echo  The server did not start. Is Node.js installed?  https://nodejs.org
echo.
pause
exit /b 1

:ready
start "" "%URL%/admin.html"
exit /b 0
