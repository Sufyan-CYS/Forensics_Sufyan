@echo off
REM Forensics_Sufyan - serves the site on this PC and on the local network (port 8000)
cd /d "%~dp0"
if not exist "frontend\dist\index.html" (
  echo Building frontend...
  pushd frontend & call npm install & call npm run build & popd
)
echo.
echo  Forensics_Sufyan is running:
echo    This PC:          http://localhost:8000
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /c:"IPv4"') do echo    Network address: http:/%%a:8000
echo  (use the 192.168.x.x address of your Wi-Fi from other devices)
echo.
start "" http://localhost:8000
python -W ignore -m uvicorn api:app --app-dir backend --host 0.0.0.0 --port 8000
