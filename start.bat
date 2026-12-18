@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

if not exist ".env" (
  if exist ".env.example" (
    copy ".env.example" ".env" >nul
    echo [start.bat] Created .env from .env.example - set GOOGLE_API_KEY before running audits.
  )
)

if not exist ".venv\Scripts\python.exe" (
  echo [start.bat] Creating Python virtual environment...
  python -m venv .venv
  .venv\Scripts\python.exe -m pip install --upgrade pip
  .venv\Scripts\python.exe -m pip install -r requirements.txt
)

docker info >nul 2>&1
if %ERRORLEVEL% equ 0 (
  docker image inspect bug-auditor-sandbox:latest >nul 2>&1
  if !ERRORLEVEL! neq 0 (
    echo [start.bat] Building bug-auditor-sandbox:latest Docker image...
    docker build -f docker\Sandbox.Dockerfile -t bug-auditor-sandbox:latest docker
  )
) else (
  echo [start.bat] Warning: Docker daemon is not running. Start Docker Desktop before running audits.
)

if not exist "frontend\node_modules" (
  echo [start.bat] Installing frontend dependencies...
  pushd frontend
  call npm install
  popd
)

echo [start.bat] Launching FastAPI backend (port 8000) and Vite React UI (port 5173)...
start "Bug-Auditor Backend" cmd /k ".venv\Scripts\python.exe -m uvicorn src.api.server:app --host 0.0.0.0 --port 8000"
start "Bug-Auditor Frontend" cmd /k "cd /d "%~dp0frontend" && npm run dev"

echo [start.bat] Dashboard available at http://localhost:5173
endlocal
