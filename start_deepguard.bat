@echo off
echo Starting DeepGuard System...
echo ============================

REM Kill any existing Python processes (optional, use with care)
taskkill /F /IM python.exe /T >nul 2>&1

echo [1/4] Starting Ollama AI Service (Phi-3)...
start "DeepGuard AI (Ollama)" cmd /k "ollama run phi3"

echo Waiting for AI to initialize...
timeout /t 5 >nul

echo [2/4] Starting Backend (Flask)...
start "DeepGuard Backend" cmd /k "cd backend && python app.py"

echo Waiting for backend to initialize...
timeout /t 5 >nul

echo [3/4] Starting Frontend (Next.js)...
start "DeepGuard Frontend" cmd /k "cd frontend && npm run dev"

echo [4/4] System Launched!
echo Access Dashboard at http://localhost:3000
pause
