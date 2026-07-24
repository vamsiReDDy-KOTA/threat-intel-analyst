@echo off
echo ====================================================================
echo AEGIS-AI: Conversational Threat Intelligence Analyst Agent Launcher
echo ====================================================================
echo Installing dependencies if needed...
pip install -r requirements.txt

echo Starting FastAPI Backend Server on http://localhost:8000...
start /b python -m uvicorn backend.app.main:app --port 8000

echo Starting Web Frontend Server on http://localhost:3000...
python -m http.server 3000 --directory frontend
