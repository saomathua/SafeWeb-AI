@echo off
setlocal
cd /d "%~dp0"
where docker >nul 2>nul
if errorlevel 1 set "PATH=%PATH%;%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin;%ProgramFiles%\Docker\Docker\resources\bin"
docker info >nul 2>nul
if errorlevel 1 (
  echo Docker Engine is unavailable. Open Docker Desktop and wait until the engine is running.
  pause
  exit /b 1
)
echo Starting SafeWeb. The initial build trains four models and may take several minutes.
docker compose up -d --wait --wait-timeout 180
if errorlevel 1 (
  docker compose ps -a
  docker compose logs --tail 35
  pause
  exit /b 1
)
echo SafeWeb is ready at http://127.0.0.1:8501
start "" "http://127.0.0.1:8501"
