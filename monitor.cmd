@echo off
title Kali-MCP-Only Live Monitor ^& CLI
cd /d "%~dp0"
set PYTHONIOENCODING=utf-8
set KALI_CU_CONFIG=%~dp0config\config.json
set PYEXE=%~dp0.venv\Scripts\python.exe
if not exist "%PYEXE%" set PYEXE=python
set PYTHONPATH=%~dp0src

"%PYEXE%" -m kali_computer_use monitor --history 10
if errorlevel 1 (
    echo.
    echo [ERROR] Monitor exited with an error. Run setup.ps1 first if .venv is missing.
    pause
)
