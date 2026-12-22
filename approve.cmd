@echo off
cd /d "%~dp0"
set KALI_CU_CONFIG=%~dp0config\config.json
set PYEXE=%~dp0.venv\Scripts\python.exe
if not exist "%PYEXE%" set PYEXE=python
set PYTHONPATH=%~dp0src
if "%~1"=="" (
    echo Usage: approve.cmd ^<approval_id^>
    echo Pending approvals:
    "%PYEXE%" -m kali_computer_use approvals
    exit /b 1
)
"%PYEXE%" -m kali_computer_use approve "%~1"
