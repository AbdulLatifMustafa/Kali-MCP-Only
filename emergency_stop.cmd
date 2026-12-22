@echo off
cd /d "%~dp0"
set KALI_CU_CONFIG=%~dp0config\config.json
set PYEXE=%~dp0.venv\Scripts\python.exe
if not exist "%PYEXE%" set PYEXE=python
set PYTHONPATH=%~dp0src
"%PYEXE%" -m kali_computer_use estop --reason "Emergency stop via emergency_stop.cmd"
