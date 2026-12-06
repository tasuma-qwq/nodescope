@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
set "PYTHONUTF8=1"
pushd "%~dp0"
set "NO_PAUSE=0"
if not "%~1"=="" set "NO_PAUSE=1"
if not exist ".venv\Scripts\python.exe" goto check_python
".venv\Scripts\python.exe" -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if "%ERRORLEVEL%"=="0" goto existing
:check_python
python -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if "%ERRORLEVEL%"=="0" goto python
py -3 -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
if "%ERRORLEVEL%"=="0" goto launcher
echo Python 3.10+ is required. Install Python 3.10+ or download NodeScope-Windows-x64.zip from GitHub Releases.
set "DETECT_EXIT=1"
goto finished
:existing
".venv\Scripts\python.exe" scripts\launch_cli.py %*
set "DETECT_EXIT=%ERRORLEVEL%"
goto finished
:launcher
py -3 scripts\launch_cli.py %*
set "DETECT_EXIT=%ERRORLEVEL%"
goto finished
:python
python scripts\launch_cli.py %*
set "DETECT_EXIT=%ERRORLEVEL%"
:finished
echo.
if not "%NO_PAUSE%"=="0" goto exit_script
echo NodeScope finished. Results are in the exports folder.
pause
:exit_script
popd
exit /b %DETECT_EXIT%
