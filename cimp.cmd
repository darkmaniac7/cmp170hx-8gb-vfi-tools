@echo off
setlocal EnableExtensions EnableDelayedExpansion
title CiMP AIO Launcher (WSL)

rem Resize classic Windows conhost cleanly to 120x40 when not inside Windows Terminal.
if not defined WT_SESSION mode con: cols=120 lines=40 >nul 2>&1

rem 1. Verify wsl.exe exists (never run silent installs).
where wsl.exe >nul 2>&1
if errorlevel 1 (
  echo.
  echo ERROR: Windows Subsystem for Linux ^(WSL^) is not installed on this PC.
  echo CiMP does not install WSL automatically.
  echo.
  echo Install Ubuntu in an Administrator PowerShell window, then reboot:
  echo   wsl --install -d Ubuntu-24.04
  echo.
  pause
  exit /b 1
)

rem 2. Verify a WSL Linux distro is installed and runnable (never run silent installs).
wsl.exe -- true >nul 2>&1
if errorlevel 1 (
  echo.
  echo ERROR: No initialized WSL Linux distribution is ready.
  echo CiMP does not install or configure a Linux distro silently.
  echo.
  echo Open PowerShell and install or finish first-run setup for Ubuntu:
  echo   wsl --install -d Ubuntu-24.04
  echo   wsl --list --verbose
  echo.
  pause
  exit /b 1
)

set "REPO_WIN=%~dp0"
if "%REPO_WIN:~-1%"=="\" set "REPO_WIN=%REPO_WIN:~0,-1%"

rem 3. Detect Windows CRLF line endings in ./cimp (causes Linux status 127).
wsl.exe --cd "%REPO_WIN%" -- sh -c "head -n 1 ./cimp 2>/dev/null | od -An -tx1 | grep -q ' 0d'" >nul 2>&1
if not errorlevel 1 (
  echo.
  echo ERROR: ./cimp has Windows CRLF line endings and cannot execute in WSL.
  echo This happens when cloning with Git for Windows ^(core.autocrlf=true^).
  echo.
  echo Recommended fix: clone the repository inside WSL ^(Ubuntu^) instead:
  echo   wsl -d Ubuntu-24.04 -- bash -lc "git clone https://github.com/darkmaniac7/cmp170hx-8gb-vfi-tools.git ~/cimp"
  echo.
  echo Or fix line endings in this checkout from Git Bash / PowerShell:
  echo   git config core.autocrlf false
  echo   git rm --cached -r . ^&^& git reset --hard
  echo.
  pause
  exit /b 1
)

rem 4. If arguments were supplied, forward them directly into WSL ./cimp.
if not "%~1"=="" goto :run_args

:menu
cls
echo ==============================================================================
echo   CiMP AIO - Windows / WSL Launcher  (recommended terminal: 120x40)
echo ==============================================================================
echo.
echo   [1] Start CiMP AIO Console              (./cimp start)
echo   [2] Offline Simulated Example + Obs     (./cimp demo --open-browser)
echo   [3] Guided Bench Setup Wizard           (./cimp setup)
echo   [4] Open Observer in Windows Browser    (./cimp observe --open)
echo   [5] Run Bench Health Check              (./cimp config --test)
echo   [Q] Quit
echo.
set "CHOICE="
set /p "CHOICE=Select [1-5, Q]: "
if /i "%CHOICE%"=="1" goto :do_start
if /i "%CHOICE%"=="2" goto :do_demo
if /i "%CHOICE%"=="3" goto :do_setup
if /i "%CHOICE%"=="4" goto :do_observe
if /i "%CHOICE%"=="5" goto :do_test
if /i "%CHOICE%"=="Q" exit /b 0
goto :menu

:do_start
wsl.exe --cd "%REPO_WIN%" -- ./cimp start
goto :after_run

:do_demo
wsl.exe --cd "%REPO_WIN%" -- ./cimp demo --open-browser
goto :after_run

:do_setup
wsl.exe --cd "%REPO_WIN%" -- ./cimp setup
goto :after_run

:do_observe
wsl.exe --cd "%REPO_WIN%" -- ./cimp observe --open
goto :after_run

:do_test
wsl.exe --cd "%REPO_WIN%" -- ./cimp config --test
goto :after_run

:run_args
rem Auto-open Observer in the Windows browser for `cimp.cmd observe` or `cimp.cmd demo` unless opted out.
rem Exact token loop avoids substring matches like -h inside --host.
set "FIRST_ARG=%~1"
set "EXTRA_FLAG="
if /i "%FIRST_ARG%"=="observe" (
  set "OBS_OPT_OUT=0"
  for %%A in (%*) do (
    if /i "%%~A"=="--json" set "OBS_OPT_OUT=1"
    if /i "%%~A"=="--help" set "OBS_OPT_OUT=1"
    if /i "%%~A"=="-h" set "OBS_OPT_OUT=1"
    if /i "%%~A"=="--no-open" set "OBS_OPT_OUT=1"
    if /i "%%~A"=="--open" set "OBS_OPT_OUT=1"
  )
  if "!OBS_OPT_OUT!"=="0" set "EXTRA_FLAG=--open"
)
if /i "%FIRST_ARG%"=="demo" (
  set "DEMO_OPT_OUT=0"
  for %%A in (%*) do (
    if /i "%%~A"=="--json" set "DEMO_OPT_OUT=1"
    if /i "%%~A"=="--summary" set "DEMO_OPT_OUT=1"
    if /i "%%~A"=="--all-scenes" set "DEMO_OPT_OUT=1"
    if /i "%%~A"=="--no-observer" set "DEMO_OPT_OUT=1"
    if /i "%%~A"=="--help" set "DEMO_OPT_OUT=1"
    if /i "%%~A"=="-h" set "DEMO_OPT_OUT=1"
    if /i "%%~A"=="--open-browser" set "DEMO_OPT_OUT=1"
  )
  if "!DEMO_OPT_OUT!"=="0" set "EXTRA_FLAG=--open-browser"
)
if defined EXTRA_FLAG (
  wsl.exe --cd "%REPO_WIN%" -- ./cimp %* %EXTRA_FLAG%
) else (
  wsl.exe --cd "%REPO_WIN%" -- ./cimp %*
)

:after_run
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo.
  echo CiMP exited with status %RC%.
  pause
)
exit /b %RC%
