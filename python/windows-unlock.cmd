@echo off
setlocal
set "DIR=%~dp0"

where python >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    python -c "import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)" >nul 2>nul
    if %ERRORLEVEL% EQU 0 (
        python "%DIR%windows-unlock.py" %*
        exit /b %ERRORLEVEL%
    )
)

where py >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    py -3 -c "import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)" >nul 2>nul
    if %ERRORLEVEL% EQU 0 (
        py -3 "%DIR%windows-unlock.py" %*
        exit /b %ERRORLEVEL%
    )
)

where python3 >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    python3 -c "import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)" >nul 2>nul
    if %ERRORLEVEL% EQU 0 (
        python3 "%DIR%windows-unlock.py" %*
        exit /b %ERRORLEVEL%
    )
)

echo Error: Python 3 is required to run windows-unlock.py 1>&2
exit /b 1
