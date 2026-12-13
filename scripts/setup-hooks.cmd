@echo off
setlocal
git config core.hooksPath .githooks
if errorlevel 1 (
    echo ERROR: Failed to configure git core.hooksPath.
    exit /b 1
)
for /f "delims=" %%H in ('git config --get core.hooksPath') do set "HOOKS_PATH=%%H"
echo Git hooks path configured: %HOOKS_PATH%
if /i "%HOOKS_PATH%"==".githooks" (
    echo SUCCESS: Father-of-Main git hooks are now active.
    exit /b 0
) else (
    echo ERROR: Expected core.hooksPath to be .githooks, got: %HOOKS_PATH%
    exit /b 1
)
