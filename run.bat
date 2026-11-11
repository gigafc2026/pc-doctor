@echo off
title PC Doctor
cd /d "%~dp0"

where pythonw >nul 2>&1
if %errorlevel%==0 (
    start "" pythonw "%~dp0app.py"
    exit /b 0
)

python "%~dp0app.py"
if errorlevel 1 (
    echo.
    echo Gagal menjalankan PC Doctor. Pastikan Python 3.10+ terpasang.
    pause
)
