@echo off
title Build PC Doctor
cd /d "%~dp0"

echo [1/3] Memasang PyInstaller bila belum ada...
python -m pip install --quiet --upgrade pyinstaller || goto :error

echo [2/3] Membangun PCDoctor.exe...
python -m PyInstaller --noconfirm --clean ^
    --onefile --windowed ^
    --name PCDoctor ^
    --hidden-import pcdoctor.ui ^
    --hidden-import pcdoctor.cli ^
    app.py || goto :error

echo [3/3] Selesai.
echo.
echo Hasil: %~dp0dist\PCDoctor.exe
echo Jalankan sebagai administrator untuk pemeriksaan yang lengkap.
pause
exit /b 0

:error
echo.
echo Build gagal. Lihat pesan di atas.
pause
exit /b 1
