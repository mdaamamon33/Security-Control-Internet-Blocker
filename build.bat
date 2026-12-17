@echo off
cd /d "%~dp0"
REM Builds ONE portable EXE with your icon (asks for Administrator when launched)
pip install -r requirements.txt
pyinstaller --noconfirm --onefile --noconsole --uac-admin --name SecurityControlInternetBlocker --icon icon.ico app.py
echo.
echo Done: dist\SecurityControlInternetBlocker.exe
pause
