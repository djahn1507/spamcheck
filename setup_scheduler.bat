@echo off
echo Erstelle Windows Scheduled Task "AI-Spamcheck" (taeglich 22:00)...

schtasks /create /tn "AI-Spamcheck" /tr "python \"%~dp0spamcheck.py\"" /sc daily /st 22:00 /f

if %errorlevel% equ 0 (
    echo Task erfolgreich erstellt!
    echo Der Spamcheck laeuft jetzt taeglich um 22:00 Uhr.
) else (
    echo FEHLER: Task konnte nicht erstellt werden.
    echo Bitte als Administrator ausfuehren.
)

pause
