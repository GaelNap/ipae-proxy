@echo off
rem Starts the ipae-terminal-proxy bridge for the ipaeXplorer web app: it
rem follows the newest logs\modem_* / proxy_* / supervisor_* run folders and
rem streams their lines to the app (http://127.0.0.1:8734).
rem Every argument is passed to the bridge, for example:
rem   start-ipae-bridge.bat --spawn -- --log-level DEBUG
rem   start-ipae-bridge.bat --logs D:\bench\logs --port 8735
node "%~dp0ipae-proxy-bridge.mjs" %*
pause
