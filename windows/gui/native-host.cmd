@echo off
rem FierSec Genesis browser extension bridge. The browser starts this when
rem the extension asks the app something; it is not meant to be run by hand.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0native-host.ps1" %*
