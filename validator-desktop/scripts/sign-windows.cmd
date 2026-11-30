@echo off
rem Authenticode-sign one file for the console release (Tauri signCommand and
rem the CLI sidecar). Fails, and so fails the release, when signing fails.
rem
rem Required environment:
rem   CREG_SIGN_CERT_THUMBPRINT  SHA-1 thumbprint of the code-signing certificate
rem                              installed in the CurrentUser or LocalMachine "My" store
rem                              (an HSM- or cloud-backed key works the same way
rem                              once its certificate is in the store).
rem   CREG_SIGNTOOL              signtool.exe from the Windows SDK (set by release-windows.mjs)
rem Optional:
rem   CREG_SIGN_TIMESTAMP_URL    RFC 3161 timestamp server (default http://timestamp.digicert.com)
setlocal
if "%~1"=="" (
  echo usage: sign-windows.cmd ^<file^> 1>&2
  exit /b 2
)
if "%CREG_SIGN_CERT_THUMBPRINT%"=="" (
  echo CREG_SIGN_CERT_THUMBPRINT is not set 1>&2
  exit /b 2
)
if "%CREG_SIGNTOOL%"=="" set CREG_SIGNTOOL=signtool.exe
if "%CREG_SIGN_TIMESTAMP_URL%"=="" set CREG_SIGN_TIMESTAMP_URL=http://timestamp.digicert.com
"%CREG_SIGNTOOL%" sign /sha1 %CREG_SIGN_CERT_THUMBPRINT% /fd sha256 /tr "%CREG_SIGN_TIMESTAMP_URL%" /td sha256 /d "CREG Validator Console" "%~1"
if errorlevel 1 exit /b 1
"%CREG_SIGNTOOL%" verify /pa /q "%~1"
exit /b %errorlevel%
