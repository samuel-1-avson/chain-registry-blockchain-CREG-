@echo off
setlocal
rem Windows build entry point for the CREG Validator Console. It loads the
rem installed Visual Studio C++ tools and runs scripts\release-windows.mjs,
rem the same script CI uses, so every step's exit code is checked.
rem
rem   build.cmd                         trial build of this checkout (unsigned,
rem                                     uncommitted changes and toolchain drift
rem                                     allowed, existing node_modules reused)
rem   build.cmd v0.4.12-testnet [opts]  release build; see release-windows.mjs
rem
rem A trial build compiles the CREG CLI too. Pass --cli-exe <path> to reuse a
rem creg.exe built from the same revision with the same version.

set "VSINSTALL="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq tokens=*" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINSTALL=%%i"
)
if not defined VSINSTALL (
  rem vswhere can miss instances whose registration is incomplete; try the
  rem standard install locations before giving up.
  for %%E in (BuildTools Community Professional Enterprise) do (
    for %%V in (18 2022) do (
      if not defined VSINSTALL if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\%%V\%%E\Common7\Tools\VsDevCmd.bat" set "VSINSTALL=%ProgramFiles(x86)%\Microsoft Visual Studio\%%V\%%E"
      if not defined VSINSTALL if exist "%ProgramFiles%\Microsoft Visual Studio\%%V\%%E\Common7\Tools\VsDevCmd.bat" set "VSINSTALL=%ProgramFiles%\Microsoft Visual Studio\%%V\%%E"
    )
  )
)
if not defined VSINSTALL (
  echo ERROR: no Visual Studio installation with the C++ x64 build tools was found.
  echo Install "Desktop development with C++" from Visual Studio Build Tools.
  exit /b 1
)
call "%VSINSTALL%\Common7\Tools\VsDevCmd.bat" -arch=amd64 -host_arch=amd64 >nul
where link.exe >nul 2>&1
if errorlevel 1 (
  echo ERROR: link.exe is unavailable after loading %VSINSTALL%.
  exit /b 1
)

cd /d "%~dp0"
if "%~1"=="" (
  node scripts\release-windows.mjs --version v0.0.0-local --allow-dirty --allow-toolchain-drift --skip-npm-ci
) else (
  node scripts\release-windows.mjs --version %*
)
if errorlevel 1 (
  echo.
  echo BUILD FAILED
  exit /b 1
)
echo.
echo Build finished; see validator-desktop\release\
exit /b 0
