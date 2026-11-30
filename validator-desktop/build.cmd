@echo off
setlocal EnableDelayedExpansion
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
rem
rem Paths under "Program Files (x86)" are only expanded on top-level lines or
rem with !delayed! expansion: inside a parenthesized block the ")" would end
rem the block.

set "PF86=%ProgramFiles(x86)%"
set "PF64=%ProgramFiles%"
set "VSINSTALL="
set "VSWHERE=%PF86%\Microsoft Visual Studio\Installer\vswhere.exe"
set "VSWHERE_OUT=%TEMP%\creg-console-vswhere-%RANDOM%.txt"
if not exist "%VSWHERE%" goto fallback
"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%VSWHERE_OUT%" 2>nul
set /p VSINSTALL=<"%VSWHERE_OUT%"
del "%VSWHERE_OUT%" >nul 2>&1

:fallback
rem vswhere can miss instances whose registration is incomplete; try the
rem standard install locations before giving up.
if defined VSINSTALL goto found
for %%B in ("!PF86!" "!PF64!") do for %%V in (18 2022) do for %%E in (BuildTools Community Professional Enterprise) do (
  if not defined VSINSTALL if exist "%%~B\Microsoft Visual Studio\%%V\%%E\Common7\Tools\VsDevCmd.bat" set "VSINSTALL=%%~B\Microsoft Visual Studio\%%V\%%E"
)
if defined VSINSTALL goto found
echo ERROR: no Visual Studio installation with the C++ x64 build tools was found.
echo Install "Desktop development with C++" from Visual Studio Build Tools.
exit /b 1

:found
echo Using Visual Studio at %VSINSTALL%
call "%VSINSTALL%\Common7\Tools\VsDevCmd.bat" -arch=amd64 -host_arch=amd64 >nul
where link.exe >nul 2>&1
if errorlevel 1 goto nolink

cd /d "%~dp0"
if "%~1"=="" goto trial
node scripts\release-windows.mjs --version %*
goto result

:trial
node scripts\release-windows.mjs --version v0.0.0-local --allow-dirty --allow-toolchain-drift --skip-npm-ci

:result
if errorlevel 1 goto failed
echo.
echo Build finished; see the release directory printed above.
exit /b 0

:nolink
echo ERROR: link.exe is unavailable after loading %VSINSTALL%.
exit /b 1

:failed
echo.
echo BUILD FAILED
exit /b 1
