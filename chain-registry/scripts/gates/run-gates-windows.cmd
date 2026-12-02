@echo off
setlocal
rem Canonical Windows gate runner for CREG.
rem Linux gates run in creg-node-test:1.98.1 with the workspace mounted read-only;
rem the desktop and contract gates run on the host. Paths derive from %~dp0.

set "SCRIPT_DIR=%~dp0"
cd /d "%SCRIPT_DIR%"
cd ..
cd ..
cd ..
set "REPO_ROOT=%CD%"
set "LOG_DIR=%USERPROFILE%\.cargo-targets\phase0-logs"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"
set "SUMMARY=%LOG_DIR%\gates-summary.log"
if exist "%SUMMARY%" del "%SUMMARY%"
set "FAILED=0"
>> "%SUMMARY%" echo GATES START %DATE% %TIME%
>> "%SUMMARY%" echo REPO %REPO_ROOT%

echo === Linux gates, container creg-node-test:1.98.1 ===
docker run --rm --name creg-gates --memory 3g -e CARGO_BUILD_JOBS=2 ^
  -v "%REPO_ROOT%\chain-registry:/src:ro" ^
  -v creg-test-cargo-registry:/usr/local/cargo/registry ^
  -v creg-test-target:/target ^
  creg-node-test:1.98.1 bash /src/scripts/gates/run-linux-gates.sh > "%LOG_DIR%\gates-linux.log" 2>&1
set "RC=%errorlevel%"
type "%LOG_DIR%\gates-linux.log"
findstr /B "GATE " "%LOG_DIR%\gates-linux.log" >> "%SUMMARY%"
if not "%RC%"=="0" set "FAILED=1"
if not "%RC%"=="0" >> "%SUMMARY%" echo GATE linux-container FAIL exit %RC%
if "%RC%"=="0" >> "%SUMMARY%" echo GATE linux-container PASS
if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools\Common7\Tools\VsDevCmd.bat" set "VSDEV=%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools\Common7\Tools\VsDevCmd.bat"
if not exist "%VSDEV%" set "VSDEV=%ProgramFiles%\Microsoft Visual Studio\18\Community\Common7\Tools\VsDevCmd.bat"
call "%VSDEV%" -arch=amd64 -host_arch=amd64
cd /d "%REPO_ROOT%\validator-desktop"
call npm.cmd run build
call :mark desktop-npm-build %errorlevel%
call npm.cmd run lint
call :mark desktop-npm-lint %errorlevel%
call npm.cmd test
call :mark desktop-npm-test %errorlevel%
cd /d "%REPO_ROOT%\validator-desktop\src-tauri"
set "CARGO_TARGET_DIR=%USERPROFILE%\.cargo-targets\creg-desktop"
set "CARGO_INCREMENTAL=0"
set "CARGO_PROFILE_DEV_DEBUG=0"
set "CARGO_PROFILE_TEST_DEBUG=0"
set "CARGO_BUILD_JOBS=4"
cargo fmt --check > "%LOG_DIR%\desktop-fmt.log" 2>&1
call :mark desktop-rust-fmt %errorlevel%
cargo test --offline --all-targets > "%LOG_DIR%\desktop-test.log" 2>&1
call :mark desktop-rust-test %errorlevel%
cd /d "%REPO_ROOT%\chain-registry"
set "FORGE=forge"
if exist "%USERPROFILE%\.foundry\bin\forge.exe" set "FORGE=%USERPROFILE%\.foundry\bin\forge.exe"
"%FORGE%" test --offline
call :mark contracts-forge-test %errorlevel%
rem P1-06 sandbox corpus gate: opt-in because it needs the dedicated test box
rem and a full run takes ~50 minutes.
if /I "%CREG_SANDBOX_GATE%"=="1" (
  call "%~dp0sandbox-corpus.bat" > "%LOG_DIR%\sandbox-gate.log" 2>&1
  if errorlevel 1 set "FAILED=1"
  type "%LOG_DIR%\sandbox-gate.log"
  findstr /B "GATE " "%LOG_DIR%\sandbox-gate.log" >> "%SUMMARY%"
) else (
  echo GATE sandbox-corpus SKIP ^(set CREG_SANDBOX_GATE=1 to run on the test box^)
  >> "%SUMMARY%" echo GATE sandbox-corpus SKIP (set CREG_SANDBOX_GATE=1)
)
echo.
if "%FAILED%"=="0" goto summary_pass
echo SUMMARY: FAIL
>> "%SUMMARY%" echo SUMMARY: FAIL
exit /b 1
:summary_pass
echo SUMMARY: PASS
>> "%SUMMARY%" echo SUMMARY: PASS
exit /b 0
:mark
if not "%2"=="0" goto mark_fail
echo GATE %1 PASS
>> "%SUMMARY%" echo GATE %1 PASS
exit /b 0
:mark_fail
echo GATE %1 FAIL exit %2
>> "%SUMMARY%" echo GATE %1 FAIL exit %2
set "FAILED=1"
exit /b 0
