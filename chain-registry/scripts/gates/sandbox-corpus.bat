@echo off
setlocal EnableExtensions
rem P1-06 sandbox corpus gate, Windows wrapper.
rem The gate itself runs on the dedicated P1-00 test box; this forwards over SSH.
rem Set CREG_SANDBOX_TESTBOX=user@host, CREG_SANDBOX_REMOTE_REPO=/absolute/path,
rem and CREG_BENCH_IMAGE before calling. Optional: CREG_SANDBOX_SSH_KEY.
rem The remote path must be absolute (the wrapper does not expand ~).

if "%CREG_SANDBOX_TESTBOX%"=="" (
  echo GATE sandbox-corpus SKIP ^(CREG_SANDBOX_TESTBOX not set^)
  exit /b 0
)
if "%CREG_SANDBOX_REMOTE_REPO%"=="" (
  echo GATE sandbox-corpus SKIP ^(CREG_SANDBOX_REMOTE_REPO not set^)
  exit /b 0
)
if "%CREG_BENCH_IMAGE%"=="" (
  echo GATE sandbox-corpus FAIL ^(CREG_BENCH_IMAGE not set^)
  exit /b 1
)

set "KEY=%CREG_SANDBOX_SSH_KEY%"
if "%KEY%"=="" set "KEY=%USERPROFILE%\.ssh\google_compute_engine"
if not exist "%KEY%" (
  echo GATE sandbox-corpus SKIP ^(SSH key not found: %KEY%^)
  exit /b 0
)

set "REMOTE_CMD=cd '%CREG_SANDBOX_REMOTE_REPO%' && CREG_BENCH_IMAGE='%CREG_BENCH_IMAGE%' bash scripts/gates/sandbox-corpus.sh %*"
ssh -o BatchMode=yes -o ConnectTimeout=15 -i "%KEY%" "%CREG_SANDBOX_TESTBOX%" "%REMOTE_CMD%"
set "RC=%errorlevel%"
if not "%RC%"=="0" (
  echo GATE sandbox-corpus FAIL exit %RC%
  exit /b %RC%
)
echo GATE sandbox-corpus PASS
exit /b 0
