@echo off
rem Fails when staged changes carry key material or secret-looking values (R-03, AUD-11).
rem Windows twin of check-staged-secrets.sh. Prints paths only, never values.
rem Opt-in pre-commit hook (Git for Windows):
rem   copy /Y chain-registry\scripts\gates\check-staged-secrets.cmd .git\hooks\pre-commit
setlocal enabledelayedexpansion
cd /d "%~dp0..\.." || exit /b 2

set "GITDIR="
for /f "usebackq delims=" %%G in (`git rev-parse --git-dir`) do set "GITDIR=%%G"
if "!GITDIR!"=="" (
  echo check-staged-secrets: not a git repository
  exit /b 2
)
set "TOP="
for /f "usebackq delims=" %%G in (`git rev-parse --show-toplevel`) do set "TOP=%%G"
cd /d "!TOP!" || exit /b 2

set "ANY="
set "BAD="
for /f "usebackq delims=" %%F in (`git diff --cached --name-only --diff-filter=ACMR`) do set "ANY=1"
for /f "usebackq delims=" %%F in (`git diff --cached --name-only --diff-filter=ACMR -- ":(glob)**/*.key" ":(glob)**/*.pem" ":(glob)**/node.env" ":(glob)**/.env" ":(glob)**/secrets/**" ":(glob)**/operator-ipc-keys*.json"`) do set "BAD=1"
if "!ANY!"=="" (
  echo check-staged-secrets: no staged files
  exit /b 0
)

set /a STATUS=0
if "!BAD!"=="1" (
  echo check-staged-secrets: refusing to commit key material or secret files:
  for /f "usebackq delims=" %%F in (`git diff --cached --name-only --diff-filter=ACMR -- ":(glob)**/*.key" ":(glob)**/*.pem" ":(glob)**/node.env" ":(glob)**/.env" ":(glob)**/secrets/**" ":(glob)**/operator-ipc-keys*.json"`) do echo   %%F
  echo   remove them from the index; keep them outside the repository
  set /a STATUS=1
)

set "PATTERN=(PRIVATE|PRIVKEY|SECRET|SEED|MNEMONIC)[A-Z0-9_]*[[:space:]]*[:=][[:space:]]*(0x)?[0-9a-fA-F]{64}"
set "HITS="
for /f "usebackq delims=" %%F in (`git diff --cached --name-only --diff-filter=ACMR`) do (
  for /f "usebackq delims=" %%H in (`git grep --cached -I -l -E "!PATTERN!" -- "%%F"`) do set "HITS=!HITS! %%F"
)
if not "!HITS!"=="" (
  echo check-staged-secrets: staged files contain a 64-hex value assigned to a secret-looking name:
  for %%F in (!HITS!) do echo   %%F
  echo   values are never printed; replace the fixture with a throwaway key
  set /a STATUS=1
)

if "!STATUS!"=="0" echo check-staged-secrets: no key material or secret-looking values staged
exit /b !STATUS!
