#!/usr/bin/env bash
# Fails when staged changes carry key material or secret-looking values (R-03, AUD-11).
#
# Checks the index (what the next commit would contain), never the working tree
# alone, and never prints a matched value: only the path, the line and the
# variable name.
#
# Install as an opt-in pre-commit hook:
#   ln -sf ../../scripts/gates/check-staged-secrets.sh .git/hooks/pre-commit
#   chmod +x .git/hooks/pre-commit            # or: cp scripts/gates/check-staged-secrets.sh .git/hooks/pre-commit
set -uo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root" || exit 2

if ! git rev-parse --git-dir >/dev/null 2>&1; then
  echo "check-staged-secrets: not a git repository" >&2
  exit 2
fi
# Work from the repository top level so `git diff --name-only` paths and the
# pathspecs passed to `git grep` agree (this script lives in a subdirectory).
top="$(git rev-parse --show-toplevel)"
cd "$top" || exit 2

staged="$(git diff --cached --name-only --diff-filter=ACMR)"
if [ -z "$staged" ]; then
  echo "check-staged-secrets: no staged files"
  exit 0
fi

status=0

# 1. Path policy. Examples are allowed; real files are not.
bad_paths="$(printf '%s\n' "$staged" \
  | grep -E '(\.key|\.pem)$|(^|/)node\.env$|(^|/)\.env$|(^|/)secrets/|(^|/)operator-ipc-keys[^/]*\.json$' \
  | grep -v -E '\.example$' || true)"
if [ -n "$bad_paths" ]; then
  echo "check-staged-secrets: refusing to commit key material or secret files:" >&2
  printf '  %s\n' $bad_paths >&2
  echo "  (remove them from the index; keep them outside the repository)" >&2
  status=1
fi

# 2. Content policy: a 64-hex value assigned to a secret-looking name.
# Only staged files are scanned: tracked dev fixtures elsewhere (for example the
# Anvil lab compose file) must not block an unrelated commit.
pattern='(PRIVATE|PRIVKEY|SECRET|SEED|MNEMONIC)[A-Z0-9_]*[[:space:]]*[:=][[:space:]]*["'"'"']?(0x)?[0-9a-fA-F]{64}'
hits=""
while IFS= read -r -d '' path; do
  match="$(git grep --cached -I -n -E "$pattern" -- "$path" 2>/dev/null || true)"
  if [ -n "$match" ]; then
    hits="${hits}${match}"$'\n'
  fi
done < <(git diff --cached --name-only -z --diff-filter=ACMR)
if [ -n "$hits" ]; then
  echo "check-staged-secrets: staged files contain a 64-hex value assigned to a secret-looking name:" >&2
  printf '%s\n' "$hits" | sed -E \
    's/^([^:]+):([0-9]+):.*([A-Za-z0-9_]*(PRIVATE|PRIVKEY|SECRET|SEED|MNEMONIC)[A-Za-z0-9_]*)[[:space:]]*[:=].*/\1:\2: \3 = <redacted>/' \
    | sed 's/^/  /' >&2
  echo "  (values are never printed; replace the fixture with a throwaway key)" >&2
  status=1
fi

if [ "$status" -eq 0 ]; then
  echo "check-staged-secrets: no key material or secret-looking values staged"
fi
exit "$status"
