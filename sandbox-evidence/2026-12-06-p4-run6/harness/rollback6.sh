#!/usr/bin/env bash
# P4 run 6: rehearse the CREG_SANDBOX_UID rollback exactly as PR #191 documents.
#   R1 negative: the OLD documented command (recreate only creg-sandboxd) must
#      make sandboxd refuse with "cannot replace stale Unix socket".
#   R2 new: down; volume rm <project>_creg_zone_ipc; up -d with the variables.
#   R3 return trip: the same without the variables.
# `sudo` strips exported variables, so the rollback values go in a second
# --env-file. Never `down -v`: chain data, rootfs and inbox must survive.
# Needs the creg-shadow stack from stage1-shadow.sh.
set -u
. "$(dirname "$0")/lib6.sh"
note "START rollback6"
RB="$P6/rollback.env"
printf 'CREG_SANDBOX_UID_MAP=off\nCREG_SANDBOX_UID=10003\nCREG_SANDBOX_GID=10003\n' > "$RB"
KEEP_VOLS="creg_chain_data creg_rootfs creg_sandbox_inbox"

vols_kept() { # print and check the three volumes that must survive
  local v ok=1
  for v in $KEEP_VOLS; do
    if $D volume inspect "${PROJECT}_$v" > /dev/null 2>&1; then echo "volume ${PROJECT}_$v: present"; else echo "volume ${PROJECT}_$v: MISSING"; ok=0; fi
  done
  [ "$ok" = 1 ]
}

# ── R1 old command: expect a clear refusal, not a silent bind ──────────────
EXTRA_ENV="$RB" compose up -d --no-build creg-sandboxd > "$RAW/r1-old-command.txt" 2>&1
for i in $(seq 1 24); do
  $D logs "$SBX" 2>&1 | grep -q 'cannot replace stale Unix socket' && break
  sleep 5
done
{ echo "--- sandboxd state"; $D inspect -f '{{.State.Status}} exit={{.State.ExitCode}} user={{.Config.User}}' "$SBX" 2>&1
  echo "--- sandboxd log (last 10)"; $D logs --tail 10 "$SBX" 2>&1; } >> "$RAW/r1-old-command.txt"
grep -q 'cannot replace stale Unix socket' "$RAW/r1-old-command.txt" && r=pass || r=fail
record rollback-old-command-refused "$r" creg-validator-sandboxd:v2 \
  "CREG_SANDBOX_UID=10003 compose up -d creg-sandboxd (pre-#191 runbook)" "$RAW/r1-old-command.txt"

# ── R2 documented sequence to UID 10003 ────────────────────────────────────
{ compose down 2>&1; echo "down rc=$?"
  $D volume rm "${PROJECT}_creg_zone_ipc" 2>&1; echo "volume rm rc=$?"
  EXTRA_ENV="$RB" compose up -d --no-build 2>&1; echo "up rc=$?"; } > "$RAW/r2-sequence.txt"
wait_stable; stable=$?
{ zone_states
  echo "--- ipc"; ipc_ls
  echo "--- pins"; env_line "$CNS" CREG_ZONE_IPC_SERVER_UIDS; env_line "$AGR" CREG_ZONE_IPC_SERVER_UIDS
  echo "--- volumes"; vols_kept; echo "volumes_kept_rc=$?"
  echo "--- health as 10002"; probe 10002:10002 10010,200000 --sender consensus health; } >> "$RAW/r2-sequence.txt" 2>&1
if [ "$stable" = 0 ] \
   && grep -qxF 'srw-rw---- 10003 10010 /ipc/sandbox.sock' "$RAW/r2-sequence.txt" \
   && grep -q '^CREG_ZONE_IPC_SERVER_UIDS=sandbox=10003,agent_runner=10004$' "$RAW/r2-sequence.txt" \
   && grep -q '^CREG_ZONE_IPC_SERVER_UIDS=sandbox=10003$' "$RAW/r2-sequence.txt" \
   && grep -q '^volumes_kept_rc=0$' "$RAW/r2-sequence.txt" \
   && grep -q '"result": "pass"' "$RAW/r2-sequence.txt"; then r=pass; else r=fail; fi
record rollback-to-10003-documented-sequence "$r" creg-validator-sandboxd:v2 \
  "compose down; docker volume rm creg-shadow_creg_zone_ipc; compose --env-file rollback.env up -d" "$RAW/r2-sequence.txt"

# ── R3 return trip to the default UID ──────────────────────────────────────
{ compose down 2>&1; echo "down rc=$?"
  $D volume rm "${PROJECT}_creg_zone_ipc" 2>&1; echo "volume rm rc=$?"
  compose up -d --no-build 2>&1; echo "up rc=$?"; } > "$RAW/r3-return.txt"
wait_stable; stable=$?
{ zone_states
  echo "--- ipc"; ipc_ls
  echo "--- pins"; env_line "$CNS" CREG_ZONE_IPC_SERVER_UIDS
  echo "--- volumes"; vols_kept; echo "volumes_kept_rc=$?"
  echo "--- health as 10002"; probe 10002:10002 10010,200000 --sender consensus health; } >> "$RAW/r3-return.txt" 2>&1
if [ "$stable" = 0 ] \
   && grep -qxF 'srw-rw---- 200000 10010 /ipc/sandbox.sock' "$RAW/r3-return.txt" \
   && grep -q '^CREG_ZONE_IPC_SERVER_UIDS=sandbox=200000,agent_runner=10004$' "$RAW/r3-return.txt" \
   && grep -q '^volumes_kept_rc=0$' "$RAW/r3-return.txt" \
   && grep -q '"result": "pass"' "$RAW/r3-return.txt"; then r=pass; else r=fail; fi
record rollback-return-to-default "$r" creg-validator-sandboxd:v2 \
  "compose down; docker volume rm creg-shadow_creg_zone_ipc; compose up -d" "$RAW/r3-return.txt"
rm -f "$RB"
finish
