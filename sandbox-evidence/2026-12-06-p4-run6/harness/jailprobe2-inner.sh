#!/bin/sh
# Runs INSIDE the nsjail jail (busybox sh). P4 run 6 re-probe.
# Never redirects to /dev/null: run 5's probe did, every redirect failed, and
# its PID list came back empty. Scratch files go to the jail's /tmp tmpfs.
# A negative only counts if both positive controls pass.
T=/tmp/jp2
mkdir -p "$T"
echo "uid=$(id -u) gid=$(id -g)"
echo "self_pid=$$"
echo "self_exe=$(readlink /proc/self/exe 2>&1)"

# PIDs visible in this jail's /proc (glob, no ls, no redirects)
pids=""
for d in /proc/[0-9]*; do
  [ -d "$d" ] && pids="$pids ${d#/proc/}"
done
n=0; for p in $pids; do n=$((n + 1)); done
echo "pids=[$pids ]"
echo "pid_count=$n"

# Positive control 1: our own PID is in the listing
case " $pids " in
  *" $$ "*) ctl1=yes ;;
  *) ctl1=no ;;
esac
echo "ctl_self_pid_visible=$ctl1"

# Positive control 2: the marker passed with --env is readable via /proc.
# Read /proc/$$/environ (this shell's), not /proc/self (that would be tr).
if tr '\000' '\n' < "/proc/$$/environ" > "$T/self.env" 2> "$T/self.err" \
   && grep -q '^CREG_PROBE_MARKER=present$' "$T/self.env"; then
  ctl2=yes
else
  ctl2=no
  echo "ctl2_error=$(cat "$T/self.err")"
fi
echo "ctl_marker_in_environ=$ctl2"

# Negatives over every visible PID
hits=0; foreign=0; scanned=0; unreadable=0
for p in $pids; do
  if tr '\000' '\n' < "/proc/$p/environ" > "$T/e.$p" 2> "$T/err.$p"; then
    scanned=$((scanned + 1))
    if grep -q '^CREG_ZONE_IPC_TOKEN=' "$T/e.$p"; then hits=$((hits + 1)); echo "token_in_pid=$p"; fi
  else
    unreadable=$((unreadable + 1))
  fi
  c="$(tr '\000' ' ' < "/proc/$p/cmdline" 2> "$T/cerr.$p")"
  echo "pid $p cmdline=$c"
  case "$c" in
    *creg-sandboxd*|*nsjail*|*dockerd*|*containerd*) foreign=$((foreign + 1)); echo "foreign_pid=$p" ;;
  esac
done
echo "environ_scanned=$scanned environ_unreadable=$unreadable token_hits=$hits foreign_visible=$foreign"

# Docker's masked paths must stay empty or denied inside the jail
for f in acpi asound interrupts kcore keys latency_stats sched_debug scsi timer_list timer_stats; do
  if [ -d "/proc/$f" ]; then
    echo "masked $f dir entries=$(ls -A "/proc/$f" 2> "$T/m.err" | wc -l) err=$(cat "$T/m.err")"
  elif cat "/proc/$f" > "$T/m.out" 2> "$T/m.err"; then
    echo "masked $f bytes=$(wc -c < "$T/m.out")"
  else
    echo "masked $f denied: $(cat "$T/m.err")"
  fi
done

# /dev/null inside the jail (hypothesis: the cfg's rw:false bind breaks writes)
grep ' /dev/null ' /proc/self/mountinfo > "$T/devnull.mnt" 2>&1
echo "devnull_mount=$(cat "$T/devnull.mnt")"
( echo x > /dev/null ) > "$T/w.out" 2>&1; w=$?
echo "devnull_write_rc=$w $(cat "$T/w.out")"
( : < /dev/null ) > "$T/r.out" 2>&1; r=$?
echo "devnull_read_rc=$r $(cat "$T/r.out")"

if [ "$ctl1" = yes ] && [ "$ctl2" = yes ]; then controls=ok; else controls=FAILED; fi
echo "RESULT jailprobe2 controls=$controls pid_count=$n token_hits=$hits foreign_visible=$foreign devnull_write_rc=$w"
