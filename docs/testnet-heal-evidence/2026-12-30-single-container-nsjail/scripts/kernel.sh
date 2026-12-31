uname -r; echo "id=$(id -u) capeff=$(awk '/^CapEff:/{print $2}' /proc/self/status)"
echo "--- container mounts at or under /proc"; awk '$5=="/proc" || $5 ~ "^/proc/" {print $4,"->",$5,$6}' /proc/self/mountinfo
echo "--- all procfs instances in this mount namespace"; awk '/ - proc /{print $4,"->",$5}' /proc/self/mountinfo
echo "--- plain kernel test: new userns+mountns+pidns, mount a fresh procfs"
unshare -U -r -m -p -f sh -c 'mkdir -p /tmp/p && mount -t proc proc /tmp/p && echo "RESULT fresh procfs mount: ALLOWED, pids: $(ls /tmp/p | grep -c "^[0-9]")" || echo "RESULT fresh procfs mount: REFUSED"' 2>&1
