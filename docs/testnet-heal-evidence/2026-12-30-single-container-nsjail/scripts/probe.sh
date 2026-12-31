# Same nsjail arguments as nsjail_self_test's first step (nsjail.rs build_nsjail_args), command /bin/true.
S=/var/lib/creg-sandbox-scratch
echo "id=$(id -u):$(id -g) seccomp=$(awk '/^Seccomp:/{print $2}' /proc/self/status) nnp=$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status) capeff=$(awk '/^CapEff:/{print $2}' /proc/self/status) proc_overmounts=$(awk '$5 ~ "^/proc/"' /proc/self/mountinfo | wc -l)"
if mkdir -p $S 2>/dev/null; then B=$S; elif [ -d /dev/shm ]; then B=/dev/shm; else B=/tmp; fi
echo "scratch_base=$B owner=$(stat -c '%u:%g %a' $B)"
R=$(mktemp -d $B/creg-decoy-XXXXXX 2>&1) || { echo "SCRATCH-FAIL: $R"; [ -n "$FORCE_SCRATCH" ] || exit 21; R=$(mktemp -d $FORCE_SCRATCH/creg-decoy-XXXXXX); echo "continuing with forced scratch $R"; }
mkdir -p $R/home; : > $R/package.tar.gz
printf 'root:x:0:0:root:/root:/bin/sh\nsandbox:x:99999:99999::/home/sandbox:/bin/sh\n' > $R/passwd
printf 'root:x:0:\nsandbox:x:99999:\n' > $R/group
nsjail -Mo --config /app/config/sandbox/nsjail-seccomp.cfg --log $R/nsjail.log \
 --chroot /app/config/sandbox/rootfs/npm --cwd /work --hostname build \
 --bindmount_ro $R/package.tar.gz:/pkg/package.tar.gz --bindmount_ro $R/home:/mnt \
 --bindmount_ro $R/passwd:/etc/passwd --bindmount_ro $R/group:/etc/group \
 --mount none:/home/sandbox:tmpfs:size=67108864 --time_limit 20 --max_cpus 1 \
 --rlimit_as 4096 --rlimit_fsize 256 --rlimit_nofile 256 --rlimit_nproc 64 \
 --env HOME=/home/sandbox --env PATH=/usr/local/bin:/usr/bin:/bin --env UV_USE_IO_URING=0 \
 --mount none:/work:tmpfs:size=536870912 --user 99999 --group 99999 -- /bin/true
rc=$?
echo "nsjail_exit=$rc"
echo "--- nsjail log (warnings, errors, fatal)"; grep -E '^\[(W|E|F)\]' $R/nsjail.log | head -20
[ $rc = 0 ] && echo "VERDICT: jail started, /bin/true ran" || echo "VERDICT: jail did not run"
rm -rf $R
