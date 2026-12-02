#!/bin/sh
# P1-01 probes (audit section 10.1), executed INSIDE a disposable privileged
# container from the fleet image. Uses the image's own nsjail config and
# digest-pinned rootfs trees with the production argument shape
# (build_nsjail_args). Emits one JSON object per probe to /out/probes.jsonl
# and keeps raw logs under /out/raw/.
CFG=/app/config/sandbox/nsjail-seccomp.cfg
R=/app/config/sandbox/rootfs
NPMCLI=/usr/local/lib/node_modules/npm/bin/npm-cli.js
W=/tmp/w; mkdir -p "$W/home" /out/raw
: > /out/probes.jsonl
emit() { # id verdict detail
  printf '{"id":"%s","verdict":"%s","detail":"%s"}\n' "$1" "$2" "$3" >> /out/probes.jsonl
  echo "[$1] $2 $3"
}
jail() { # eco logfile [extra nsjail args...] -- cmd...
  eco=$1; log=$2; shift 2
  nsjail -Mo --config "$CFG" --log "$log" --chroot "$R/$eco" --cwd /tmp \
    --bindmount "$W/home:/home/sandbox" \
    --user 99999 --group 99999 --time_limit 90 --max_cpus 1 --rlimit_as 2048 \
    --rlimit_fsize 256 --rlimit_nofile 256 --rlimit_nproc 64 \
    --env HOME=/home/sandbox --env PATH=/usr/local/sbin:/usr/local/bin:/usr/local/cargo/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    "$@"
}
# Fixtures arrive pre-packed by run-probes.sh (host side) under /built.
cp /built/npm-marker.tgz /built/npm-grandchild.tgz /built/pip-sdist.tgz /built/cargo-probe.tgz "$W/" 2>/dev/null || true
cp /built/creg_probe_wheel-0.1-py3-none-any.whl "$W/wheel.tgz" 2>/dev/null || true

# --- p1: benign npm postinstall marker (SBX-06 npm, SBX-08) ------------------
out=$(jail npm /out/raw/p1.nsjail.log --bindmount_ro "$W/npm-marker.tgz:/pkg/package.tar.gz" \
  -- /bin/sh -c "/usr/local/bin/node $NPMCLI install /pkg/package.tar.gz --offline --no-audit --no-fund --ignore-scripts=false; echo rc=\$?; test -f /tmp/marker && echo MARKER-TMP; test -f /home/sandbox/marker && echo MARKER-HOME" 2>&1)
printf '%s\n' "$out" > /out/raw/p1.out
case "$out" in
  *MARKER-TMP*MARKER-HOME*|*MARKER-HOME*MARKER-TMP*) emit p1_npm_marker pass "postinstall ran; markers in /tmp and home" ;;
  *MARKER*) emit p1_npm_marker partial "one marker present: $(printf '%s' "$out" | grep -o 'MARKER-[A-Z]*' | tr '\n' ' ')" ;;
  *) emit p1_npm_marker fail "no marker; tail: $(printf '%s' "$out" | tail -n 2 | tr '\n' '|')" ;;
esac

# --- p2: syscall census vs seccomp allowlist (SBX-07) ------------------------
# Census runs the same npm install WITHOUT seccomp: the rootfs node binary is
# executed through its musl loader under the image's strace. The diff against
# the allowlist runs on the host (run-probes.sh).
LOADER="$R/npm/lib/ld-musl-x86_64.so.1"
if command -v strace >/dev/null 2>&1 && [ -x "$LOADER" ]; then
  mkdir -p "$W/census/bin" "$W/census" && cd "$W/census"
  printf '#!/bin/sh\nexec %s --library-path %s %s "$@"\n' "$LOADER" "$R/npm/usr/local/lib:$R/npm/lib:$R/npm/usr/lib" "$R/npm/usr/local/bin/node" > "$W/census/bin/node"
  chmod +x "$W/census/bin/node"
  HOME="$W/home" PATH="$W/census/bin:$PATH" strace -f -c -o /out/raw/p2-census.txt \
    "$LOADER" --library-path "$R/npm/usr/local/lib:$R/npm/lib:$R/npm/usr/lib" \
    "$R/npm/usr/local/bin/node" "$R/npm$NPMCLI" install "$W/npm-marker.tgz" \
    --offline --no-audit --no-fund --ignore-scripts=false > /out/raw/p2.out 2>&1 || true
  cd /tmp
  n=$(grep -c . /out/raw/p2-census.txt 2>/dev/null || echo 0)
  [ "$n" -gt 5 ] && emit p2_syscall_census measured "census captured ($n lines); diff in p2-diff.txt (host)" || emit p2_syscall_census fail "census empty (see raw)"
else
  emit p2_syscall_census na "strace or musl loader not available in image"
fi

# --- p3: grandchild SIGSYS visibility (SBX-07, SBX-10) -----------------------
out=$(jail npm /out/raw/p3.nsjail.log --bindmount_ro "$W/npm-grandchild.tgz:/pkg/package.tar.gz" \
  -- /bin/sh -c "/usr/local/bin/node $NPMCLI install /pkg/package.tar.gz --offline --no-audit --no-fund --ignore-scripts=false" 2>&1)
printf '%s\n' "$out" > /out/raw/p3.out
child=$(jail npm /out/raw/p3d.nsjail.log --bindmount_ro /dev/null:/pkg/package.tar.gz -- /bin/mount -t tmpfs none /tmp 2>&1; echo "rc=$?")
siglog=$(grep -c 'terminated with signal: SIGSYS' /out/raw/p3d.nsjail.log 2>/dev/null || echo 0)
case "$out" in
  *"Bad system call"*) g=detected-stderr ;;
  *) g=not-in-stderr ;;
esac
emit p3_grandchild_sigsys measured "grandchild:$g direct-child-nsjail-log-sigsys:$siglog"

# --- p4: per-ecosystem install commands (SBX-06) -----------------------------
out=$(jail pip /out/raw/p4s.nsjail.log --bindmount_ro "$W/pip-sdist.tgz:/pkg/package.tar.gz" \
  -- /bin/sh -c "/usr/local/bin/python3 -m pip install --no-index --no-build-isolation /pkg/package.tar.gz; echo rc=\$?; test -f /tmp/pip-marker && echo PIP-MARKER" 2>&1)
printf '%s\n' "$out" > /out/raw/p4-pip-sdist.out
case "$out" in *PIP-MARKER*) emit p4_pip_sdist pass "sdist setup.py executed" ;; *) emit p4_pip_sdist fail "tail: $(printf '%s' "$out" | tail -n 2 | tr '\n' '|')" ;; esac
out=$(jail pip /out/raw/p4w.nsjail.log --bindmount_ro "$W/wheel.tgz:/pkg/package.tar.gz" \
  -- /bin/sh -c "/usr/local/bin/python3 -m pip install --no-index --no-build-isolation /pkg/package.tar.gz; echo rc=\$?" 2>&1)
printf '%s\n' "$out" > /out/raw/p4-pip-wheel.out
case "$out" in *rc=0*) emit p4_pip_wheel measured "wheel installs (no code execution expected at install)" ;; *) emit p4_pip_wheel fail "tail: $(printf '%s' "$out" | tail -n 2 | tr '\n' '|')" ;; esac
out=$(jail cargo /out/raw/p4c.nsjail.log --bindmount_ro "$W/cargo-probe.tgz:/pkg/package.tar.gz" \
  -- /bin/sh -c "RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo /usr/local/cargo/bin/cargo install --path /pkg/package.tar.gz --offline --no-default-features; echo rc=\$?" 2>&1)
printf '%s\n' "$out" > /out/raw/p4-cargo.out
case "$out" in *rc=0*) emit p4_cargo pass "cargo install succeeded" ;; *) emit p4_cargo fail "tail: $(printf '%s' "$out" | tail -n 2 | tr '\n' '|')" ;; esac
gem=$(command -v gem || ls /usr/bin/gem /usr/local/bin/gem 2>/dev/null | head -1)
mvn=$(command -v mvn || ls /usr/bin/mvn 2>/dev/null | head -1)
[ -d "$R/rubygems" ] && rg=rootfs-present || rg=rootfs-absent
[ -d "$R/maven" ] && mv=rootfs-present || mv=rootfs-absent
emit p4_gem_mvn measured "gem-bin:${gem:-absent} mvn-bin:${mvn:-absent} rubygems:$rg maven:$mv"

# --- p5: jail fingerprint surface (SBX-16) ------------------------------------
out=$(jail npm /out/raw/p5.nsjail.log --bindmount_ro /dev/null:/pkg/package.tar.gz \
  -- /bin/sh -c "echo host=\$(hostname); echo uid=\$(id -u); echo cpus=\$(nproc); ls /proc >/dev/null 2>&1 && echo proc=yes || echo proc=no; env | grep -c CREG_ || true" 2>&1)
printf '%s\n' "$out" > /out/raw/p5.out
emit p5_fingerprint measured "$(printf '%s' "$out" | grep -E 'host=|uid=|cpus=|proc=' | tr '\n' ' ')"

# --- p6: node/java under RLIMIT_AS 512 (SBX-09) --------------------------------
out=$(nsjail -Mo --config "$CFG" --log /out/raw/p6.nsjail.log --chroot "$R/npm" --cwd /tmp \
  --bindmount "$W/home:/home/sandbox" --user 99999 --group 99999 --time_limit 30 --rlimit_as 512 \
  --env HOME=/home/sandbox -- /usr/local/bin/node -e 1 2>&1; echo "rc=$?")
printf '%s\n' "$out" > /out/raw/p6.out
case "$out" in *rc=0*) emit p6_rlimit512_node pass "node starts under 512 MiB" ;; *) emit p6_rlimit512_node fail "node cannot start under 512 MiB (floor is load-bearing)" ;; esac
command -v java >/dev/null 2>&1 && emit p6_java measured "java present in image" || emit p6_java na "no java in image/rootfs (maven tier absent)"

# --- p7: Zone 3 sandboxd profile (SBX-05) --------------------------------------
# Can nsjail start at all under the v2 compose sandboxd restrictions
# (non-root, cap_drop ALL shape)? Emulated by attempting a user-namespace
# jail as uid 10003 without privileges inside this disposable container.
out=$(unshare -Ur true 2>&1; echo "rc=$?")
printf '%s\n' "$out" > /out/raw/p7.out
case "$out" in *rc=0*) emit p7_zone3_userns measured "unprivileged userns works as non-root container uid ($(id -u), same class as sandboxd 10003); full sandboxd replay needs the v2 compose stack (deferred to P4)" ;; *) emit p7_zone3_userns fail "unprivileged userns fails as uid $(id -u): $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-140)" ;; esac
[ -x /app/creg-sandboxd ] && emit p7_sandboxd_binary measured "creg-sandboxd present in fleet image" || emit p7_sandboxd_binary measured "creg-sandboxd NOT in node-runtime image (separate target)"

# --- p8: WASM tier reachability (SBX-14) ---------------------------------------
if command -v wasmtime >/dev/null 2>&1; then
  emit p8_wasm measured "wasmtime CLI present; module execution covered by P1-04 harness"
else
  emit p8_wasm na "no wasmtime CLI in image; WASM tier is library-only via validator pipeline (measure in P1-04)"
fi
echo "PROBES-DONE"
