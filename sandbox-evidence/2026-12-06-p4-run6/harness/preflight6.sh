#!/usr/bin/env bash
# P4 run 6, step 0: READ-ONLY look at the shared test box. Changes nothing:
# no pulls, no containers, no volumes, no AppArmor reloads.
# Prints GO/NO-GO lines for disk, images and leftovers.
set -u
D="sudo -n docker"
ACCEPT_REVS="7f13c540866016d4f42e5cce2a24d52f5ace776e 13b6f82eaa39219bdb6cc13da92e8492be54c432"
IMAGES="creg-validator-gateway:v2 creg-validator-consensusd:v2 creg-validator-sandboxd:v2 creg-validator-agent-runner:v2"
PYIMG="python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
go=1

echo "=== preflight6 $(date -u +%FT%TZ)"
echo "--- host"
. /etc/os-release; echo "os: $PRETTY_NAME kernel: $(uname -r) nproc: $(nproc) mem: $(free -g | awk '/Mem:/{print $2}')G"
echo "docker: $($D version --format '{{.Server.Version}}' 2>&1) compose: $($D compose version --short 2>&1)"
echo "apparmor_restrict_unprivileged_userns: $(sysctl -n kernel.apparmor_restrict_unprivileged_userns 2>&1)"

echo "--- disk"
df -h / | awk 'NR==2{print "root: size="$2" used="$3" avail="$4" use="$5}'
avail_kb="$(df -Pk / | awk 'NR==2{print $4}')"
if [ "$avail_kb" -ge $((8 * 1024 * 1024)) ]; then echo "GO disk: >= 8 GiB free"; else echo "NO-GO disk: under 8 GiB free"; go=0; fi
$D system df 2>&1

echo "--- images (need all four, revision in the accepted list)"
for img in $IMAGES; do
  rev="$($D image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$img" 2>/dev/null)"
  id="$($D image inspect -f '{{.Id}}' "$img" 2>/dev/null)"
  if [ -z "$id" ]; then echo "NO-GO image $img missing"; go=0; continue; fi
  case " $ACCEPT_REVS " in
    *" $rev "*) echo "ok $img id=$id revision=$rev" ;;
    *) echo "NO-GO $img revision=$rev not accepted"; go=0 ;;
  esac
done
if $D image inspect "$PYIMG" >/dev/null 2>&1; then echo "ok probe image present"; else echo "note: probe image not present (stage1 pulls it)"; fi

echo "--- running containers (count only) and AppArmor users"
echo "running: $($D ps -q | wc -l)"
echo "using creg-zone3-sandbox: $($D ps -q | xargs -r $D inspect -f '{{.AppArmorProfile}}' | grep -c '^creg-zone3-sandbox$')"
if sudo -n grep -q '^creg-zone3-sandbox ' /sys/kernel/security/apparmor/profiles; then echo "apparmor profile: loaded"; else echo "apparmor profile: NOT loaded (stage1 loads it)"; fi

echo "--- leftovers from earlier runs"
left_c="$($D ps -a --format '{{.Names}}' | grep -E '^(creg-shadow|p4v)-' || true)"
left_v="$($D volume ls --format '{{.Name}}' | grep -E '^(creg-shadow|p4v)_' || true)"
echo "containers: ${left_c:-none}"
echo "volumes: ${left_v:-none}"
if echo "$left_c$left_v" | grep -q 'creg-shadow'; then echo "NO-GO creg-shadow resources already exist"; go=0; fi
[ -n "$left_c$left_v" ] && echo "note: p4v leftovers belong to run 5; this session will not touch them"

echo "--- published ports this stack would want (it publishes none)"
for p in 8080 18080 9000; do echo "port $p listeners: $(ss -ltnH "sport = :$p" | wc -l)"; done

echo "--- staged files"
ls -1 "$HOME/p4v/incoming" 2>&1 | sed 's/^/incoming: /'
ls -1d "$HOME"/p4v6/src-* 2>/dev/null | sed "s#$HOME#~#; s/^/staged: /"

if [ "$go" = 1 ]; then echo "RESULT GO"; else echo "RESULT NO-GO"; fi
