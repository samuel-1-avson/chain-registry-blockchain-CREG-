# AppArmor profile for the Zone 3 sandbox executor (`creg-sandboxd`, P4-03).
#
# Docker's generated `docker-default` profile denies `mount` and does not grant
# `userns`. nsjail needs both: it creates a user namespace (and mount, pid,
# net, ipc, uts and cgroup namespaces) and then mounts its digest-pinned rootfs,
# tmpfs scratch and device binds inside that namespace. The container still
# runs unprivileged, drops all capabilities, has no network namespace of its
# own (`network_mode: none`), a read-only root filesystem and
# no-new-privileges; this profile only widens what the nested jail may do.
#
# Install on the host (AppArmor hosts only):
#   sudo apparmor_parser -r -W config/sandbox/zone3-apparmor.profile
# Then reference it from the sandbox service:
#   security_opt: ["apparmor=creg-zone3-sandbox"]
#
# Ubuntu >= 23.10 sets kernel.apparmor_restrict_unprivileged_userns=1. The
# explicit `userns,` rule below is what lets the unprivileged sandboxd create
# the nested user namespace on those hosts. Kernels/parsers without userns
# mediation reject this profile; run scripts/sandbox/verify-host-matrix.sh to
# check a host before deploying.

include <tunables/global>

profile creg-zone3-sandbox flags=(attach_disconnected,mediate_deleted) {
  include <abstractions/base>

  # AF_UNIX sockets for the Zone 3 IPC listener and loopback sinkhole. The
  # container itself has no external network interface.
  network,

  # Capabilities are empty in the container (cap_drop: ALL). After nsjail
  # creates the user namespace, the jail's root/99999 identity gains only the
  # capabilities scoped to that namespace.
  capability,
  file,

  # Mount/namespace operations are performed inside the jail's own user and
  # mount namespaces. `mount` and `pivot_root` are the only deliberate
  # additions over docker-default.
  mount,
  umount,
  pivot_root,
  userns,

  # Keep docker-default's write protections for host-owned procfs/sysfs.
  deny @{PROC}/* w,
  deny @{PROC}/{[^1-9/],[^1-9/][^0-9/],[^1-9s/][^0-9y/][^0-9s/],[^1-9/][^0-9/][^0-9/][^0-9/]*}/** w,
  deny @{PROC}/sys/[^k]** w,
  deny @{PROC}/sys/kernel/{?,??,[^s][^h][^m]**} w,
  deny @{PROC}/sysrq-trigger rwklx,
  deny @{PROC}/kcore rwklx,

  # Docker's ReadonlyPaths for procfs. `systempaths=unconfined` drops the
  # read-only mounts Docker would normally apply over /proc/bus, /proc/fs and
  # /proc/irq, so the LSM has to deny the writes itself. /proc/sys and
  # /proc/sysrq-trigger are covered by the rules above.
  deny @{PROC}/{bus,fs,irq}/** w,

  # P4 4b: creg-sandboxd runs with systempaths=unconfined so nsjail can mount
  # the jail's own procfs. Deny Docker's MaskedPaths at the LSM layer too;
  # nsjail-seccomp.cfg also masks them inside the jail.
  deny @{PROC}/{interrupts,keys,latency_stats,sched_debug,timer_list,timer_stats} rwklx,
  deny @{PROC}/{acpi,asound,scsi}/** rwklx,

  deny /sys/[^f]*/** wklx,
  deny /sys/f[^s]*/** wklx,
  deny /sys/fs/[^c]*/** wklx,
  deny /sys/fs/c[^g]*/** wklx,
  deny /sys/fs/cg[^r]*/** wklx,
  deny /sys/firmware/** rwklx,
  deny /sys/devices/virtual/powercap/** rwklx,
  deny /sys/kernel/security/** rwklx,

  # Docker/runc signal paths and intra-container signals.
  signal (receive) peer=unconfined,
  signal (receive) peer=runc,
  signal (receive) peer=crun,
  signal (receive) peer=dockerd,
  signal (send,receive) peer=creg-zone3-sandbox,
  signal (send,receive) peer=creg-zone3-sandbox//&unconfined,

  # The strace fallback and nsjail supervise each other under this profile.
  ptrace (trace,tracedby,read,readby) peer=creg-zone3-sandbox,
  ptrace (trace,tracedby,read,readby) peer=creg-zone3-sandbox//&unconfined,
}
