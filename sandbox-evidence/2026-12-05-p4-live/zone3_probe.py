#!/usr/bin/env python3
"""Zone 3 IPC probe for the P4 live checks (standard library only).

Speaks the zone-ipc v2 wire format to a running `creg-sandboxd`:

* frame: 4-byte big-endian length + JSON AuthenticatedZoneFrame
* link key: HKDF-SHA256(salt="creg-zone-ipc-v2", ikm=master token,
  info="creg-zone-link-v1|<caller>|sandbox"), 32 bytes
* MAC: HMAC-SHA256(link key, "creg-zone-ipc-v2|sender|target|u64be(id)|
  u64be(len(payload))|payload"); the reply is signed with the same key

Commands:

  health | capabilities           one request, prints the reply
  run CASE_DIR [--env K=V ...]    builds the corpus case's npm tarball,
                                  publishes it to the inbox by content hash
                                  (temp file + rename, as Zone3IpcBackend
                                  does), sends RunSandbox and checks every
                                  echoed binding. --env adds a P4-06 witness
                                  TriggerSpecV1 (env_overrides); without it
                                  the request is a baseline run.

The master token is read from the environment variable named by
--token-env (default CREG_ZONE_IPC_TOKEN) and is never printed. Output is
one JSON object per line on stdout.
"""

import argparse
import datetime
import gzip
import hashlib
import hmac
import io
import json
import os
import socket
import struct
import sys
import tarfile
import time

DOMAIN = b"creg-zone-ipc-v2"
PHASE_PLAN_ID = "creg-baseline-v1"
MAX_FRAME = 4 * 1024 * 1024


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def emit(**fields):
    fields.setdefault("ts", now())
    print(json.dumps(fields, sort_keys=True), flush=True)


def hkdf_sha256(ikm, salt, info, length=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def link_key(token_hex, caller, target):
    raw = token_hex.strip()
    if raw.startswith("0x"):
        raw = raw[2:]
    master = bytes.fromhex(raw)
    if len(master) != 32:
        raise SystemExit("zone token must be 32 bytes of hex")
    info = f"creg-zone-link-v1|{caller}|{target}".encode()
    return hkdf_sha256(master, DOMAIN, info)


def mac(key, sender, target, request_id, payload):
    m = hmac.new(key, digestmod=hashlib.sha256)
    for part in (DOMAIN, sender.encode(), target.encode()):
        m.update(part)
        m.update(b"|")
    m.update(struct.pack(">Q", request_id))
    m.update(b"|")
    m.update(struct.pack(">Q", len(payload)))
    m.update(b"|")
    m.update(payload)
    return m.hexdigest()


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed mid-frame")
        buf += chunk
    return buf


def call(sock_path, key, sender, request, timeout):
    request_id = time.time_ns() // 1000  # monotonic enough for the 128-slot window
    payload = json.dumps(request, separators=(",", ":")).encode()
    frame = {
        "sender": sender,
        "target": "sandbox",
        "request_id": request_id,
        "payload": payload.decode(),
        "mac_hex": mac(key, sender, "sandbox", request_id, payload),
    }
    body = json.dumps(frame, separators=(",", ":")).encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    started = time.monotonic()
    s.connect(sock_path)
    s.sendall(struct.pack(">I", len(body)) + body)
    size = struct.unpack(">I", recv_exact(s, 4))[0]
    if not 0 < size <= MAX_FRAME:
        raise ValueError(f"invalid reply frame length {size}")
    reply = json.loads(recv_exact(s, size))
    s.close()
    elapsed = round(time.monotonic() - started, 3)
    expected = mac(key, "sandbox", sender, request_id, reply["payload"].encode())
    if not hmac.compare_digest(expected, reply["mac_hex"]):
        raise ValueError("reply MAC does not verify")
    if reply["sender"] != "sandbox" or reply["target"] != sender or reply["request_id"] != request_id:
        raise ValueError("reply envelope does not match the request")
    return json.loads(reply["payload"]), elapsed


def build_npm_tarball(pkg_dir):
    """Deterministic tar.gz with top dir `package` (0755 dirs, 0644 files,
    mtime 0, uid/gid 0), the layout the corpus builder uses."""
    files = []
    for root, dirs, names in os.walk(pkg_dir):
        dirs.sort()
        for name in sorted(names):
            path = os.path.join(root, name)
            rel = os.path.relpath(path, pkg_dir).replace(os.sep, "/")
            with open(path, "rb") as handle:
                files.append((rel, handle.read()))
    files.sort()
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        dirs = {"package"}
        for rel, _ in files:
            parts = rel.split("/")[:-1]
            for i in range(len(parts)):
                dirs.add("package/" + "/".join(parts[: i + 1]))
        for d in sorted(dirs):
            info = tarfile.TarInfo(d + "/")
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, 0
            tar.addfile(info)
        for rel, data in files:
            info = tarfile.TarInfo("package/" + rel)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


def trigger_spec(env_pairs):
    env = {}
    for pair in env_pairs:
        k, _, v = pair.partition("=")
        env[k] = v
    # Field order of validator::kernel_sandbox::TriggerSpecV1, so the local
    # sha256 matches TriggerSpecV1::canonical_sha256 (serde_json compact).
    spec = {
        "schema_version": 1,
        "env_overrides": dict(sorted(env.items())),
        "clock_offset_secs": 0,
        "entry_function": None,
        "args": [],
    }
    encoded = json.dumps(spec, separators=(",", ":"), ensure_ascii=False)
    return encoded, hashlib.sha256(encoded.encode()).hexdigest()


def summarize_result(result):
    graph = result.get("kernel_graph") or {}
    metrics = result.get("metrics") or {}
    return {
        "engine_used": metrics.get("engine_used"),
        "exit_code": metrics.get("exit_code"),
        "wall_time_ms": metrics.get("wall_time_ms"),
        "findings": sorted({f.get("id") for f in result.get("findings", []) if f.get("id")}),
        "graph_present": bool(graph),
        "graph_trigger_spec_sha256": graph.get("trigger_spec_sha256"),
        "graph_violations": sorted(v.get("code") for v in graph.get("violations", [])),
        # Python recomputation over the same field list as
        # KernelBehaviorGraphV1::canonical_digest; used only to compare two
        # runs with each other, not as the node's authoritative digest.
        "graph_view_sha256": hashlib.sha256(
            json.dumps(
                {
                    k: graph.get(k)
                    for k in (
                        "schema_version", "trigger_spec_sha256", "processes",
                        "files_written", "overlay_added", "overlay_modified",
                        "network_events", "memory_anomalies", "kernel_escapes",
                        "canary_exfiltrations", "violations", "coverage",
                    )
                },
                separators=(",", ":"),
                sort_keys=True,
            ).encode()
        ).hexdigest() if graph else None,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sock", default="/run/creg-ipc/sandbox.sock")
    ap.add_argument("--sender", default="consensus", choices=["consensus", "operator", "agent_runner"])
    ap.add_argument("--token-env", default="CREG_ZONE_IPC_TOKEN")
    ap.add_argument("--timeout", type=float, default=240.0)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("health")
    sub.add_parser("capabilities")
    run = sub.add_parser("run")
    run.add_argument("case_dir")
    run.add_argument("--inbox", default="/var/lib/creg-sandbox/inbox")
    run.add_argument("--env", action="append", default=[], help="witness trigger env override K=V")
    run.add_argument("--repeat", type=int, default=1)
    args = ap.parse_args()

    token = os.environ.get(args.token_env, "")
    if not token:
        raise SystemExit(f"{args.token_env} is not set")
    key = link_key(token, args.sender, "sandbox")
    ident = {"uid": os.getuid(), "gid": os.getgid(), "groups": sorted(os.getgroups()), "sender": args.sender}

    if args.cmd in ("health", "capabilities"):
        try:
            reply, elapsed = call(args.sock, key, args.sender, {"op": args.cmd}, args.timeout)
        except OSError as err:
            emit(check=args.cmd, result="fail", error=f"{type(err).__name__}: {err}", **ident)
            return 1
        if reply.get("op") == "capabilities":
            reply["report"] = json.loads(reply.pop("report_json"))
        ok = reply.get("op") == args.cmd
        emit(check=args.cmd, result="pass" if ok else "fail", secs=elapsed, reply=reply, **ident)
        return 0 if ok else 1

    case = json.load(open(os.path.join(args.case_dir, "case.json")))
    if case.get("ecosystem") != "npm" or case.get("artifact") != "tarball":
        raise SystemExit("this probe only builds npm tarball cases")
    tarball = build_npm_tarball(os.path.join(args.case_dir, "pkg"))
    content_hash = hashlib.sha256(tarball).hexdigest()
    package = f"npm:creg-corpus-{case['id']}@0.1.0"
    manifest_json = json.dumps(
        {"allowed_network_hosts": [], "allowed_fs_writes": [], "spawns_processes": False,
         "allowed_process_spawns": [], "description": None},
        separators=(",", ":"),
    )
    request = {
        "op": "run_sandbox",
        "package_canonical": package,
        "content_hash": content_hash,
        "artifact_ref": content_hash,
        "manifest_json": manifest_json,
        "policy_bundle_id": "",
        "phase_plan_id": PHASE_PLAN_ID,
    }
    expected_trigger = None
    if args.env:
        request["trigger_spec_json"], expected_trigger = trigger_spec(args.env)
    status = 0
    for attempt in range(1, args.repeat + 1):
        final = os.path.join(args.inbox, content_hash)
        temp = os.path.join(args.inbox, f".{content_hash}.tmp-{os.getpid()}")
        try:
            with open(temp, "wb") as handle:
                handle.write(tarball)
            os.replace(temp, final)
        except OSError as err:
            emit(check="inbox-write", result="fail", error=f"{type(err).__name__}: {err}", **ident)
            return 1
        try:
            reply, elapsed = call(args.sock, key, args.sender, request, args.timeout)
        except OSError as err:
            emit(check="run", result="fail", case=case["id"], error=f"{type(err).__name__}: {err}", **ident)
            return 1
        finally:
            try:
                os.remove(final)
            except OSError:
                pass
        record = {"check": "run", "case": case["id"], "attempt": attempt, "secs": elapsed,
                  "content_hash": content_hash, "witness_trigger": bool(args.env),
                  "expected_trigger_sha256": expected_trigger}
        if reply.get("op") != "sandbox_run_result":
            emit(result="fail", reply=reply, **record, **ident)
            status = 1
            continue
        bindings = {
            "content_hash": reply["content_hash"] == content_hash,
            "manifest_sha256": reply["manifest_sha256"] == hashlib.sha256(manifest_json.encode()).hexdigest(),
            "phase_plan_id": reply["phase_plan_id"] == PHASE_PLAN_ID,
            "policy_bundle_id": bool(reply["policy_bundle_id"].strip()),
        }
        summary = summarize_result(json.loads(reply["result_json"]))
        if expected_trigger is not None:
            bindings["trigger_spec_sha256"] = summary["graph_trigger_spec_sha256"] == expected_trigger
        ok = all(bindings.values())
        emit(result="pass" if ok else "fail", bindings=bindings,
             policy_bundle_id=reply["policy_bundle_id"], summary=summary, **record, **ident)
        status |= 0 if ok else 1
    return status


if __name__ == "__main__":
    sys.exit(main())
