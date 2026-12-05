#!/usr/bin/env bash
set -euo pipefail
umask 077

# Independent Candidate Systemd Sandbox Qualification Harness (OCL-R10-015,
# OCL-R11-014..018).
#
# Runs an exact signed candidate `ocliv` binary inside an isolated systemd
# sandbox unit in the reserved `ocliv-relay-qual-*.service` namespace derived
# from `packaging/systemd/ocliv-relay.service`, using the canonical `ocliv
# relay serve` CLI contract (`--listen`, `--data`, `--domain`,
# `--health-listen`), staged under `/var/lib/ocliv-qual-sandbox/<run-id>/` (outside
# `PrivateTmp=true`, `ProtectHome=true`, and `noexec` `/run`), NEVER touching production
# `ocliv-relay.service` or `/var/lib/ocliv`.
#
# Usage:
#   sudo ./scripts/qualification/qualify-candidate-systemd.sh \
#     --release-dir /path/to/signed-bundle \
#     --receipt-out /path/to/systemd-sandbox-receipt.json
#
# Non-privileged argument/template contract check:
#   ./scripts/qualification/qualify-candidate-systemd.sh \
#     --dry-run-contract --release-dir /path/to/signed-bundle

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." 2>/dev/null && pwd || echo "")"

RELEASE_DIR=""
BINARY=""
RECEIPT_OUT=""
TEMPLATE="${REPO_ROOT}/packaging/systemd/ocliv-relay.service"
RUN_ID=""
UNIT=""
LISTEN_PORT="18443"
HEALTH_PORT="18444"
DOMAIN="sandbox.ocliv.test"
ARCH=""
DRY_RUN_CONTRACT=0

while [ $# -gt 0 ]; do
  case "$1" in
    --release-dir) RELEASE_DIR="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --receipt-out) RECEIPT_OUT="$2"; shift 2 ;;
    --template) TEMPLATE="$2"; shift 2 ;;
    --unit) UNIT="$2"; shift 2 ;;
    --run-id) RUN_ID="$2"; shift 2 ;;
    --listen-port) LISTEN_PORT="$2"; shift 2 ;;
    --health-port) HEALTH_PORT="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --dry-run-contract) DRY_RUN_CONTRACT=1; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$ARCH" ]; then
  case "$(uname -m)" in
    aarch64|arm64) ARCH="arm64" ;;
    x86_64|amd64) ARCH="amd64" ;;
    *) echo "error: unsupported host architecture $(uname -m)" >&2; exit 2 ;;
  esac
fi

if [ -z "$RUN_ID" ]; then
  RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
fi
case "$RUN_ID" in
  ''|*[!a-z0-9-]*)
    echo "error: invalid --run-id '$RUN_ID' (require lowercase [a-z0-9-]+)" >&2
    exit 2 ;;
esac

if [ -z "$UNIT" ]; then
  UNIT="ocliv-relay-qual-${RUN_ID}.service"
fi
# OCL-R11-016: Restrict unit names strictly to the reserved qualification namespace.
if ! printf '%s' "$UNIT" | grep -Eq '^ocliv-relay-qual-[a-z0-9-]+\.service$'; then
  echo "error: unit '$UNIT' is outside reserved qualification namespace ^ocliv-relay-qual-[a-z0-9-]+\\.service$" >&2
  exit 2
fi

if [ -z "$RELEASE_DIR" ] || [ ! -f "$RELEASE_DIR/release-manifest.json" ]; then
  echo "error: --release-dir with signed release-manifest.json is required" >&2
  exit 2
fi
if [ -z "$BINARY" ]; then
  BINARY="${RELEASE_DIR}/ocliv-linux-${ARCH}"
fi
if [ ! -f "$BINARY" ]; then
  echo "error: candidate binary not found: $BINARY" >&2
  exit 2
fi
if [ ! -f "$TEMPLATE" ]; then
  echo "error: canonical systemd template not found: $TEMPLATE" >&2
  exit 2
fi

# OCL-R12-009: Cryptographically verify the manifest Ed25519 signature against
# the repository's trusted release keys (internal/installer/release-trust.json)
# BEFORE trusting any manifest content or executing the candidate.
TRUST_FILE="${REPO_ROOT}/internal/installer/release-trust.json"
if [ ! -f "$TRUST_FILE" ] || [ ! -f "$RELEASE_DIR/release-manifest.json.sig" ]; then
  echo "error: trusted release key file or release-manifest.json.sig missing" >&2
  exit 2
fi
SIG_VERIFIED=0
VTMP="$(mktemp -d)"
trap 'rm -rf "$VTMP"' EXIT
python3 -c 'import pathlib,sys; pathlib.Path(sys.argv[2]).write_bytes(bytes.fromhex(pathlib.Path(sys.argv[1]).read_text().strip()))' "$RELEASE_DIR/release-manifest.json.sig" "$VTMP/sig.raw" 2>/dev/null || true
for PUBHEX in $(python3 -c 'import json,sys; [print(k["ed25519"]) for k in json.load(open(sys.argv[1])).get("keys",[]) if k.get("status")!="revoked" and k.get("ed25519")]' "$TRUST_FILE"); do
  python3 -c 'import pathlib,sys; pathlib.Path(sys.argv[2]).write_bytes(bytes.fromhex("302a300506032b6570032100" + sys.argv[1].strip()))' "$PUBHEX" "$VTMP/pub.der"
  if openssl pkeyutl -verify -pubin -inkey "$VTMP/pub.der" -keyform DER -rawin -in "$RELEASE_DIR/release-manifest.json" -sigfile "$VTMP/sig.raw" >/dev/null 2>&1; then
    SIG_VERIFIED=1
    break
  fi
done
if [ "$SIG_VERIFIED" -ne 1 ]; then
  echo "error: release-manifest.json signature does not verify against any trusted release key" >&2
  exit 1
fi
# Verify the actual SBOM file digest matches the signed manifest.
python3 - "$RELEASE_DIR" <<'PY'
import hashlib, json, pathlib, sys
d = pathlib.Path(sys.argv[1])
m = json.loads((d / "release-manifest.json").read_text())
name = (m.get("sbom") or {}).get("name") or "sbom.cdx.json"
declared = (m.get("sbom") or {}).get("sha256") or ""
actual = hashlib.sha256((d / name).read_bytes()).hexdigest()
if not declared or actual != declared:
    raise SystemExit(f"error: SBOM {name} sha256 {actual} != signed manifest {declared}")
PY

# Verify candidate binary matches signed release-manifest.json BEFORE execution (OCL-R11-018).
MANIFEST_META="$(python3 - "$RELEASE_DIR/release-manifest.json" "$BINARY" "ocliv-linux-${ARCH}" <<'PY'
import hashlib, json, pathlib, sys
manifest_path, bin_path, art_name = sys.argv[1:]
m = json.loads(pathlib.Path(manifest_path).read_text(encoding="utf-8"))
if m.get("dirty") is not False or m.get("non_production") is not False:
    raise SystemExit("error: manifest is dirty or non_production")
declared_sha = ((m.get("artifacts") or {}).get(art_name) or {}).get("sha256") or ""
actual_sha = hashlib.sha256(pathlib.Path(bin_path).read_bytes()).hexdigest()
if not declared_sha or actual_sha != declared_sha:
    raise SystemExit(f"error: candidate binary sha256 ({actual_sha}) != manifest declared ({declared_sha})")
manifest_sha = hashlib.sha256(pathlib.Path(manifest_path).read_bytes()).hexdigest()
sbom_name = (m.get("sbom") or {}).get("name") or "sbom.cdx.json"
sbom_sha = hashlib.sha256((pathlib.Path(manifest_path).parent / sbom_name).read_bytes()).hexdigest()
out = {
    "candidate_commit": m.get("commit", ""),
    "binary_sha256": actual_sha,
    "manifest_sha256": manifest_sha,
    "release_sequence": m.get("release_sequence", 0),
    "signing_key_id": m.get("signing_key_id", ""),
    "sbom_actual_sha256": sbom_sha,
}
print(json.dumps(out))
PY
)"

# OCL-R11-015 / OCL-R16-004: Stage OUTSIDE /tmp (PrivateTmp=true), OUTSIDE
# /home (ProtectHome=true), and OUTSIDE /run (mounted noexec on Debian/Pi OS),
# completely separate from production /var/lib/ocliv, with an isolated systemd
# RuntimeDirectory namespace so the sandbox NEVER shares /run/ocliv!
STAGE_ROOT="/var/lib/ocliv-qual-sandbox/${RUN_ID}"
BIN_DIR="${STAGE_ROOT}/bin"
STATE_DIR="${STAGE_ROOT}/state"
RUNTIME_DIR_NAME="ocliv-qual-${RUN_ID}"
EDGE_SOCKET="/run/${RUNTIME_DIR_NAME}/edge.sock"
UNIT_FILE="/run/systemd/system/${UNIT}"

# OCL-R11-014 / OCL-R16-004: Qualify the canonical restricted Unix-edge
# topology in the isolated sandbox runtime directory.
EXEC_START="${BIN_DIR}/ocliv relay serve --edge-socket=${EDGE_SOCKET} --edge-peer-user=ocliv --data=${STATE_DIR} --domain=${DOMAIN} --health-listen=127.0.0.1:${HEALTH_PORT}"

# Derive sandbox unit from canonical packaging/systemd/ocliv-relay.service template (OCL-R11-018).
RENDERED_UNIT="$(python3 - "$TEMPLATE" "$EXEC_START" "$STATE_DIR" "$RUNTIME_DIR_NAME" <<'PY'
import pathlib, sys
tpl_path, exec_start, state_dir, runtime_dir = sys.argv[1:]
lines = pathlib.Path(tpl_path).read_text(encoding="utf-8").splitlines()
out = []
in_install = False
for line in lines:
    stripped = line.strip()
    if stripped == "[Install]":
        in_install = True
        continue
    if in_install:
        if stripped.startswith("["):
            in_install = False
        else:
            continue
    if stripped.startswith("Description="):
        out.append("Description=Ocliv isolated candidate systemd sandbox qualification")
    elif stripped.startswith("EnvironmentFile="):
        continue
    elif stripped.startswith("SupplementaryGroups="):
        continue
    elif stripped.startswith("ExecStart="):
        out.append(f"ExecStart={exec_start}")
    elif stripped.startswith("WorkingDirectory="):
        out.append(f"WorkingDirectory={state_dir}")
    elif stripped.startswith("ReadWritePaths="):
        out.append(f"ReadWritePaths={state_dir}")
    elif stripped.startswith("RuntimeDirectory="):
        out.append(f"RuntimeDirectory={runtime_dir}")
    elif stripped.startswith(("StateDirectory=", "CacheDirectory=", "LogsDirectory=")):
        continue
    elif stripped.startswith("Restart="):
        out.append("Restart=no")
    elif stripped.startswith("RestartSec="):
        continue
    else:
        out.append(line)
rendered = "\n".join(out) + "\n"
if "RuntimeDirectory=ocliv\n" in rendered:
    raise SystemExit("FATAL: sandbox unit inherited production RuntimeDirectory=ocliv")
print(rendered, end="")
PY
)"

if [ "$DRY_RUN_CONTRACT" -eq 1 ]; then
  printf 'CONTRACT_UNIT=%s\n' "$UNIT"
  printf 'CONTRACT_STAGE_ROOT=%s\n' "$STAGE_ROOT"
  printf 'CONTRACT_RUNTIME_DIR=%s\n' "$RUNTIME_DIR_NAME"
  printf 'CONTRACT_EDGE_SOCKET=%s\n' "$EDGE_SOCKET"
  printf 'CONTRACT_EXEC_START=%s\n' "$EXEC_START"
  printf 'CONTRACT_MANIFEST_BINDING=%s\n' "$MANIFEST_META"
  printf '%s' "$RENDERED_UNIT"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "error: independent systemd sandbox qualification requires root/sudo" >&2
  exit 2
fi

# OCL-R11-016: Refuse if unit or drop-in already exists or ports are busy.
if [ -e "$UNIT_FILE" ] || [ -e "/etc/systemd/system/${UNIT}" ] || [ -e "/etc/systemd/system/${UNIT}.d" ] || [ -e "/run/systemd/system/${UNIT}.d" ]; then
  echo "error: qualification unit $UNIT or drop-in already exists" >&2
  exit 1
fi
LOAD_CHECK="$(systemctl show "$UNIT" -p LoadState --value 2>/dev/null || echo not-found)"
if [ "$LOAD_CHECK" != "not-found" ]; then
  echo "error: systemd already knows unit $UNIT (LoadState=$LOAD_CHECK)" >&2
  exit 1
fi
python3 - "$LISTEN_PORT" "$HEALTH_PORT" <<'PY'
import socket, sys
if sys.argv[1] == sys.argv[2] or not all(a.isdigit() and 0 < int(a) < 65536 for a in sys.argv[1:3]):
    raise SystemExit("error: listen/health ports must be distinct valid nonzero ports")
for p in (int(sys.argv[1]), int(sys.argv[2])):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", p))
    except OSError as e:
        raise SystemExit(f"error: isolated port 127.0.0.1:{p} unavailable: {e}")
    finally:
        s.close()
PY

# OCL-R18-002: Capture observed production runtime state before and after
# isolated qualification (never touching or hashing live SQLite DB files).
capture_prod_snapshot() {
  python3 - <<'PY'
import hashlib, json, os, subprocess

def show_props(unit, props):
    try:
        r = subprocess.run(
            ["systemctl", "show", unit, f"--property={','.join(props)}"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if r.returncode != 0:
            return {"observation_error": r.stderr.strip() or f"rc={r.returncode}"}
        out = {}
        for line in r.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip()
        return out
    except Exception as exc:
        return {"observation_error": str(exc)}

def sha256_or_none(path):
    try:
        if not os.path.exists(path):
            return None
        with open(path, "rb") as f:
            h = hashlib.sha256()
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
            return h.hexdigest()
    except Exception as exc:
        return f"error:{exc}"

def stat_id(path):
    try:
        st = os.lstat(path)
        return {"dev": st.st_dev, "ino": st.st_ino, "mode": oct(st.st_mode)}
    except FileNotFoundError:
        return None
    except Exception as exc:
        return {"observation_error": str(exc)}

relay = show_props("ocliv-relay.service", ["LoadState", "ActiveState", "MainPID", "InvocationID"])
caddy = show_props("caddy.service", ["LoadState", "ActiveState", "MainPID", "InvocationID"])
relay_pid = relay.get("MainPID", "0")
relay_exe_sha = sha256_or_none(f"/proc/{relay_pid}/exe") if relay_pid.isdigit() and int(relay_pid) > 0 else None

snap = {
    "relay": relay,
    "relay_exe_sha256": relay_exe_sha,
    "relay_env_sha256": sha256_or_none("/etc/ocliv/relay.env"),
    "relay_unit_sha256": sha256_or_none("/etc/systemd/system/ocliv-relay.service"),
    "caddy": caddy,
    "runtime_dir": stat_id("/run/ocliv"),
    "edge_socket": stat_id("/run/ocliv/edge.sock"),
}
print(json.dumps(snap, sort_keys=True))
PY
}

PROD_BEFORE_JSON="$(capture_prod_snapshot)"
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%S+00:00)"
CREATED_UNIT=0
CREATED_STAGE=0

cleanup() {
  if [ "$CREATED_UNIT" -eq 1 ]; then
    systemctl stop "$UNIT" >/dev/null 2>&1 || true
    rm -f "$UNIT_FILE"
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if [ "$CREATED_STAGE" -eq 1 ]; then
    rm -rf "$STAGE_ROOT"
  fi
}
trap 'cleanup; rm -rf "$VTMP"' EXIT

# Explicit traversal permissions (0755 root parent & bin/, 0700 ocliv:ocliv state/).
mkdir -p /var/lib/ocliv-qual-sandbox
if [ -L /var/lib/ocliv-qual-sandbox ] || [ "$(stat -c %u /var/lib/ocliv-qual-sandbox)" != "0" ]; then
  echo "error: /var/lib/ocliv-qual-sandbox must be a root-owned real directory" >&2
  exit 1
fi
chmod 0755 /var/lib/ocliv-qual-sandbox
# OCL-R12-010: exclusive creation; refuse an existing run directory.
mkdir "$STAGE_ROOT" || { echo "error: staging dir $STAGE_ROOT already exists" >&2; exit 1; }
CREATED_STAGE=1
mkdir "$BIN_DIR" "$STATE_DIR"
chmod 0755 "$STAGE_ROOT" "$BIN_DIR"
cp -f "$BINARY" "${BIN_DIR}/ocliv"
chmod 0755 "${BIN_DIR}/ocliv"
STAGED_SHA="$(sha256sum "${BIN_DIR}/ocliv" | awk '{print $1}')"
if [ "$STAGED_SHA" != "$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["binary_sha256"])' "$MANIFEST_META")" ]; then
  echo "error: staged executable digest mismatch" >&2
  exit 1
fi
chown -R ocliv:ocliv "$STATE_DIR"
chmod 0700 "$STATE_DIR"

printf '%s' "$RENDERED_UNIT" >"$UNIT_FILE"
chmod 0644 "$UNIT_FILE"
CREATED_UNIT=1

systemctl daemon-reload
systemctl start "$UNIT"

# Probe /health/ready on the dedicated isolated health listener (OCL-R11-014).
READY=0
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${HEALTH_PORT}/health/ready" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.5
done
if [ "$READY" -ne 1 ]; then
  systemctl status "$UNIT" --no-pager >&2 || true
  echo "error: isolated candidate systemd sandbox never reached /health/ready on 127.0.0.1:${HEALTH_PORT}" >&2
  exit 1
fi

PROPS="LoadState,ActiveState,SubState,MainPID,InvocationID,User,Group,RuntimeDirectory,StateDirectory,CacheDirectory,LogsDirectory,NoNewPrivileges,ProtectSystem,ProtectHome,PrivateTmp,PrivateDevices,ProtectKernelTunables,ProtectKernelModules,ProtectControlGroups,RestrictSUIDSGID,CapabilityBoundingSet,UMask,RestrictAddressFamilies,ReadWritePaths"
RAW_SHOW="$(systemctl show "$UNIT" --property="$PROPS")"
MAIN_PID="$(printf '%s\n' "$RAW_SHOW" | awk -F= '$1=="MainPID"{print $2}')"
INV_BEFORE="$(printf '%s\n' "$RAW_SHOW" | awk -F= '$1=="InvocationID"{print $2}')"
EXE_SHA="$(sha256sum "/proc/${MAIN_PID}/exe" | awk '{print $1}')"
INV_AFTER="$(systemctl show "$UNIT" -p InvocationID --value)"
OBSERVED_AT="$(date -u +%Y-%m-%dT%H:%M:%S+00:00)"

# OCL-R17-002 / OCL-R18-001: Verify actual Unix-edge socket ownership, mode,
# authorized peer connectivity (as ocliv via direct argument-vector runuser,
# never shell-interpolating multiline Python), and unauthorized peer rejection
# (as root/non-ocliv) BEFORE tearing down the isolated candidate sandbox unit.
EDGE_PROBE_JSON="$(python3 - "$EDGE_SOCKET" "$RUNTIME_DIR_NAME" "$DOMAIN" <<'PY'
import json, os, pwd, re, stat, subprocess, sys
sock_path, runtime_dir_name, domain = sys.argv[1:]
sock_ev = {"path": sock_path, "uid": None, "gid": None, "mode": None, "type": "missing"}
expected_id = {"relay_uid": None, "relay_gid": None, "authorized_peer_uid": None}
auth_ev = {"effective_uid": None, "effective_gid": None, "supplementary_groups": None, "exit_code": None, "http_status": None, "detail": ""}
unauth_ev = {"effective_uid": None, "effective_gid": None, "supplementary_groups": None, "exit_code": None, "http_status": None, "detail": ""}
res = {
    "edge_socket": sock_path,
    "edge_socket_path_verified": False,
    "edge_socket_uid_verified": False,
    "edge_socket_gid_verified": False,
    "edge_socket_mode_verified": False,
    "authorized_edge_peer_verified": False,
    "unauthorized_edge_peer_rejected": False,
    "edge_evidence": {
        "expected_identity": expected_id,
        "socket": sock_ev,
        "authorized_probe": auth_ev,
        "unauthorized_probe": unauth_ev,
    },
    "probe_errors": [],
}
try:
    st = os.lstat(sock_path)
    ocliv_pw = pwd.getpwnam("ocliv")
    expected_id["relay_uid"] = ocliv_pw.pw_uid
    expected_id["relay_gid"] = ocliv_pw.pw_gid
    expected_id["authorized_peer_uid"] = ocliv_pw.pw_uid
    mode = stat.S_IMODE(st.st_mode)
    sock_ev["uid"] = st.st_uid
    sock_ev["gid"] = st.st_gid
    sock_ev["mode"] = f"{mode:04o}"
    sock_ev["type"] = "socket" if stat.S_ISSOCK(st.st_mode) else "non-socket"
    res["edge_socket_path_verified"] = (sock_ev["type"] == "socket")
    res["edge_socket_uid_verified"] = (st.st_uid == ocliv_pw.pw_uid)
    res["edge_socket_gid_verified"] = (st.st_gid == ocliv_pw.pw_gid)
    res["edge_socket_mode_verified"] = ((mode & 0o007) == 0 and mode in (0o600, 0o660))
except Exception as exc:
    res["probe_errors"].append(f"stat edge socket: {exc}")

# Authorized peer probe: child observes its OWN effective_uid, effective_gid,
# supplementary_groups, and HTTP status line (OCL-R20-004).
probe_code = (
    "import json, os, re, socket, sys\n"
    "out = {'effective_uid': os.geteuid(), 'effective_gid': os.getegid(), 'supplementary_groups': os.getgroups(), 'http_status': None, 'status_line': ''}\n"
    "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
    "s.settimeout(3.0)\n"
    "try:\n"
    "    s.connect(sys.argv[1])\n"
    "except OSError as e:\n"
    "    sys.stderr.write(f'socket_error: {e}\\n')\n"
    "    sys.exit(20)\n"
    "req = f'GET /v1/agent/connect HTTP/1.1\\r\\nHost: relay.{sys.argv[2]}\\r\\nX-Forwarded-Proto: https\\r\\nConnection: close\\r\\n\\r\\n'\n"
    "s.sendall(req.encode())\n"
    "data = s.recv(512).decode('utf-8', 'replace')\n"
    "s.close()\n"
    "line = data.splitlines()[0] if data else ''\n"
    "out['status_line'] = line\n"
    "m = re.match(r'^HTTP/\\d+\\.\\d+\\s+(\\d{3})\\b', line)\n"
    "if m:\n"
    "    out['http_status'] = int(m.group(1))\n"
    "print(json.dumps(out))\n"
)

def classify_probe(proc, expected_status):
    if proc.returncode == 20:
        return False, None, f"socket_failure: {proc.stderr.strip()}"
    if proc.returncode != 0:
        return False, None, f"python_or_launch_failure(rc={proc.returncode}): {proc.stderr.strip()}"
    try:
        obs = json.loads(proc.stdout.strip())
    except Exception as exc:
        return False, None, f"malformed_probe_json({exc}): {proc.stdout!r}"
    code = obs.get("http_status")
    if code == expected_status:
        return True, obs, f"http_ok({obs.get('status_line', '')})"
    return False, obs, f"unexpected_http_response({obs.get('status_line', '')!r})"

try:
    # Authorized peer (uid=ocliv) via direct argument vector (no shell interpolation, OCL-R18-001).
    p_auth = subprocess.run(
        ["runuser", "-u", "ocliv", "--", "python3", "-c", probe_code, sock_path, domain],
        capture_output=True, text=True, timeout=5, check=False,
    )
    ok_auth, obs_auth, detail_auth = classify_probe(p_auth, 401)
    auth_ev["exit_code"] = p_auth.returncode
    auth_ev["detail"] = detail_auth
    if isinstance(obs_auth, dict):
        auth_ev["effective_uid"] = obs_auth.get("effective_uid")
        auth_ev["effective_gid"] = obs_auth.get("effective_gid")
        auth_ev["supplementary_groups"] = obs_auth.get("supplementary_groups")
        auth_ev["http_status"] = obs_auth.get("http_status")
    uid_match = (expected_id["authorized_peer_uid"] is not None and auth_ev["effective_uid"] == expected_id["authorized_peer_uid"])
    res["authorized_edge_peer_verified"] = bool(ok_auth and uid_match)
    if not res["authorized_edge_peer_verified"]:
        res["probe_errors"].append(f"authorized peer probe failed: {detail_auth} (uid={auth_ev['effective_uid']} want={expected_id['authorized_peer_uid']})")
except Exception as exc:
    auth_ev["detail"] = f"launch_exception: {exc}"
    res["probe_errors"].append(f"authorized peer probe launch exception: {exc}")

try:
    # Unauthorized peer (uid=root, != ocliv)
    p_unauth = subprocess.run(
        ["python3", "-c", probe_code, sock_path, domain],
        capture_output=True, text=True, timeout=5, check=False,
    )
    ok_unauth, obs_unauth, detail_unauth = classify_probe(p_unauth, 403)
    unauth_ev["exit_code"] = p_unauth.returncode
    unauth_ev["detail"] = detail_unauth
    if isinstance(obs_unauth, dict):
        unauth_ev["effective_uid"] = obs_unauth.get("effective_uid")
        unauth_ev["effective_gid"] = obs_unauth.get("effective_gid")
        unauth_ev["supplementary_groups"] = obs_unauth.get("supplementary_groups")
        unauth_ev["http_status"] = obs_unauth.get("http_status")
    distinct_uid = (expected_id["authorized_peer_uid"] is not None and unauth_ev["effective_uid"] != expected_id["authorized_peer_uid"])
    res["unauthorized_edge_peer_rejected"] = bool(ok_unauth and distinct_uid)
    if not res["unauthorized_edge_peer_rejected"]:
        res["probe_errors"].append(f"unauthorized peer probe failed: {detail_unauth} (uid={unauth_ev['effective_uid']})")
except Exception as exc:
    unauth_ev["detail"] = f"launch_exception: {exc}"
    res["probe_errors"].append(f"unauthorized peer probe launch exception: {exc}")

print(json.dumps(res))
PY
)"

# Tear down and verify COMPLETE cleanup BEFORE emitting final receipt (OCL-R11-018, OCL-R18-005).
systemctl stop "$UNIT"
rm -f "$UNIT_FILE"
systemctl daemon-reload
CREATED_UNIT=0
rm -rf "$STAGE_ROOT"
CREATED_STAGE=0

CLEANUP_UNIT_REMOVED=1
[ ! -e "$UNIT_FILE" ] || CLEANUP_UNIT_REMOVED=0
CLEANUP_STAGE_REMOVED=1
[ ! -e "$STAGE_ROOT" ] || CLEANUP_STAGE_REMOVED=0
CLEANUP_RTDIR_REMOVED=1
[ ! -e "/run/${RUNTIME_DIR_NAME}" ] || CLEANUP_RTDIR_REMOVED=0
CLEANUP_SOCK_REMOVED=1
[ ! -e "$EDGE_SOCKET" ] || CLEANUP_SOCK_REMOVED=0
CLEANUP_UNIT_INACTIVE=1
if systemctl is-active --quiet "$UNIT" 2>/dev/null; then
  CLEANUP_UNIT_INACTIVE=0
fi
CLEANUP_PROC_EXITED=1
if [ -n "$MAIN_PID" ] && [ "$MAIN_PID" -gt 0 ] 2>/dev/null && kill -0 "$MAIN_PID" 2>/dev/null; then
  CLEANUP_PROC_EXITED=0
fi

CLEANUP_OK=1
if [ "$CLEANUP_UNIT_REMOVED" -ne 1 ] || [ "$CLEANUP_STAGE_REMOVED" -ne 1 ] || [ "$CLEANUP_RTDIR_REMOVED" -ne 1 ] || [ "$CLEANUP_SOCK_REMOVED" -ne 1 ] || [ "$CLEANUP_UNIT_INACTIVE" -ne 1 ] || [ "$CLEANUP_PROC_EXITED" -ne 1 ]; then
  CLEANUP_OK=0
fi
CLEANUP_JSON="$(printf '{"unit_removed":%s,"stage_removed":%s,"runtime_dir_removed":%s,"socket_removed":%s,"unit_inactive":%s,"process_exited":%s}' \
  "$([ "$CLEANUP_UNIT_REMOVED" -eq 1 ] && echo true || echo false)" \
  "$([ "$CLEANUP_STAGE_REMOVED" -eq 1 ] && echo true || echo false)" \
  "$([ "$CLEANUP_RTDIR_REMOVED" -eq 1 ] && echo true || echo false)" \
  "$([ "$CLEANUP_SOCK_REMOVED" -eq 1 ] && echo true || echo false)" \
  "$([ "$CLEANUP_UNIT_INACTIVE" -eq 1 ] && echo true || echo false)" \
  "$([ "$CLEANUP_PROC_EXITED" -eq 1 ] && echo true || echo false)")"
PROD_AFTER_JSON="$(capture_prod_snapshot)"
FINISHED_AT="$(date -u +%Y-%m-%dT%H:%M:%S+00:00)"

# Validate EVERY required sandbox control inside the producer BEFORE claiming
# systemd_sandbox_verified=True (OCL-R11-018, OCL-R17-002, OCL-R18-002/005).
JSON_OUT="$(python3 - "$SCRIPT_DIR" "$RAW_SHOW" "$MANIFEST_META" "$UNIT" "$RUN_ID" "$ARCH" "$EXE_SHA" "$INV_BEFORE" "$INV_AFTER" "$STARTED_AT" "$OBSERVED_AT" "$FINISHED_AT" "$CLEANUP_OK" "$STATE_DIR" "$RUNTIME_DIR_NAME" "$EDGE_SOCKET" "$EDGE_PROBE_JSON" "$CLEANUP_JSON" "$PROD_BEFORE_JSON" "$PROD_AFTER_JSON" <<'PY'
import json, re, sys
script_dir = sys.argv[1]
sys.path.insert(0, script_dir)
from production_snapshot import (
    ALLOWED_PROD_DISPOSITIONS,
    derive_production_disposition,
    validate_production_snapshot,
)
(raw_show, manifest_meta_json, unit, run_id, arch, exe_sha, inv_before, inv_after,
 started_at, observed_at, finished_at, cleanup_ok_str, state_dir, runtime_dir_name,
 edge_socket, edge_probe_json, cleanup_json, prod_before_json, prod_after_json) = sys.argv[2:]
meta = json.loads(manifest_meta_json)
edge_probe = json.loads(edge_probe_json)
cleanup_ev = json.loads(cleanup_json)
prod_before = json.loads(prod_before_json)
prod_after = json.loads(prod_after_json)
parsed = {}
for line in raw_show.splitlines():
    if "=" in line:
        k, v = line.split("=", 1)
        parsed[k.strip()] = v.strip()

# OCL-R20-003: Use the exact shared snapshot validator and disposition
# derivation module consumed by verify-promotion-evidence.py.
prod_errors = []
before_ok = validate_production_snapshot(prod_before, "production_before", prod_errors)
after_ok = validate_production_snapshot(prod_after, "production_after", prod_errors)
if not before_ok or not after_ok:
    prod_disp = "production_observation_failed"
    prod_invariant = False
else:
    prod_disp = derive_production_disposition(prod_before, prod_after)
    prod_invariant = prod_disp in ALLOWED_PROD_DISPOSITIONS

prod_evidence = {
    "before": prod_before,
    "after": prod_after,
    "disposition": prod_disp,
}

errors = list(prod_errors)
if parsed.get("ActiveState") != "active" or parsed.get("SubState") != "running":
    errors.append(f"unit not active/running: {parsed.get('ActiveState')}/{parsed.get('SubState')}")
main_pid = int(parsed.get("MainPID") or "0") if str(parsed.get("MainPID") or "").isdigit() else 0
if main_pid <= 0:
    errors.append(f"invalid MainPID: {parsed.get('MainPID')!r}")
if not inv_before or inv_before != inv_after or not re.fullmatch(r"[0-9a-f]{32}", inv_before.lower()) or inv_before == "0" * 32:
    errors.append(f"invalid or unstable InvocationID: {inv_before!r} -> {inv_after!r}")
if exe_sha != meta["binary_sha256"]:
    errors.append(f"exe_sha256 ({exe_sha}) != manifest binary_sha256 ({meta['binary_sha256']})")
required = {
    "User": "ocliv",
    "Group": "ocliv",
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "ProtectKernelTunables": "yes",
    "ProtectKernelModules": "yes",
    "ProtectControlGroups": "yes",
    "RestrictSUIDSGID": "yes",
    "CapabilityBoundingSet": "",
    "UMask": "0077",
}
for k, want in required.items():
    got = str(parsed.get(k, "<missing>")).strip()
    if got.lower() != want.lower():
        errors.append(f"sandbox drift: {k}={got!r}, want {want!r}")
fams = str(parsed.get("RestrictAddressFamilies", "")).split()
allowed = {"AF_UNIX", "AF_INET", "AF_INET6"}
if not fams or any(f not in allowed for f in fams):
    errors.append(f"RestrictAddressFamilies drift: {fams!r}")
rw_paths = str(parsed.get("ReadWritePaths", "")).split()
if rw_paths != [state_dir]:
    errors.append(f"ReadWritePaths isolation violated: {rw_paths!r}, want [{state_dir!r}]")
rt_dirs = str(parsed.get("RuntimeDirectory", "")).split()
runtime_dir_verified = (rt_dirs == [runtime_dir_name])
if not runtime_dir_verified:
    errors.append(f"RuntimeDirectory isolation violated: {rt_dirs!r}, want [{runtime_dir_name!r}]")
for extra_dir_prop in ("StateDirectory", "CacheDirectory", "LogsDirectory"):
    if str(parsed.get(extra_dir_prop, "")).strip():
        errors.append(f"unexpected {extra_dir_prop}={parsed.get(extra_dir_prop)!r} in candidate sandbox")
for flag in (
    "edge_socket_path_verified",
    "edge_socket_uid_verified",
    "edge_socket_gid_verified",
    "edge_socket_mode_verified",
    "authorized_edge_peer_verified",
    "unauthorized_edge_peer_rejected",
):
    if not edge_probe.get(flag):
        errors.append(f"unix-edge sandbox check failed: {flag}=False")
if not prod_invariant:
    errors.append(f"production runtime invariant failed: disposition={prod_disp}")
for pe in edge_probe.get("probe_errors") or []:
    errors.append(pe)
if cleanup_ok_str != "1":
    errors.append(f"cleanup verification failed: {cleanup_ev}")

parsed.pop("LoadState", None)
parsed["unit"] = unit
parsed["binary_sha256"] = meta["binary_sha256"]
parsed["exe_sha256"] = exe_sha
parsed["observed_at"] = observed_at

verified = len(errors) == 0
doc = {
    "receipt_type": "candidate-systemd-sandbox",
    "receipt_version": 2,
    "run_id": run_id,
    "architecture": arch,
    "started_at": started_at,
    "finished_at": finished_at,
    "ok": verified,
    "qualification_stage": "candidate-systemd-verified" if verified else "candidate-systemd-failed",
    "systemd_sandbox_verified": verified,
    "systemd_hardening_scope": "candidate-systemd-unit",
    "edge_socket": edge_socket,
    "edge_evidence": edge_probe.get("edge_evidence"),
    "runtime_directory_verified": runtime_dir_verified,
    "edge_socket_path_verified": bool(edge_probe.get("edge_socket_path_verified")),
    "edge_socket_uid_verified": bool(edge_probe.get("edge_socket_uid_verified")),
    "edge_socket_gid_verified": bool(edge_probe.get("edge_socket_gid_verified")),
    "edge_socket_mode_verified": bool(edge_probe.get("edge_socket_mode_verified")),
    "authorized_edge_peer_verified": bool(edge_probe.get("authorized_edge_peer_verified")),
    "unauthorized_edge_peer_rejected": bool(edge_probe.get("unauthorized_edge_peer_rejected")),
    "production_runtime_invariant": prod_invariant,
    "production_runtime_evidence": prod_evidence,
    "cleanup_evidence": cleanup_ev,
    "scratch_cleanup_ok": cleanup_ok_str == "1",
    "scratch_retained": cleanup_ok_str != "1",
    "candidate_commit": meta["candidate_commit"],
    "binary_sha256": meta["binary_sha256"],
    "manifest_sha256": meta["manifest_sha256"],
    "release_sequence": meta["release_sequence"],
    "signing_key_id": meta["signing_key_id"],
    "sbom_actual_sha256": meta["sbom_actual_sha256"],
    "systemd_hardening": parsed,
    "verification_errors": errors,
}
print(json.dumps(doc, indent=2))
if not verified:
    sys.exit(1)
PY
)"

if [ -n "$RECEIPT_OUT" ]; then
  printf '%s\n' "$JSON_OUT" >"$RECEIPT_OUT"
fi
printf '%s\n' "$JSON_OUT"
