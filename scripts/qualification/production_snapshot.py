#!/usr/bin/env python3
"""Shared production runtime snapshot validation and disposition derivation
used by both qualify-candidate-systemd.sh and verify-promotion-evidence.py
(OCL-R20-002, OCL-R20-003).
"""
import re

ALLOWED_PROD_DISPOSITIONS = (
    "production_present_and_unchanged",
    "production_absent",
)

REQUIRED_PROD_SNAPSHOT_KEYS = (
    "relay",
    "relay_exe_sha256",
    "relay_env_sha256",
    "relay_unit_sha256",
    "caddy",
    "runtime_dir",
    "edge_socket",
)

ALLOWED_LOAD_STATES = ("loaded", "not-found", "masked", "static")
ALLOWED_ACTIVE_STATES = ("active", "inactive", "failed")


def is_nonnegative_int(value):
    return type(value) is int and value >= 0


def is_positive_int(value):
    return type(value) is int and value > 0


def is_success_exit_code(value):
    return type(value) is int and value == 0


def has_observation_error(obj):
    if isinstance(obj, dict):
        if "observation_error" in obj:
            return True
        return any(has_observation_error(v) for v in obj.values())
    if isinstance(obj, list):
        return any(has_observation_error(v) for v in obj)
    if isinstance(obj, str) and obj.startswith("error:"):
        return True
    return False


def is_sha256_hex(val):
    return isinstance(val, str) and bool(re.fullmatch(r"[0-9a-f]{64}", val.lower()))


def is_valid_pid(val):
    if isinstance(val, bool) or isinstance(val, float):
        return False
    if isinstance(val, int):
        return val > 0
    if isinstance(val, str):
        return bool(re.fullmatch(r"[1-9][0-9]*", val.strip()))
    return False


def is_valid_invocation_id(val):
    s = str(val or "").strip().lower()
    return bool(re.fullmatch(r"[0-9a-f]{32}", s)) and s != "0" * 32


def validate_production_snapshot(snapshot, label, errors):
    """Strictly validate production snapshot completeness, systemd state
    combinations, process identities, filesystem identities, and absence of
    observation errors (OCL-R19-001, OCL-R20-002, OCL-R20-003)."""
    if not isinstance(snapshot, dict) or not snapshot:
        errors.append(f"{label}: production snapshot must be a non-empty dict")
        return False
    ok = True
    if has_observation_error(snapshot):
        errors.append(f"{label}: production snapshot contains an observation error")
        ok = False
    for key in REQUIRED_PROD_SNAPSHOT_KEYS:
        if key not in snapshot:
            errors.append(f"{label}: production snapshot missing required key {key!r}")
            ok = False
    if not ok:
        return False

    for svc_key in ("relay", "caddy"):
        svc = snapshot.get(svc_key)
        if not isinstance(svc, dict):
            errors.append(f"{label}: production snapshot {svc_key!r} must be a dict")
            ok = False
            continue
        load_state = str(svc.get("LoadState") or "").strip()
        active_state = str(svc.get("ActiveState") or "").strip()
        if load_state not in ALLOWED_LOAD_STATES:
            errors.append(f"{label}: production snapshot {svc_key} invalid LoadState={load_state!r}")
            ok = False
            continue
        if active_state not in ALLOWED_ACTIVE_STATES:
            errors.append(f"{label}: production snapshot {svc_key} invalid or transitional ActiveState={active_state!r}")
            ok = False
            continue
        if load_state == "not-found" and active_state != "inactive":
            errors.append(f"{label}: production snapshot {svc_key} LoadState='not-found' incompatible with ActiveState={active_state!r}")
            ok = False
            continue
        if load_state == "not-found" or active_state in ("inactive", "failed"):
            # OCL-R21-002: Inactive/absent/failed services must never report a live positive MainPID.
            raw_pid = svc.get("MainPID")
            if raw_pid not in (None, "", 0, "0"):
                errors.append(f"{label}: {active_state} production {svc_key} reported live MainPID={raw_pid!r}")
                ok = False
        if load_state != "not-found" and active_state == "active":
            if not is_valid_pid(svc.get("MainPID")):
                errors.append(f"{label}: active production {svc_key} has invalid MainPID={svc.get('MainPID')!r}")
                ok = False
            if not is_valid_invocation_id(svc.get("InvocationID")):
                errors.append(f"{label}: active production {svc_key} has invalid InvocationID={svc.get('InvocationID')!r}")
                ok = False
            if svc_key == "relay":
                for dig_key in ("relay_exe_sha256", "relay_env_sha256", "relay_unit_sha256"):
                    if not is_sha256_hex(snapshot.get(dig_key)):
                        errors.append(f"{label}: active production relay missing valid SHA-256 for {dig_key}")
                        ok = False

    for dig_key in ("relay_exe_sha256", "relay_env_sha256", "relay_unit_sha256"):
        val = snapshot.get(dig_key)
        if val is not None and not is_sha256_hex(val):
            errors.append(f"{label}: invalid SHA-256 digest {dig_key}={val!r}")
            ok = False

    fs_mode_patterns = {
        "runtime_dir": re.compile(r"^0o40[0-7]{3}$"),
        "edge_socket": re.compile(r"^0o140[0-7]{3}$"),
    }
    for fs_key, mode_re in fs_mode_patterns.items():
        fs = snapshot.get(fs_key)
        if fs is not None:
            if (
                not isinstance(fs, dict)
                or not is_positive_int(fs.get("dev"))
                or not is_positive_int(fs.get("ino"))
                or not isinstance(fs.get("mode"), str)
                or not mode_re.fullmatch(fs.get("mode").strip())
            ):
                errors.append(f"{label}: invalid filesystem identity for {fs_key}={fs!r}")
                ok = False
    return ok


def derive_production_disposition(before, after):
    """Independently derive production disposition from validated before/after
    snapshots (OCL-R19-001, OCL-R20-003)."""
    if before != after:
        return "production_changed"
    r_load = str((before.get("relay") or {}).get("LoadState") or "").strip()
    c_load = str((before.get("caddy") or {}).get("LoadState") or "").strip()
    present = (
        r_load not in ("", "not-found")
        or c_load not in ("", "not-found")
        or before.get("runtime_dir") is not None
        or before.get("edge_socket") is not None
        or before.get("relay_exe_sha256") is not None
        or before.get("relay_env_sha256") is not None
        or before.get("relay_unit_sha256") is not None
    )
    return "production_present_and_unchanged" if present else "production_absent"
