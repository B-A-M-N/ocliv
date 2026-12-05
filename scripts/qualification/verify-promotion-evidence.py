#!/usr/bin/env python3
"""Mechanically verify all six production promotion receipts agree on one exact candidate.

Enforces ONE canonical 6-field release identity across ALL SIX receipts:
  - candidate_commit
  - binary_sha256 (normalized from qual_binary_sha256 on functional qual receipt)
  - manifest_sha256
  - release_sequence
  - signing_key_id
  - sbom_actual_sha256

Requires separate functional qualification (`--qual`) AND independent candidate
systemd sandbox qualification (`--sandbox`) (OCL-R11-017, OCL-R18-004):
  1. Isolated functional qualification (`--qual`): mode == 'strict-production',
     ok == True, skip_count == 0, fail_count == 0, ephemeral_state_retained == False,
     scratch_cleanup_ok == True, sbom_actual_sha256 == sbom_declared_sha256,
     sbom_generator == 'cyclonedx-gomod', timezone-aware started_at/finished_at.
  2. Independent candidate systemd sandbox (`--sandbox`, mandatory for V25):
     receipt_type == 'candidate-systemd-sandbox', receipt_version == 2,
     non-empty run_id & architecture, qualification_stage == 'candidate-systemd-verified',
     systemd_sandbox_verified == True, systemd_hardening_scope == 'candidate-systemd-unit',
     unit == 'ocliv-relay-qual-<run_id>.service', RuntimeDirectory == 'ocliv-qual-<run_id>'
     (never 'ocliv'), edge_socket == '/run/ocliv-qual-<run_id>/edge.sock',
     ActiveState == 'active', SubState == 'running', strict positive int MainPID,
     canonical 32-hex nonzero InvocationID, exe_sha256 == binary_sha256,
     observed_at inside [started_at, finished_at], all 13 systemd hardening controls,
     Unix-edge behavioral flags, observed before/after production_runtime_evidence,
     and full cleanup_evidence (unit, stage, runtime dir, socket, process, unit state).
  3. Production migration rehearsal (`--migration`): production_gate == True,
     non-empty source_db_realpath, ok == True, fail_count == 0,
     scratch_cleanup_ok == True, scratch_retained == False.
  4. 24-hour release-gate soak (`--soak`): release_gate == True, ok == True,
     duration_sec >= 86400, scratch_cleanup_ok == True, scratch_retained == False,
     recovery_required_at_end == False.
  5. Off-LAN trusted-TLS (`--offlan-tls`)
  6. Official ChatGPT OAuth (`--chatgpt-oauth`)

Usage:
  verify-promotion-evidence.py --purpose promotion \
      --qual qual-receipt.json \
      --sandbox sandbox-receipt.json \
      --migration mig-receipt.json \
      --soak soak-24h-receipt.json \
      --offlan-tls offlan-tls-receipt.json \
      --chatgpt-oauth chatgpt-oauth-receipt.json \
      --agent-auth agent-acceptance-receipt.json \
      --active-stream-observation active-stream-observation.json \
      --manifest release-manifest.json \
      --manifest-signature release-manifest.json.sig \
      --edge-config /path/to/deployed-candidate/Caddyfile \
      --edge-origin candidate.example.org \
      --edge-proxy-target 127.0.0.1:28080
  verify-promotion-evidence.py --self-test
"""
import argparse, datetime, hashlib, json, os, re, subprocess, sys, tempfile
import ipaddress
import statistics
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "release"))
from signed_bundle import FIRST_STRICT_SBOM_SEQUENCE, verify_manifest
from production_snapshot import (
    ALLOWED_PROD_DISPOSITIONS,
    derive_production_disposition,
    is_nonnegative_int,
    is_success_exit_code,
    validate_production_snapshot,
)

RELEASE_IDENTITY_FIELDS = (
    "candidate_commit",
    "binary_sha256",
    "manifest_sha256",
    "release_sequence",
    "signing_key_id",
    "sbom_actual_sha256",
)

OFFLAN_TLS_REQUIRED_BOOLS = (
    "ok",
    "system_trust_verified",
    "insecure_tls_disabled",
    "off_lan",
    "hostname_verified",
    "exact_route_access_verified",
)
EDGE_MODES = ("wildcard", "single-host")
GATE_DISPOSITIONS = ("PASS", "FAIL", "MISSING", "BLOCKED", "STALE", "PENDING_POLICY")
REQUIRED_FUNCTIONAL_TESTS = (
    "A: two distinct managed routes active",
    "A: health live",
    "B: tools/list with token",
    "B: tools/call executes once",
    "B: relay-minted identity, bearer stripped",
    "C: refresh rotates pair",
    "D: no-bearer 401 zero execs",
    "D: forged bearer 401 zero execs",
    "D: tampered bearer 401 zero execs",
    "D: consent challenge replay rejected",
    "E: guarded backup (pre-revoke)",
    "E: managed rollback restore refused",
    "E: reset-authority invalidates managed+key",
    "G1: release manifest served (200)",
    "G3: undeclared artifact -> 404",
)

# OCL-V28-EXT: agent API authentication is a principal V28 product feature.
# The six-receipt tuple above cannot observe it; this seventh receipt is a
# candidate-bound, operator-level promotion requirement.
AGENT_ACCEPTANCE_REQUIRED_BOOLS = (
    "ok",
    "agent_key_consumed_unchanged",
    "mcp_initialize_succeeded",
    "tools_list_succeeded",
    "tools_call_succeeded",
    "rotation_invalidated_old_key",
    "replacement_key_works",
    "revocation_denied_access",
    "active_stream_revocation_verified",
    "upstream_secret_containment_verified",
)
ACTIVE_STREAM_EVIDENCE_REQUIRED = (
    "stream_open_before_revoke", "credential_revoked", "affected_stream_terminated",
    "unrelated_stream_survived", "unrelated_stream_probe_ok", "publisher_assistance_required",
)

CHATGPT_OAUTH_REQUIRED_BOOLS = (
    "ok",
    "official_chatgpt_client",
    "public_trusted_tls_endpoint",
    "authorization_completed",
    "tools_list_succeeded",
    "tools_call_succeeded",
    "refresh_reconnect_succeeded",
    "revocation_succeeded",
    "bearer_forwarding_blocked",
)
OPERATIONAL_EVENT_TYPES = {
    "gemini_official_client": ("authorization", "tools_list", "tools_call", "refresh", "revocation"),
    "rendered_control_center": ("create", "inspect", "reauthorize", "revoke", "recovery"),
    "mixed_component_runtime_convergence": (),
}


def verify_operational_evidence(gate, receipt, identity, origin, manifest, inventory_raw=None, proofs_dir=None):
    if gate == "mixed_component_runtime_convergence":
        from runtime_convergence import verify_convergence
        return verify_convergence(receipt, identity, origin, manifest, inventory_raw, proofs_dir)
    errors = []
    if (receipt.get("receipt_type") != gate or receipt.get("receipt_version") != 1
        or receipt.get("ok") is not True or receipt.get("deployment_origin") != origin
        or not origin or any(receipt.get(k) != identity.get(k) for k in RELEASE_IDENTITY_FIELDS)):
        return [f"{gate}: receipt is not bound to the verified release and deployment"]
    events = receipt.get("events")
    if not isinstance(events, dict) or set(events) != set(OPERATIONAL_EVENT_TYPES[gate]):
        return [f"{gate}: missing required operational events"]
    deployment_id = receipt.get("deployment_id")
    if not isinstance(deployment_id, str) or not deployment_id.strip():
        errors.append(f"{gate}: missing deployment instance identity")
    event_ids = set()
    for name, event in events.items():
        if (not isinstance(event, dict) or event.get("observed_success") is not True
            or not isinstance(event.get("event_id"), str) or not event["event_id"].strip()
            or event["event_id"] in event_ids or event.get("deployment_id") != deployment_id):
            errors.append(f"{gate}: {name} lacks unique deployment-bound evidence")
            continue
        event_ids.add(event["event_id"])
        _parse_tz_iso(event.get("observed_at"), gate, name, errors)
    if gate == "gemini_official_client":
        if receipt.get("official_gemini_client") is not True:
            errors.append(f"{gate}: official client identity missing")
        _validate_oauth_lifecycle({"evidence": {"lifecycle": events}}, errors, gate)
    elif gate == "rendered_control_center":
        if receipt.get("rendered_browser") is not True or any(
            not isinstance(event, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(event.get("capture_sha256", "")))
            for event in events.values()
        ):
            errors.append(f"{gate}: missing rendered browser capture digests")
    return errors

ALLOWED_SANDBOX_UNIT_RE = re.compile(r"^(ocliv-relay-qual-[a-z0-9-]+\.service|ocliv-relay\.service)$")


def _parse_tz_iso(val, label, field_name, errors):
    s = str(val or "").strip()
    if not s:
        errors.append(f"{label}: missing required timezone-aware ISO-8601 timestamp {field_name}")
        return None
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            errors.append(f"{label}: {field_name} missing timezone: {s!r}")
            return None
        return dt
    except ValueError:
        errors.append(f"{label}: invalid ISO-8601 timestamp {field_name}: {s!r}")
        return None


SANDBOX_UNIX_EDGE_REQUIRED_BOOLS = (
    "runtime_directory_verified",
    "edge_socket_path_verified",
    "edge_socket_uid_verified",
    "edge_socket_gid_verified",
    "edge_socket_mode_verified",
    "authorized_edge_peer_verified",
    "unauthorized_edge_peer_rejected",
    "production_runtime_invariant",
)


SANDBOX_CLEANUP_REQUIRED_BOOLS = (
    "unit_removed",
    "stage_removed",
    "runtime_dir_removed",
    "socket_removed",
    "unit_inactive",
    "process_exited",
)


def _validate_probe_credentials(probe, label, errors):
    """Validate complete observed subprocess credentials (OCL-R21-001)."""
    ok = True
    if not is_nonnegative_int(probe.get("effective_uid")):
        errors.append(f"{label}: invalid effective_uid={probe.get('effective_uid')!r}")
        ok = False
    if not is_nonnegative_int(probe.get("effective_gid")):
        errors.append(f"{label}: invalid effective_gid={probe.get('effective_gid')!r}")
        ok = False
    groups = probe.get("supplementary_groups")
    if not isinstance(groups, list) or not all(is_nonnegative_int(g) for g in groups):
        errors.append(f"{label}: invalid supplementary_groups={groups!r}")
        ok = False
    return ok


def _verify_systemd_sandbox_doc(doc, expected_binary_sha, label, errors):
    if doc.get("receipt_type") != "candidate-systemd-sandbox":
        errors.append(
            f"{label}: receipt_type={doc.get('receipt_type')!r}, want 'candidate-systemd-sandbox'"
        )
    if doc.get("receipt_version") != 2:
        errors.append(f"{label}: invalid receipt_version={doc.get('receipt_version')!r}, want 2")
    run_id = str(doc.get("run_id") or "").strip()
    if not run_id or not re.fullmatch(r"[a-z0-9-]+", run_id):
        errors.append(f"{label}: missing or invalid run_id={run_id!r}")
    if not str(doc.get("architecture") or "").strip():
        errors.append(f"{label}: missing required architecture")
    if doc.get("ok") is not True:
        errors.append(f"{label}: ok={doc.get('ok')!r}, want True")
    if doc.get("scratch_cleanup_ok") is not True or doc.get("scratch_retained") is not False:
        errors.append(f"{label}: sandbox scratch cleanup not verified")
    for bfield in SANDBOX_UNIX_EDGE_REQUIRED_BOOLS:
        if doc.get(bfield) is not True:
            errors.append(f"{label}: {bfield}={doc.get(bfield)!r}, want True")

    # OCL-R18-004: Independently verify edge_socket, cleanup_evidence, and
    # observed before/after production_runtime_evidence rather than trusting
    # producer booleans alone.
    expected_rtdir = f"ocliv-qual-{run_id}" if run_id else ""
    expected_sock = f"/run/{expected_rtdir}/edge.sock" if expected_rtdir else ""
    edge_sock = str(doc.get("edge_socket") or "").strip()
    if not edge_sock or edge_sock.startswith("/run/ocliv/") or (expected_sock and edge_sock != expected_sock):
        errors.append(
            f"{label}: edge_socket={edge_sock!r} inconsistent with run_id {run_id!r} (want {expected_sock!r})"
        )

    prod_ev = doc.get("production_runtime_evidence")
    if not isinstance(prod_ev, dict):
        errors.append(f"{label}: missing required production_runtime_evidence dict")
    else:
        disp = prod_ev.get("disposition")
        before = prod_ev.get("before")
        after = prod_ev.get("after")
        before_ok = validate_production_snapshot(before, f"{label}.production_runtime_evidence.before", errors)
        after_ok = validate_production_snapshot(after, f"{label}.production_runtime_evidence.after", errors)
        if before_ok and after_ok:
            derived_disp = derive_production_disposition(before, after)
            if derived_disp not in ALLOWED_PROD_DISPOSITIONS:
                errors.append(f"{label}: derived production disposition={derived_disp!r} is not acceptable")
            if disp != derived_disp:
                errors.append(
                    f"{label}: claimed production_runtime_evidence.disposition={disp!r} != derived {derived_disp!r}"
                )

    # OCL-R19-003 / OCL-R20-001 / OCL-R20-004: Require structured Unix-edge
    # socket, expected_identity, and observed peer-probe credentials, enforcing
    # strict integer types (rejecting booleans/negatives) and identity relations.
    edge_ev = doc.get("edge_evidence")
    if not isinstance(edge_ev, dict):
        errors.append(f"{label}: missing required structured edge_evidence dict")
    else:
        exp_id = edge_ev.get("expected_identity")
        sock_ev = edge_ev.get("socket")
        auth_ev = edge_ev.get("authorized_probe")
        unauth_ev = edge_ev.get("unauthorized_probe")
        exp_ok = isinstance(exp_id, dict)
        topology = str(edge_ev.get("topology") or "same-uid-sandbox").strip()
        if not exp_ok:
            errors.append(f"{label}: edge_evidence missing expected_identity dict")
        else:
            for id_key in ("relay_uid", "relay_gid", "authorized_peer_uid"):
                if not is_nonnegative_int(exp_id.get(id_key)):
                    errors.append(f"{label}: edge_evidence.expected_identity.{id_key} invalid: {exp_id.get(id_key)!r}")
                    exp_ok = False
            if exp_ok:
                # OCL-R21-001: Relay must run as a non-root service account, and
                # same-UID sandbox topology requires authorized_peer_uid == relay_uid.
                if exp_id["relay_uid"] <= 0 or exp_id["relay_gid"] <= 0:
                    errors.append(f"{label}: relay identity must be non-root (got uid={exp_id['relay_uid']} gid={exp_id['relay_gid']})")
                    exp_ok = False
                if topology == "same-uid-sandbox" and exp_id["authorized_peer_uid"] != exp_id["relay_uid"]:
                    errors.append(
                        f"{label}: same-uid-sandbox authorized_peer_uid={exp_id['authorized_peer_uid']} != relay_uid={exp_id['relay_uid']}"
                    )
                    exp_ok = False
                elif topology == "distinct-user-caddy":
                    if exp_id["authorized_peer_uid"] <= 0 or exp_id["authorized_peer_uid"] == exp_id["relay_uid"]:
                        errors.append(
                            f"{label}: distinct-user-caddy requires non-root authorized_peer_uid != relay_uid"
                        )
                        exp_ok = False
                    if not is_nonnegative_int(exp_id.get("edge_gid")) or exp_id["edge_gid"] <= 0 or exp_id["edge_gid"] == exp_id["relay_gid"]:
                        errors.append(
                            f"{label}: distinct-user-caddy requires dedicated non-root edge_gid != relay_gid (got {exp_id.get('edge_gid')!r})"
                        )
                        exp_ok = False
                elif topology not in ("same-uid-sandbox", "distinct-user-caddy"):
                    errors.append(f"{label}: unknown edge_evidence topology={topology!r}")
                    exp_ok = False
        if not isinstance(sock_ev, dict):
            errors.append(f"{label}: edge_evidence missing socket dict")
        else:
            if sock_ev.get("path") != expected_sock or sock_ev.get("type") != "socket":
                errors.append(f"{label}: edge_evidence.socket path/type invalid: {sock_ev!r}")
            if not is_nonnegative_int(sock_ev.get("uid")):
                errors.append(f"{label}: edge_evidence.socket uid invalid: {sock_ev.get('uid')!r}")
            elif exp_ok and sock_ev.get("uid") != exp_id.get("relay_uid"):
                errors.append(f"{label}: edge_evidence.socket uid={sock_ev.get('uid')} != expected relay_uid={exp_id.get('relay_uid')}")
            want_sock_gid = exp_id.get("edge_gid") if (exp_ok and topology == "distinct-user-caddy") else (exp_id.get("relay_gid") if exp_ok else None)
            if not is_nonnegative_int(sock_ev.get("gid")):
                errors.append(f"{label}: edge_evidence.socket gid invalid: {sock_ev.get('gid')!r}")
            elif exp_ok and sock_ev.get("gid") != want_sock_gid:
                errors.append(f"{label}: edge_evidence.socket gid={sock_ev.get('gid')} != expected gid={want_sock_gid}")
            if sock_ev.get("mode") not in ("0600", "0660"):
                errors.append(f"{label}: edge_evidence.socket mode invalid: {sock_ev.get('mode')!r}")
        if not isinstance(auth_ev, dict) or not isinstance(unauth_ev, dict):
            errors.append(f"{label}: edge_evidence missing authorized_probe/unauthorized_probe dicts")
        else:
            auth_cred_ok = _validate_probe_credentials(auth_ev, f"{label}.edge_evidence.authorized_probe", errors)
            unauth_cred_ok = _validate_probe_credentials(unauth_ev, f"{label}.edge_evidence.unauthorized_probe", errors)
            if (
                not auth_cred_ok
                or not is_success_exit_code(auth_ev.get("exit_code"))
                or type(auth_ev.get("http_status")) is not int
                or auth_ev.get("http_status") != 401
            ):
                errors.append(f"{label}: edge_evidence.authorized_probe invalid: {auth_ev!r}")
            elif exp_ok:
                if auth_ev.get("effective_uid") != exp_id.get("authorized_peer_uid"):
                    errors.append(
                        f"{label}: edge_evidence.authorized_probe effective_uid={auth_ev.get('effective_uid')} != expected {exp_id.get('authorized_peer_uid')}"
                    )
                if topology == "same-uid-sandbox" and auth_ev.get("effective_gid") != exp_id.get("relay_gid"):
                    errors.append(
                        f"{label}: same-uid-sandbox authorized_probe effective_gid={auth_ev.get('effective_gid')} != expected relay_gid={exp_id.get('relay_gid')}"
                    )
                elif topology == "distinct-user-caddy":
                    sup = auth_ev.get("supplementary_groups") or []
                    if exp_id.get("edge_gid") not in sup:
                        errors.append(
                            f"{label}: distinct-user-caddy authorized_probe supplementary_groups={sup!r} missing dedicated edge_gid {exp_id.get('edge_gid')}"
                        )
                    if exp_id.get("relay_gid") in sup or auth_ev.get("effective_gid") == exp_id.get("relay_gid"):
                        errors.append(
                            f"{label}: distinct-user-caddy authorized_probe must NOT belong to private relay_gid {exp_id.get('relay_gid')}"
                        )
            if (
                not unauth_cred_ok
                or not is_success_exit_code(unauth_ev.get("exit_code"))
                or type(unauth_ev.get("http_status")) is not int
                or unauth_ev.get("http_status") != 403
            ):
                errors.append(f"{label}: edge_evidence.unauthorized_probe invalid: {unauth_ev!r}")
            elif exp_ok and unauth_ev.get("effective_uid") == exp_id.get("authorized_peer_uid"):
                errors.append(
                    f"{label}: unauthorized probe ran with authorized_peer_uid={unauth_ev.get('effective_uid')}"
                )
            elif auth_cred_ok and unauth_cred_ok and auth_ev.get("effective_uid") == unauth_ev.get("effective_uid"):
                errors.append(f"{label}: authorized and unauthorized probes ran with identical effective_uid={auth_ev.get('effective_uid')}")

    cleanup_ev = doc.get("cleanup_evidence")
    if not isinstance(cleanup_ev, dict):
        errors.append(f"{label}: missing required cleanup_evidence dict")
    else:
        for cfield in SANDBOX_CLEANUP_REQUIRED_BOOLS:
            if cleanup_ev.get(cfield) is not True:
                errors.append(f"{label}: cleanup_evidence.{cfield}={cleanup_ev.get(cfield)!r}, want True")

    if doc.get("systemd_hardening_scope") != "candidate-systemd-unit":
        errors.append(
            f"{label}: systemd_hardening_scope={doc.get('systemd_hardening_scope')!r}, want 'candidate-systemd-unit'"
        )
    if doc.get("qualification_stage") != "candidate-systemd-verified":
        errors.append(
            f"{label}: qualification_stage={doc.get('qualification_stage')!r}, want 'candidate-systemd-verified'"
        )
    if doc.get("systemd_sandbox_verified") is not True:
        errors.append(
            f"{label}: systemd_sandbox_verified={doc.get('systemd_sandbox_verified')!r}, want True"
        )

    run_started = _parse_tz_iso(doc.get("started_at"), label, "started_at", errors)
    run_finished = _parse_tz_iso(doc.get("finished_at"), label, "finished_at", errors)
    if run_started and run_finished and run_finished < run_started:
        errors.append(f"{label}: finished_at ({run_finished.isoformat()}) precedes started_at ({run_started.isoformat()})")

    systemd_hardening = doc.get("systemd_hardening")
    if not isinstance(systemd_hardening, dict):
        errors.append(f"{label}: missing required systemd_hardening evidence dict")
        return

    unit_name = str(systemd_hardening.get("unit") or "").strip()
    if not ALLOWED_SANDBOX_UNIT_RE.fullmatch(unit_name):
        errors.append(
            f"{label}: systemd_hardening unit={unit_name!r} outside reserved qualification namespace"
        )
    elif run_id and unit_name != f"ocliv-relay-qual-{run_id}.service":
        errors.append(
            f"{label}: systemd_hardening unit={unit_name!r} != expected 'ocliv-relay-qual-{run_id}.service'"
        )
    # OCL-R19-002: Require exact isolated RuntimeDirectory and ReadWritePaths
    # namespaces, and forbid extra StateDirectory/CacheDirectory/LogsDirectory.
    rt_dirs = str(systemd_hardening.get("RuntimeDirectory") or "").split()
    if not expected_rtdir or rt_dirs != [expected_rtdir]:
        errors.append(
            f"{label}: systemd_hardening RuntimeDirectory={rt_dirs!r}, want exact [{expected_rtdir!r}]"
        )
    expected_rw = f"/var/lib/ocliv-qual-sandbox/{run_id}/state" if run_id else ""
    rw_paths = str(systemd_hardening.get("ReadWritePaths") or "").split()
    if not expected_rw or rw_paths != [expected_rw]:
        errors.append(
            f"{label}: systemd_hardening ReadWritePaths={rw_paths!r}, want exact [{expected_rw!r}]"
        )
    for extra_prop in ("StateDirectory", "CacheDirectory", "LogsDirectory"):
        if str(systemd_hardening.get(extra_prop) or "").strip():
            errors.append(
                f"{label}: systemd_hardening unexpected {extra_prop}={systemd_hardening.get(extra_prop)!r}"
            )
    if systemd_hardening.get("ActiveState") != "active":
        errors.append(f"{label}: systemd_hardening ActiveState={systemd_hardening.get('ActiveState')!r}, want 'active'")
    if systemd_hardening.get("SubState") != "running":
        errors.append(f"{label}: systemd_hardening SubState={systemd_hardening.get('SubState')!r}, want 'running'")

    raw_pid = systemd_hardening.get("MainPID")
    main_pid = 0
    if isinstance(raw_pid, bool) or isinstance(raw_pid, float):
        main_pid = 0
    elif isinstance(raw_pid, int):
        main_pid = raw_pid
    elif isinstance(raw_pid, str) and re.fullmatch(r"[1-9][0-9]*", raw_pid.strip()):
        main_pid = int(raw_pid.strip())
    if main_pid <= 0:
        errors.append(f"{label}: systemd_hardening MainPID={raw_pid!r}, want strict positive integer")

    inv_id = str(systemd_hardening.get("InvocationID") or "").strip().lower()
    if not inv_id or not re.fullmatch(r"[0-9a-f]{32}", inv_id) or inv_id == "0" * 32:
        errors.append(f"{label}: systemd_hardening invalid or missing canonical 32-hex InvocationID={inv_id!r}")

    parsed_obs = _parse_tz_iso(systemd_hardening.get("observed_at"), label, "systemd_hardening.observed_at", errors)
    if parsed_obs and run_started and run_finished:
        if parsed_obs < run_started or parsed_obs > run_finished:
            errors.append(
                f"{label}: systemd_hardening observed_at ({parsed_obs.isoformat()}) outside qualification interval "
                f"[{run_started.isoformat()}, {run_finished.isoformat()}]"
            )

    if systemd_hardening.get("binary_sha256") != expected_binary_sha:
        errors.append(
            f"{label}: systemd_hardening binary_sha256={systemd_hardening.get('binary_sha256')!r} != candidate {expected_binary_sha!r}"
        )
    if systemd_hardening.get("exe_sha256") != expected_binary_sha:
        errors.append(
            f"{label}: systemd_hardening exe_sha256={systemd_hardening.get('exe_sha256')!r} != candidate {expected_binary_sha!r}"
        )

    required_systemd = {
        "User": "ocliv",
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
    for prop, want in required_systemd.items():
        got = str(systemd_hardening.get(prop, "<missing>")).strip()
        if got.lower() != want.lower():
            errors.append(f"{label}: systemd hardening drift: {prop}={got!r}, want {want!r}")
    fams = str(systemd_hardening.get("RestrictAddressFamilies", "")).split()
    allowed_fams = {"AF_UNIX", "AF_INET", "AF_INET6"}
    if not fams or any(f not in allowed_fams for f in fams):
        errors.append(
            f"{label}: systemd hardening drift: RestrictAddressFamilies={fams!r}, want subset of {sorted(allowed_fams)!r}"
        )


def _verify_signed_manifest(manifest_path, signature_path, trust_path, errors):
    """Verify raw manifest bytes against an active repository trust key."""
    try:
        raw = open(manifest_path, "rb").read()
        sig_hex = open(signature_path, encoding="ascii").read().strip()
        manifest = json.loads(raw)
        trust = json.load(open(trust_path, encoding="utf-8"))
        sig = bytes.fromhex(sig_hex)
        if len(sig) != 64:
            raise ValueError("signature must be 64 bytes")
    except (OSError, ValueError, UnicodeError, json.JSONDecodeError) as exc:
        errors.append(f"manifest: cannot load manifest/signature/trust data: {exc}")
        return None
    if not isinstance(manifest, dict) or manifest.get("manifest_version") != 1:
        errors.append("manifest: unsupported or invalid manifest_version")
        return None
    sequence = manifest.get("release_sequence")
    if type(sequence) is int and sequence >= FIRST_STRICT_SBOM_SEQUENCE:
        try:
            manifest = verify_manifest(raw, sig, trust_path)
        except (OSError, ValueError, TypeError) as exc:
            errors.append(f"manifest: {exc}")
            return None
        manifest["_sha256"] = hashlib.sha256(raw).hexdigest()
        return manifest
    key_id = manifest.get("signing_key_id")
    keys = trust.get("keys") if isinstance(trust, dict) else None
    trusted = [k for k in keys or [] if isinstance(k, dict) and k.get("id") == key_id
               and k.get("status") != "revoked"]
    verified = False
    with tempfile.TemporaryDirectory(prefix="ocliv-promotion-verify-") as td:
        msgp, sigp, pubp = (os.path.join(td, n) for n in ("manifest", "sig", "pub.der"))
        open(msgp, "wb").write(raw)
        open(sigp, "wb").write(sig)
        for key in trusted:
            try:
                pubhex = key.get("ed25519", "")
                if not re.fullmatch(r"[0-9a-fA-F]{64}", pubhex):
                    continue
                open(pubp, "wb").write(bytes.fromhex("302a300506032b6570032100" + pubhex))
                proc = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pubp,
                                       "-keyform", "DER", "-rawin", "-in", msgp, "-sigfile", sigp],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                if proc.returncode == 0:
                    verified = True
                    break
            except (OSError, ValueError):
                continue
    if not verified:
        errors.append("manifest: signature does not verify with the active trusted key named by signing_key_id")
        return None
    manifest["_sha256"] = hashlib.sha256(raw).hexdigest()
    return manifest


def inspect_edge_config(path, errors, intended_origin=None, expected_proxy_target=None):
    """Derive supported edge topology and digest from a separately supplied deployed config."""
    try:
        raw = open(path, "rb").read()
        config = raw.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        errors.append(f"edge-config: cannot read deployed edge configuration: {exc}")
        return None, None, []
    active = "\n".join(line.split("#", 1)[0] for line in config.splitlines())
    site_hosts = []
    site_blocks = []
    depth = 0
    offset = 0
    for line in active.splitlines(keepends=True):
        if depth == 0:
            match = re.match(r"^\s*([A-Za-z0-9*.-]+)\s*\{", line)
            if match and match.group(1) not in ("http", "https"):
                host = match.group(1)
                site_hosts.append(host)
                block_depth = 0
                block_started = False
                block = ""
                for char in active[offset + match.start():]:
                    if char == "{":
                        block_depth += 1
                        block_started = True
                    elif char == "}":
                        block_depth -= 1
                    if block_started:
                        block += char
                        if block_depth == 0:
                            break
                site_blocks.append((host, block))
        depth += line.count("{") - line.count("}")
        offset += len(line)
    wildcard_host = re.search(r"(?m)^\s*\*\.t\.[^\s{]+\s*\{", active)
    wildcard_block = ""
    if wildcard_host:
        depth = 0
        started = False
        for char in active[wildcard_host.start():]:
            if char == "{":
                depth += 1
                started = True
            elif char == "}":
                depth -= 1
            if started:
                wildcard_block += char
                if depth == 0:
                    break
    has_dns01 = bool(re.search(r"(?m)^\s*dns\s+[A-Za-z0-9_.-]+(?:\s|$)", wildcard_block))
    selected = [(host, block) for host, block in site_blocks if _dns_name_matches(host, intended_origin)]
    if len(selected) != 1:
        errors.append("edge-config: intended origin must select exactly one explicit top-level Caddy site block")
        return None, hashlib.sha256(raw).hexdigest(), site_hosts
    selected_host, selected_block = selected[0]
    if re.search(r"(?m)^\s*import\s+", selected_block):
        errors.append("edge-config: intended candidate site must not delegate its topology through import")
        return None, hashlib.sha256(raw).hexdigest(), site_hosts
    if not expected_proxy_target or not re.search(r"(?m)^\s*reverse_proxy\s+" + re.escape(expected_proxy_target) + r"(?:\s|$)", selected_block):
        errors.append("edge-config: intended candidate site does not directly reverse_proxy to the expected candidate target")
        return None, hashlib.sha256(raw).hexdigest(), site_hosts
    if wildcard_host and has_dns01:
        return "wildcard", hashlib.sha256(raw).hexdigest(), site_hosts
    global_off = bool(re.search(r"(?s)^\s*\{[^}]*\bauto_https\s+off\b", active))
    explicit_https_address = bool(re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}", selected_host))
    if (not wildcard_host and explicit_https_address and not global_off
        and not re.search(r"(?m)^\s*tls\s+internal\b", selected_block)):
        return "single-host", hashlib.sha256(raw).hexdigest(), site_hosts
    errors.append("edge-config: configuration does not identify a supported wildcard DNS-01 or single-host ACME topology")
    return None, hashlib.sha256(raw).hexdigest(), site_hosts


def _dns_name_matches(pattern, hostname):
    if not isinstance(pattern, str) or not isinstance(hostname, str):
        return False
    if not pattern.startswith("*."):
        return pattern.lower() == hostname.lower()
    suffix = pattern[2:].lower().split(".")
    labels = hostname.lower().split(".")
    return len(labels) == len(suffix) + 1 and labels[1:] == suffix


def _validate_oauth_lifecycle(oauth, errors, label="chatgpt-oauth"):
    ev = oauth.get("evidence")
    lifecycle = ev.get("lifecycle") if isinstance(ev, dict) else None
    if not isinstance(lifecycle, dict):
        errors.append(f"{label}: missing correlated evidence.lifecycle")
        return
    stages = ("authorization", "tools_list", "tools_call", "refresh", "revocation")
    rows = [lifecycle.get(stage) for stage in stages]
    if any(not isinstance(row, dict) for row in rows):
        errors.append(f"{label}: lifecycle must contain authorization, tools_list, tools_call, refresh, and revocation records")
        return
    for stage, row in zip(stages, rows):
        for field in ("client_id", "route_id", "grant_id", "event_id"):
            if not isinstance(row.get(field), str) or not row[field].strip():
                errors.append(f"{label}: lifecycle.{stage}.{field} missing")
    def one_string_value(field):
        values = [row.get(field) for row in rows]
        return all(isinstance(value, str) and value.strip() for value in values) and len(set(values)) == 1
    if not all(one_string_value(field) for field in ("client_id", "route_id", "grant_id")):
        errors.append(f"{label}: lifecycle stages are not correlated to one client, route, and grant")
    event_ids = [row.get("event_id") for row in rows]
    if any(not isinstance(event, str) or not event.strip() for event in event_ids) or len(set(e for e in event_ids if isinstance(e, str))) != len(event_ids):
        errors.append(f"{label}: lifecycle event identifiers must be distinct")
    if lifecycle.get("refresh", {}).get("reconnected") is not True or lifecycle.get("revocation", {}).get("denied_after_revoke") is not True:
        errors.append(f"{label}: refresh/revocation lifecycle outcomes are not evidenced")


def _validate_native_active_stream(receipt, identity, errors):
    if (not isinstance(receipt, dict) or receipt.get("receipt_type") != "agent-revocation-boundary-observation"
        or receipt.get("receipt_version") != 2):
        errors.append("agent-auth: native active-stream observation receipt v2 is required")
        return
    ev = receipt.get("observation")
    if not isinstance(ev, dict):
        errors.append("agent-auth: missing native active-stream observation")
        return
    if (receipt.get("ok") is not True or receipt.get("cleanup_errors") != []
        or receipt.get("fresh_status") != 401
        or type(receipt.get("denied_request_upstream_observations")) is not int
        or receipt["denied_request_upstream_observations"] != 0
        or receipt.get("upstream_authorization_header_seen") is not False):
        errors.append("agent-auth: native receipt lacks verified denial, containment, or cleanup")
    if any(receipt.get(key) != identity.get(key) for key in ("candidate_commit", "binary_sha256", "release_sequence")):
        errors.append("agent-auth: native receipt identity differs from the intended relay artifact")
    for field in ACTIVE_STREAM_EVIDENCE_REQUIRED:
        expected = False if field == "publisher_assistance_required" else True
        if ev.get(field) is not expected:
            errors.append(f"agent-auth: active_stream_revocation.{field} must be {expected}")
    for field in ("route_id", "affected_exchange_id", "unrelated_exchange_id"):
        if not isinstance(ev.get(field), str) or not ev[field].strip():
            errors.append(f"agent-auth: active_stream_revocation.{field} missing")
    for field in ("observed_candidate_commit", "observed_binary_sha256"):
        pattern = r"[0-9a-f]{40}" if field.endswith("commit") else r"[0-9a-f]{64}"
        if not isinstance(ev.get(field), str) or not re.fullmatch(pattern, ev[field]):
            errors.append(f"agent-auth: active_stream_revocation.{field} invalid")
    if ev.get("observed_candidate_commit") != identity.get("candidate_commit") or ev.get("observed_binary_sha256") != identity.get("binary_sha256"):
        errors.append("agent-auth: active-stream observation is not bound to the candidate artifact")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(ev.get("credential_fingerprint", ""))):
        errors.append("agent-auth: active-stream credential fingerprint invalid")
    if ev.get("route_id") != receipt.get("route_id"):
        errors.append("agent-auth: active-stream observation route differs from native receipt")
    if ev.get("held_stream_status") != 200 or ev.get("unrelated_response_status") != 200 or ev.get("finished_marker") is not False:
        errors.append("agent-auth: held-stream termination or unaffected-stream response evidence is invalid")
    if not is_nonnegative_int(ev.get("post_start_partial_bytes")):
        errors.append("agent-auth: active-stream post_start_partial_bytes must be a nonnegative integer")
    if ev.get("affected_exchange_id") == ev.get("unrelated_exchange_id"):
        errors.append("agent-auth: active and unaffected stream identities must differ")
    recorded = {field: _parse_tz_iso(ev.get(field), "agent-auth", field, errors)
                for field in ("revocation_started_at", "revocation_mutation_timestamp",
                              "revocation_acknowledged_at", "affected_stream_terminated_at", "upstream_released_at")}
    start_wall, mutation_wall, ack_wall = (recorded[k] for k in (
        "revocation_started_at", "revocation_mutation_timestamp", "revocation_acknowledged_at"))
    if start_wall and mutation_wall and ack_wall and not start_wall <= mutation_wall <= ack_wall:
        errors.append("agent-auth: recorded revocation mutation is outside the management operation")
    started, acknowledged, terminated, released = (ev.get(f) for f in (
        "revocation_started_monotonic_ns", "revocation_acknowledged_monotonic_ns",
        "terminated_monotonic_ns", "upstream_released_monotonic_ns"))
    # The database mutation timestamp is distinct from the transaction's
    # commit instant. Acknowledgement only gives an upper bound; termination
    # may occur during the operation or asynchronously after acknowledgement.
    if not all(type(t) is int and t > 0 for t in (started, acknowledged, terminated, released)):
        errors.append("agent-auth: missing monotonic revocation timeline")
    elif not (started <= acknowledged < released and started <= terminated < released
              and terminated - started <= 5_000_000_000):
        errors.append("agent-auth: stream termination outside the bounded revocation window")
    if (ev.get("terminal_outcome") != "truncated" or ev.get("http_response_completed") is not False
        or ev.get("client_observed_error") not in ("IncompleteRead", "ConnectionResetError")):
        errors.append("agent-auth: active revoked stream must terminate abnormally before HTTP completion")


def _validate_active_stream_evidence(agent_auth, errors, observation_receipt=None, observation_sha256=None):
    _validate_native_active_stream(observation_receipt, agent_auth, errors)
    ev = agent_auth.get("active_stream_revocation")
    native = observation_receipt.get("observation") if isinstance(observation_receipt, dict) else None
    if not isinstance(ev, dict) or not isinstance(native, dict):
        errors.append("agent-auth: missing active-stream native receipt link")
    elif (not isinstance(observation_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", observation_sha256)
          or ev.get("source_receipt_sha256") != observation_sha256
          or {k: v for k, v in ev.items() if k != "source_receipt_sha256"} != native):
        errors.append("agent-auth: embedded evidence or digest differs from the directly supplied native receipt")


def _validate_agent_acceptance(agent_auth, errors, observation_receipt, observation_sha256):
    if agent_auth.get("receipt_type") != "agent-acceptance-e2e" or agent_auth.get("receipt_version") != 2:
        errors.append(f"agent-auth: invalid receipt_type/version ({agent_auth.get('receipt_type')!r}, {agent_auth.get('receipt_version')!r})")
    for field in AGENT_ACCEPTANCE_REQUIRED_BOOLS:
        if agent_auth.get(field) is not True:
            errors.append(f"agent-auth: {field} must be true (got {agent_auth.get(field)!r})")
    _validate_active_stream_evidence(agent_auth, errors, observation_receipt, observation_sha256)


def _validate_tls_evidence(tls, edge_mode, config_sha, config_hosts, expected_origin, errors):
    ev = tls.get("evidence")
    if not isinstance(ev, dict):
        errors.append("offlan-tls: missing structured evidence")
        return
    if ev.get("edge_config_sha256") != config_sha:
        errors.append("offlan-tls: evidence is not bound to the supplied deployed edge configuration")
    origin = ev.get("origin_host")
    tested_from = ev.get("tested_from")
    peer = ev.get("tls_peer")
    source_ip = ev.get("source_public_ip")
    lan_egress_ip = ev.get("deployment_lan_egress_ip")
    try:
        source = ipaddress.ip_address(source_ip)
        lan_egress = ipaddress.ip_address(lan_egress_ip)
        source_is_public = source.is_global and lan_egress.is_global and source != lan_egress
    except (ValueError, TypeError):
        source_is_public = False
    if not isinstance(origin, str) or not re.fullmatch(r"[A-Za-z0-9.-]+", origin) or not isinstance(tested_from, str) or not tested_from.strip() or not source_is_public:
        errors.append("offlan-tls: require a public test source distinct from the deployment LAN egress")
    if origin != expected_origin:
        errors.append("offlan-tls: receipt origin does not match the independently supplied intended candidate origin")
    if not isinstance(config_hosts, list) or not any(_dns_name_matches(host, origin) for host in config_hosts):
        errors.append("offlan-tls: canonical origin does not match a hostname in the separately supplied deployed edge config")
    if (not isinstance(peer, dict) or type(peer.get("verify_result")) is not int
        or peer["verify_result"] != 0 or peer.get("insecure_skip_verify") is not False):
        errors.append("offlan-tls: peer evidence must show system trust and verified TLS")
    else:
        sans = peer.get("subject_alt_names")
        if not isinstance(sans, list) or not origin or not any(_dns_name_matches(s, origin) for s in sans):
            errors.append("offlan-tls: certificate SANs do not match the canonical origin")
    route = ev.get("route")
    route_id = route.get("route_id") if isinstance(route, dict) else None
    exact_path = f"/r/{route_id}/mcp" if isinstance(route_id, str) and route_id else None
    if (not isinstance(route, dict) or not exact_path or route.get("exact_path_preserved") is not True
        or route.get("authorized_status") != 200 or route.get("unauthorized_status") != 401
        or route.get("path") != exact_path or route.get("authorized_initialize_validated") is not True):
        errors.append("offlan-tls: require validated MCP initialize and an unauthenticated denial on the exact route")
    if edge_mode == "wildcard":
        lease = ev.get("wildcard_lease")
        lease_peer = lease.get("tls_peer") if isinstance(lease, dict) else None
        host = lease.get("hostname") if isinstance(lease, dict) else None
        sans = lease_peer.get("subject_alt_names", []) if isinstance(lease_peer, dict) else []
        if (not isinstance(host, str) or not host or not isinstance(lease_peer, dict)
            or lease_peer.get("verify_result") != 0
            or type(lease_peer.get("verify_result")) is not int
            or lease_peer.get("insecure_skip_verify") is not False
            or not any(isinstance(s, str) and s.startswith("*.") and _dns_name_matches(s, host) for s in sans)):
            errors.append("offlan-tls: wildcard mode lacks separately verified off-LAN wildcard lease TLS evidence")
    elif edge_mode == "single-host" and ev.get("canonical_path_mcp_endpoint") != exact_path:
        errors.append("offlan-tls: single-host mode lacks canonical path-routed MCP endpoint evidence")


def verify_receipts(qual, mig, soak, tls, oauth, sandbox=None, agent_auth=None,
                    manifest=None, expected_edge_mode=None, edge_config_sha=None, edge_config_hosts=None,
                    active_stream_observation=None, active_stream_observation_sha256=None, expected_edge_origin=None):
    errors = []

    # Normalize qual_binary_sha256 -> binary_sha256 on qualification receipt.
    q_norm = dict(qual)
    if not q_norm.get("binary_sha256") and q_norm.get("qual_binary_sha256"):
        q_norm["binary_sha256"] = q_norm["qual_binary_sha256"]

    # 1. Strict functional qualification gate
    for field in ("candidate_commit", "binary_sha256", "manifest_sha256", "sbom_actual_sha256"):
        val = q_norm.get(field)
        if not isinstance(val, str) or not re.fullmatch(r"[0-9a-f]{40}" if field == "candidate_commit" else r"[0-9a-f]{64}", val):
            errors.append(f"qual: invalid {field} format")
    if not isinstance(q_norm.get("release_sequence"), int) or isinstance(q_norm.get("release_sequence"), bool) or q_norm["release_sequence"] <= 0:
        errors.append("qual: release_sequence must be a positive integer")
    if not isinstance(q_norm.get("signing_key_id"), str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", q_norm.get("signing_key_id", "")):
        errors.append("qual: invalid signing_key_id format")
    if q_norm.get("mode") != "strict-production":
        errors.append(f"qual: mode={q_norm.get('mode')!r}, want 'strict-production'")
    if q_norm.get("ok") is not True:
        errors.append(f"qual: ok={q_norm.get('ok')!r}")
    pc, sc, fc = (q_norm.get(k) for k in ("pass_count", "skip_count", "fail_count"))
    passed, skipped, failed = q_norm.get("passed"), q_norm.get("skipped"), q_norm.get("failed")
    if (any(not isinstance(v, int) or isinstance(v, bool) or v < 0 for v in (pc, sc, fc))
        or not all(isinstance(xs, list) and all(isinstance(x, str) and x for x in xs) for xs in (passed, skipped, failed))):
        errors.append("qual: missing or invalid pass/skip/fail inventory totals")
    elif (pc != len(passed) or sc != len(skipped) or fc != len(failed)
          or len(set(passed + skipped + failed)) != len(passed + skipped + failed)):
        errors.append("qual: empty or inconsistent test inventory")
    if sc != 0 or fc != 0:
        errors.append(f"qual: skip={q_norm.get('skip_count')} fail={q_norm.get('fail_count')}")
    elif isinstance(passed, list):
        expected_tests = set(REQUIRED_FUNCTIONAL_TESTS)
        expected_tests.update("G2: traversal refused " + p[:20] for p in ("/../etc/passwd", "../etc/passwd", "ocliv%2fetc%2fpasswd"))
        schema_num = q_norm.get("schema_version")
        if isinstance(schema_num, int) and not isinstance(schema_num, bool):
            expected_tests.add(f"A: schema matches binary V{schema_num}")
        if manifest is not None and isinstance(manifest.get("artifacts"), dict):
            expected_tests.update(f"G4: artifact {name} SHA256" for name in manifest["artifacts"])
        missing_tests = sorted(expected_tests - set(passed))
        if missing_tests:
            errors.append(f"qual: missing named expected functional tests: {missing_tests!r}")
    if q_norm.get("ephemeral_state_retained") is not False:
        errors.append("qual: ephemeral_state_retained must be false")
    if q_norm.get("scratch_cleanup_ok") is not True:
        errors.append("qual: scratch_cleanup_ok must be true")
    if not q_norm.get("sbom_actual_sha256") or q_norm.get("sbom_actual_sha256") != q_norm.get("sbom_declared_sha256"):
        errors.append("qual: SBOM actual/declared SHA-256 missing or mismatched")
    if q_norm.get("sbom_generator") != "cyclonedx-gomod":
        errors.append(f"qual: sbom_generator={q_norm.get('sbom_generator')!r}, want 'cyclonedx-gomod'")
    if q_norm.get("signed_artifact_sha256") != q_norm.get("binary_sha256"):
        errors.append("qual: signed_artifact_sha256 != binary_sha256")

    # Functional qualification run interval must be valid.
    q_start = _parse_tz_iso(q_norm.get("started_at"), "qual", "started_at", errors)
    q_finish = _parse_tz_iso(q_norm.get("finished_at"), "qual", "finished_at", errors)
    if q_start and q_finish and q_finish < q_start:
        errors.append(f"qual: finished_at ({q_finish.isoformat()}) precedes started_at ({q_start.isoformat()})")

    if manifest is not None:
        artifacts = manifest.get("artifacts", {})
        artifact_names = [n for n, a in artifacts.items() if isinstance(a, dict) and a.get("sha256") == q_norm.get("binary_sha256")] if isinstance(artifacts, dict) else []
        sbom_doc = manifest.get("sbom")
        sbom = sbom_doc.get("sha256") if isinstance(sbom_doc, dict) else None
        if (not re.fullmatch(r"[0-9a-f]{40}", str(manifest.get("commit", "")))
            or manifest.get("dirty") is not False or manifest.get("non_production") is not False
            or manifest.get("commit") != q_norm.get("candidate_commit") or manifest.get("release_sequence") != q_norm.get("release_sequence")
            or manifest.get("signing_key_id") != q_norm.get("signing_key_id") or manifest.get("_sha256") != q_norm.get("manifest_sha256")
            or not artifact_names or q_norm.get("signed_artifact_name") not in artifact_names
            or sbom != q_norm.get("sbom_actual_sha256")):
            errors.append("manifest: signed release identity/artifact/SBOM does not match receipts")
        schema = manifest.get("schema_version")
        if not isinstance(schema, int) or isinstance(schema, bool) or schema <= 0:
            errors.append("manifest: invalid schema_version release contract")
        elif q_norm.get("schema_version") != schema or mig.get("expected_schema") != schema:
            errors.append("migration: expected schema does not match signed release contract")

    # 2. Candidate systemd sandbox verification (mandatory separate v2 receipt
    #    for V25 promotion; legacy combined-receipt fallback removed, OCL-R18-004).
    if sandbox is None:
        errors.append("sandbox: V25 promotion requires a separate candidate-systemd-sandbox v2 receipt (--sandbox)")
    else:
        if q_norm.get("qualification_stage") not in ("isolated-functional", "candidate-systemd-verified"):
            errors.append(
                f"qual: qualification_stage={q_norm.get('qualification_stage')!r}, want 'isolated-functional' or 'candidate-systemd-verified'"
            )
        _verify_systemd_sandbox_doc(sandbox, q_norm.get("binary_sha256"), "sandbox", errors)

    # Canonical 6-field release identity must be present and non-empty in qual and IDENTICAL across all receipts.
    canonical = {}
    for field in RELEASE_IDENTITY_FIELDS:
        val = q_norm.get(field)
        if val in (None, "", 0) or isinstance(val, bool):
            errors.append(f"qual: missing or invalid canonical identity field {field!r}")
        canonical[field] = val

    peer_docs = [("migration", mig), ("soak", soak), ("offlan-tls", tls), ("chatgpt-oauth", oauth)]
    if sandbox is not None:
        peer_docs.insert(0, ("sandbox", sandbox))
    if agent_auth is not None:
        peer_docs.append(("agent-auth", agent_auth))
    for label, doc in peer_docs:
        for field in RELEASE_IDENTITY_FIELDS:
            got = doc.get(field)
            if got in (None, "", 0) or isinstance(got, bool):
                errors.append(f"{label}: missing required release identity field {field!r}")
            elif got != canonical[field]:
                errors.append(f"{label}: {field}={got!r} != qual {canonical[field]!r}")

    # 3. Production migration rehearsal gate
    if mig.get("production_gate") is not True:
        errors.append(f"migration: production_gate={mig.get('production_gate')!r}, want True")
    if not mig.get("source_db_realpath"):
        errors.append("migration: missing source_db_realpath")
    if mig.get("ok") is not True or mig.get("fail_count") != 0:
        errors.append(f"migration: ok={mig.get('ok')} fail_count={mig.get('fail_count')}")
    if mig.get("scratch_cleanup_ok") is not True or mig.get("scratch_retained") is not False:
        errors.append("migration: scratch cleanup not verified")
    # OCL-R30-007: the extended authority-reset contract (agent credential
    # inventory + lifecycle transformation) is REQUIRED for V28+ candidates.
    # A version-1 receipt never evaluated agent credential state, so it must
    # not pass promotion evidence for a V28 candidate.
    try:
        expected_schema_mig = int(mig.get("expected_schema") or 0)
    except (TypeError, ValueError):
        expected_schema_mig = 0
    if expected_schema_mig >= 28:
        rcv = mig.get("reset_contract_version") or 0
        if not isinstance(rcv, int) or rcv < 2:
            errors.append(
                f"migration: reset_contract_version={rcv!r}, want >= 2 for schema-V28+ candidate "
                "(V28 machine-identity reset invariants were never evaluated)"
            )

    # 4. 24-hour release-gate soak
    if soak.get("ok") is not True or soak.get("release_gate") is not True:
        errors.append(f"soak: ok={soak.get('ok')} release_gate={soak.get('release_gate')}")
    duration = soak.get("duration_sec")
    if not is_nonnegative_int(duration) or duration < 86400:
        errors.append(f"soak: duration_sec={soak.get('duration_sec')} < 86400")
        duration = 0
    ss = _parse_tz_iso(soak.get("started_at"), "soak", "started_at", errors)
    sf = _parse_tz_iso(soak.get("finished_at"), "soak", "finished_at", errors)
    if ss and sf and (sf <= ss or (sf-ss).total_seconds() < 86400 or abs((sf-ss).total_seconds()-duration) > 60):
        errors.append("soak: timestamps do not substantiate the reported 24-hour observation interval")
    runtime_id = soak.get("runtime_identity")
    if (not isinstance(runtime_id, dict) or runtime_id.get("candidate_commit") != q_norm.get("candidate_commit")
        or runtime_id.get("binary_sha256") != q_norm.get("binary_sha256")
        or runtime_id.get("exe_sha256") != q_norm.get("binary_sha256")
        or not is_nonnegative_int(runtime_id.get("pid")) or runtime_id["pid"] == 0
        or not is_nonnegative_int(runtime_id.get("process_start_ticks")) or runtime_id["process_start_ticks"] == 0):
        errors.append("soak: runtime identity is missing or not bound to the candidate")
    samples = soak.get("samples")
    interval = soak.get("sample_interval_sec")
    warmup, drain = soak.get("warmup_sec"), soak.get("drain_sec")
    if not is_nonnegative_int(warmup) or not is_nonnegative_int(drain) or warmup < 300 or drain < 720:
        errors.append("soak: warmup or drain below release policy minimum")
        warmup = 300
    if (not isinstance(samples, list) or not is_nonnegative_int(interval)
        or not 1 <= interval <= 60):
        errors.append("soak: sample inventory below release policy cadence")
    else:
        # Allow request-processing overhead and isolated delayed probes while
        # requiring the observed run to sustain at least 90% of its cadence.
        minimum_samples = max(2, (duration * 9) // (10 * interval) - 1)
        if len(samples) < minimum_samples:
            errors.append("soak: too few samples to sustain release policy cadence")
        times = [sample.get("t") if isinstance(sample, dict) else None for sample in samples]
        if not times or any(not is_nonnegative_int(t) for t in times):
            errors.append("soak: sample timestamps must be nonnegative integer offsets")
        else:
            if (len(times) < 2 or times[0] > interval or not duration - 2 * interval <= times[-1] <= duration
                or any(b <= a for a, b in zip(times, times[1:]))):
                errors.append("soak: sample inventory does not cover the full interval in order")
            elif max(b-a for a, b in zip(times, times[1:])) > 2 * interval:
                errors.append("soak: sample continuity gap exceeds twice the configured interval")
            stats_fields = ("fds", "rss_kb", "wal_bytes", "pending_pairings", "active_sessions")
            if any(not all(is_nonnegative_int(sample.get(k)) for k in stats_fields)
                   or sample.get("process_ready") is not True for sample in samples):
                errors.append("soak: missing process readiness or resource observations")
            else:
                used = [sample for sample in samples if sample["t"] >= warmup]
                if not used:
                    errors.append("soak: no post-warmup resource observations")
                else:
                    fd_baseline = statistics.median(s["fds"] for s in used[:3])
                    rss_baseline = statistics.median(s["rss_kb"] for s in used[:3])
                    first_hour = [s for s in used if s["t"] <= used[0]["t"] + 3600]
                    last_hour = [s for s in used if s["t"] >= used[-1]["t"] - 3600]
                    fd_slope = 0
                    if any(s["t"] != used[0]["t"] for s in used):
                        fd_slope = 3600 * statistics.linear_regression(
                            [s["t"] for s in used], [s["fds"] for s in used]
                        ).slope
                    if (max(s["fds"] for s in used) > fd_baseline + 24
                        or max(s["rss_kb"] for s in used) > rss_baseline * 2 + 32768
                        or max(s["wal_bytes"] for s in samples) > 32 * 1024 * 1024
                        or max(s["pending_pairings"] for s in samples) > (600 + interval - 1) // interval + 10
                        or samples[-1]["active_sessions"] != 2
                        or fd_slope > 0.5
                        or statistics.median(s["fds"] for s in last_hour) > statistics.median(s["fds"] for s in first_hour) + 8
                        or statistics.median(s["rss_kb"] for s in last_hour) > statistics.median(s["rss_kb"] for s in first_hour) * 1.5 + 32768):
                        errors.append("soak: resource observations exceed release bounds")
            if not isinstance(runtime_id, dict) or any(
                any(sample.get(k) != runtime_id.get(k) for k in ("pid", "process_start_ticks", "exe_sha256"))
                for sample in samples
            ):
                errors.append("soak: sampled relay runtime identity is discontinuous")
    if soak.get("scratch_cleanup_ok") is not True or soak.get("scratch_retained") is not False:
        errors.append("soak: scratch cleanup not verified")
    soak_counts = soak.get("counts")
    if (not isinstance(soak_counts, dict)
        or soak_counts.get("recovery_required_at_end") is not False
        or soak_counts.get("disconnect_failed_as_expected") is not True
        or any(not is_nonnegative_int(soak_counts.get(k)) or soak_counts[k] < 1
               for k in ("dataplane_ok_200", "route_expected_401", "reconnects_completed"))
        or any(not is_nonnegative_int(soak_counts.get(k)) or soak_counts[k] != 0
               for k in ("dataplane_unexpected_fail", "route_unexpected_fail", "pair_unexpected_fail"))
        or soak.get("failures") != []
        or not isinstance(soak.get("stats"), dict)
        or not is_nonnegative_int(soak["stats"].get("live_pending_end"))
        or soak["stats"]["live_pending_end"] != 0):
        errors.append("soak: workload, disconnect/reconnect, or final pairing drain evidence failed")

    # 5. Off-LAN trusted TLS (versioned schema + operational assertions)
    if tls.get("receipt_type") != "offlan-trusted-tls" or tls.get("receipt_version") != 2:
        errors.append(f"offlan-tls: invalid receipt_type/version ({tls.get('receipt_type')!r}, {tls.get('receipt_version')!r})")
    for b in OFFLAN_TLS_REQUIRED_BOOLS:
        if tls.get(b) is not True:
            errors.append(f"offlan-tls: {b} must be true (got {tls.get(b)!r})")
    if expected_edge_mode not in EDGE_MODES:
        errors.append("offlan-tls: deployed edge config must resolve to wildcard or single-host")
    elif tls.get("edge_mode") != expected_edge_mode:
        errors.append(f"offlan-tls: edge_mode={tls.get('edge_mode')!r} does not match expected deployed mode {expected_edge_mode!r}")
    if tls.get("edge_mode") == "wildcard" and tls.get("wildcard_lease_verified") is not True:
        errors.append("offlan-tls: wildcard mode requires wildcard_lease_verified")
    if tls.get("edge_mode") == "single-host" and tls.get("canonical_path_mcp_verified") is not True:
        errors.append("offlan-tls: single-host mode requires canonical_path_mcp_verified")
    _validate_tls_evidence(tls, expected_edge_mode, edge_config_sha, edge_config_hosts, expected_edge_origin, errors)

    # 6. Official ChatGPT OAuth (versioned schema + operational assertions)
    if oauth.get("receipt_type") != "chatgpt-oauth-e2e" or oauth.get("receipt_version") != 2:
        errors.append(f"chatgpt-oauth: invalid receipt_type/version ({oauth.get('receipt_type')!r}, {oauth.get('receipt_version')!r})")
    for b in CHATGPT_OAUTH_REQUIRED_BOOLS:
        if oauth.get(b) is not True:
            errors.append(f"chatgpt-oauth: {b} must be true (got {oauth.get(b)!r})")
    _validate_oauth_lifecycle(oauth, errors)

    # 7. External agent acceptance (OCL-V28-EXT). Enforced when provided;
    #    main() fails closed unless --agent-auth is supplied.
    if agent_auth is not None:
        _validate_agent_acceptance(agent_auth, errors, active_stream_observation, active_stream_observation_sha256)

    return errors, canonical


def run_self_test():
    probe = {"artifact_verified": "PASS"}
    assert purpose_verdict("artifact", probe) == "PASS"
    assert purpose_verdict("publication", probe) == "BLOCKED"
    assert purpose_verdict("promotion", probe) == "BLOCKED"
    assert purpose_verdict("operational", probe) == "BLOCKED"
    candidate = dict(probe, deployed_topology_identified="PASS", candidate_qualified="PASS",
                     deployment_operationally_accepted="BLOCKED")
    assert purpose_verdict("promotion", candidate) == "PASS"
    assert purpose_verdict("operational", candidate) == "BLOCKED"
    assert purpose_verdict("operational", dict(candidate, deployment_operationally_accepted="PASS")) == "PASS"
    with tempfile.TemporaryDirectory(prefix="ocliv-manifest-test-") as td:
        keyp, pubp, manifestp, sigraw, sighexp, trustp = (os.path.join(td, n) for n in ("private.pem", "public.der", "manifest.json", "manifest.sig.raw", "manifest.sig", "trust.json"))
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", keyp], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "pkey", "-in", keyp, "-pubout", "-outform", "DER", "-out", pubp], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        pubhex = open(pubp, "rb").read()[-32:].hex()
        manifest_raw = b'{"manifest_version":1,"signing_key_id":"selftest-key"}\n'
        open(manifestp, "wb").write(manifest_raw)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", keyp, "-rawin", "-in", manifestp, "-out", sigraw], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        open(sighexp, "w").write(open(sigraw, "rb").read().hex())
        json.dump({"keys":[{"id":"selftest-key","ed25519":pubhex,"status":"active"}]}, open(trustp, "w"))
        sig_errors = []
        assert _verify_signed_manifest(manifestp, sighexp, trustp, sig_errors) is not None and not sig_errors, "trusted Ed25519 manifest should verify"
        open(manifestp, "ab").write(b" ")
        sig_errors = []
        assert _verify_signed_manifest(manifestp, sighexp, trustp, sig_errors) is None and sig_errors, "tampered manifest must fail signature verification"

    with tempfile.TemporaryDirectory(prefix="ocliv-edge-config-test-") as td:
        caddy = os.path.join(td, "Caddyfile")
        open(caddy, "w").write("relay.example.test {\n reverse_proxy 127.0.0.1:8080\n}\n*.t.example.test {\n tls {\n dns cloudflare {env.TOKEN}\n }\n reverse_proxy 127.0.0.1:8080\n}\n")
        edge_errors = []
        parsed = inspect_edge_config(caddy, edge_errors, "relay.example.test", "127.0.0.1:8080")
        assert parsed[0] == "wildcard" and not edge_errors and "*.t.example.test" in parsed[2], "wildcard DNS-01 config should be identified"
        pi_shape = ("relay.example.com {\n reverse_proxy 127.0.0.1:8080\n}\n"
                    "staging.example.com {\n reverse_proxy 127.0.0.1:28081\n}\n"
                    "candidate.example.com {\n reverse_proxy 127.0.0.1:28080\n}\n")
        open(caddy, "w").write(pi_shape)
        edge_errors = []
        parsed = inspect_edge_config(caddy, edge_errors, "candidate.example.com", "127.0.0.1:28080")
        assert parsed[0] == "single-host" and not edge_errors and parsed[2] == ["relay.example.com", "staging.example.com", "candidate.example.com"], "Caddy automatic HTTPS candidate site should be identified"
        open(caddy, "w").write("candidate.example.com {\n import candidate-site\n}\n")
        edge_errors = []
        assert inspect_edge_config(caddy, edge_errors, "candidate.example.com", "127.0.0.1:28080")[0] is None and edge_errors, "imported candidate site must not be accepted"
        open(caddy, "w").write("{\n auto_https off\n}\ncandidate.example.com {\n reverse_proxy 127.0.0.1:28080\n}\n")
        edge_errors = []
        assert inspect_edge_config(caddy, edge_errors, "candidate.example.com", "127.0.0.1:28080")[0] is None and edge_errors, "automatic HTTPS disabled globally must not be accepted"
        open(caddy, "w").write("relay.example.test { reverse_proxy 127.0.0.1:8080 }\n")
        edge_errors = []
        assert inspect_edge_config(caddy, edge_errors, "relay.example.test", "127.0.0.1:8080")[0] is None and edge_errors, "unqualified topology must be rejected"

    ident = {
        "candidate_commit": "ab" * 20,
        "binary_sha256": "11" * 32,
        "manifest_sha256": "22" * 32,
        "release_sequence": 1011,
        "signing_key_id": "prod-key-2026-v1",
        "sbom_actual_sha256": "33" * 32,
    }
    canonical_systemd = {
        "unit": "ocliv-relay-qual-ab12cd34ef56.service",
        "ActiveState": "active",
        "SubState": "running",
        "MainPID": "4242",
        "InvocationID": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
        "observed_at": "2026-11-26T18:00:00+00:00",
        "binary_sha256": "11" * 32,
        "exe_sha256": "11" * 32,
        "User": "ocliv",
        "RuntimeDirectory": "ocliv-qual-ab12cd34ef56",
        "ReadWritePaths": "/var/lib/ocliv-qual-sandbox/ab12cd34ef56/state",
        "StateDirectory": "",
        "CacheDirectory": "",
        "LogsDirectory": "",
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
        "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
    }
    # Separate isolated-functional qual receipt + separate candidate-systemd-sandbox receipt (OCL-R11-017).
    qual_func = dict(ident, mode="strict-production", ok=True, skip_count=0, fail_count=0,
                     started_at="2026-11-26T17:50:00+00:00",
                     finished_at="2026-11-26T17:54:00+00:00",
                     qualification_stage="isolated-functional",
                     systemd_sandbox_verified=False,
                     systemd_hardening_scope="isolated-child-process",
                     ephemeral_state_retained=False, scratch_cleanup_ok=True,
                     sbom_declared_sha256="33" * 32, sbom_generator="cyclonedx-gomod",
                     signed_artifact_sha256="11" * 32)
    prod_snap = {
        "relay": {"LoadState": "loaded", "ActiveState": "active", "MainPID": "101", "InvocationID": "f" * 32},
        "relay_exe_sha256": "aa" * 32,
        "relay_env_sha256": "bb" * 32,
        "relay_unit_sha256": "cc" * 32,
        "caddy": {"LoadState": "loaded", "ActiveState": "active", "MainPID": "102", "InvocationID": "e" * 32},
        "runtime_dir": {"dev": 25, "ino": 1001, "mode": "0o40750"},
        "edge_socket": {"dev": 25, "ino": 1002, "mode": "0o140660"},
    }
    valid_edge_ev = {
        "expected_identity": {"relay_uid": 999, "relay_gid": 999, "authorized_peer_uid": 999},
        "socket": {
            "path": "/run/ocliv-qual-ab12cd34ef56/edge.sock",
            "uid": 999,
            "gid": 999,
            "mode": "0660",
            "type": "socket",
        },
        "authorized_probe": {"effective_uid": 999, "effective_gid": 999, "supplementary_groups": [999], "exit_code": 0, "http_status": 401, "detail": "http_ok(HTTP/1.1 401 Unauthorized)"},
        "unauthorized_probe": {"effective_uid": 0, "effective_gid": 0, "supplementary_groups": [0], "exit_code": 0, "http_status": 403, "detail": "http_ok(HTTP/1.1 403 Forbidden)"},
    }
    sandbox = dict(ident,
                   receipt_type="candidate-systemd-sandbox",
                   receipt_version=2,
                   run_id="ab12cd34ef56",
                   architecture="arm64",
                   started_at="2026-11-26T17:55:00+00:00",
                   finished_at="2026-11-26T18:05:00+00:00",
                   ok=True,
                   qualification_stage="candidate-systemd-verified",
                   systemd_sandbox_verified=True,
                   systemd_hardening_scope="candidate-systemd-unit",
                   edge_socket="/run/ocliv-qual-ab12cd34ef56/edge.sock",
                   edge_evidence=valid_edge_ev,
                   production_runtime_evidence={
                       "before": prod_snap,
                       "after": dict(prod_snap),
                       "disposition": "production_present_and_unchanged",
                   },
                   cleanup_evidence={c: True for c in SANDBOX_CLEANUP_REQUIRED_BOOLS},
                   scratch_cleanup_ok=True,
                   scratch_retained=False,
                   systemd_hardening=canonical_systemd,
                   **{b: True for b in SANDBOX_UNIX_EDGE_REQUIRED_BOOLS})
    mig = dict(ident, production_gate=True, source_db_realpath="/var/lib/ocliv/ocliv.db",
               ok=True, fail_count=0, scratch_cleanup_ok=True, scratch_retained=False,
               reset_contract_version=2)
    soak = dict(ident, release_gate=True, ok=True, duration_sec=86400,
                scratch_cleanup_ok=True, scratch_retained=False,
                counts={"recovery_required_at_end": False})
    tls = dict(ident, receipt_type="offlan-trusted-tls", receipt_version=2,
               **{b: True for b in OFFLAN_TLS_REQUIRED_BOOLS})
    oauth = dict(ident, receipt_type="chatgpt-oauth-e2e", receipt_version=2,
                 **{b: True for b in CHATGPT_OAUTH_REQUIRED_BOOLS})

    functional_passes = list(REQUIRED_FUNCTIONAL_TESTS)
    functional_passes.extend("G2: traversal refused " + p[:20] for p in ("/../etc/passwd", "../etc/passwd", "ocliv%2fetc%2fpasswd"))
    functional_passes.extend(("A: schema matches binary V28", "G4: artifact ocliv-linux-arm64 SHA256"))
    qual_func.update(pass_count=len(functional_passes), passed=functional_passes, skipped=[], failed=[])
    qual_func.update(signed_artifact_name="ocliv-linux-arm64", schema_version=28)
    mig["expected_schema"] = 28
    sampled_runtime = dict(pid=4242, process_start_ticks=186700, exe_sha256=ident["binary_sha256"])
    soak.update(started_at="2026-11-25T18:00:00+00:00", finished_at="2026-11-26T18:00:00+00:00",
                runtime_identity=dict(sampled_runtime, candidate_commit=ident["candidate_commit"],
                                      binary_sha256=ident["binary_sha256"]),
                warmup_sec=300, drain_sec=720, failures=[], stats={"live_pending_end": 0},
                sample_interval_sec=60, samples=[dict(sampled_runtime, t=i, fds=12, rss_kb=20000,
                    wal_bytes=4096, pending_pairings=0, active_sessions=2, process_ready=True)
                    for i in range(0, 86401, 60)])
    soak["counts"].update(disconnect_failed_as_expected=True, dataplane_ok_200=100,
                          route_expected_401=100, reconnects_completed=1, dataplane_unexpected_fail=0,
                          route_unexpected_fail=0, pair_unexpected_fail=0)
    tls.update(edge_mode="wildcard", exact_route_access_verified=True, wildcard_lease_verified=True,
               evidence={"edge_config_sha256":"44"*32, "origin_host":"relay.example.test", "tested_from":"off-lan-host", "source_public_ip":"8.8.8.8", "deployment_lan_egress_ip":"1.1.1.1",
                         "tls_peer":{"verify_result":0,"insecure_skip_verify":False,"subject_alt_names":["relay.example.test"]},
                         "route":{"route_id":"route-1","path":"/r/route-1/mcp","exact_path_preserved":True,"authorized_status":200,"unauthorized_status":401,"authorized_initialize_validated":True},
                         "wildcard_lease":{"hostname":"test.t.example.test",
                           "tls_peer":{"verify_result":0,"insecure_skip_verify":False,"subject_alt_names":["*.t.example.test"]}}})
    oauth.update(evidence={"lifecycle": {stage:{"client_id":"client-1","route_id":"route-1","grant_id":"grant-1","event_id":stage}
                           for stage in ("authorization","tools_list","tools_call","refresh","revocation")}})
    oauth["evidence"]["lifecycle"]["refresh"]["reconnected"] = True
    oauth["evidence"]["lifecycle"]["revocation"]["denied_after_revoke"] = True
    errs, _ = verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=sandbox, expected_edge_mode="wildcard", edge_config_sha="44"*32, edge_config_hosts=["relay.example.test", "*.t.example.test"], expected_edge_origin="relay.example.test")
    assert not errs, f"valid 6-receipt tuple (separate functional + sandbox) should pass, got: {errs}"
    for changes in (
        {"sample_interval_sec": 3600},
        {"samples": soak["samples"][::2]},
        {"samples": [dict(soak["samples"][0], process_start_ticks=12), *soak["samples"][1:]]},
        {"samples": [*soak["samples"][:-1], dict(soak["samples"][-1], fds=300)]},
        {"samples": [*soak["samples"][:-1], dict(soak["samples"][-1], process_ready=False)]},
        {"counts": dict(soak["counts"], dataplane_ok_200=0)},
        {"counts": dict(soak["counts"], route_expected_401=0)},
        {"counts": dict(soak["counts"], reconnects_completed=0)},
        {"failures": ["unexpected error"]},
    ):
        rejected, _ = verify_receipts(qual_func, mig, dict(soak, **changes), tls, oauth, sandbox=sandbox)
        assert any(error.startswith("soak:") for error in rejected), "invalid soak observations passed"

    events = {stage: dict(observed_success=True, deployment_id="deployment-a", event_id=stage,
                          observed_at="2026-11-26T17:56:00+00:00", capture_sha256="89"*32)
              for stage in OPERATIONAL_EVENT_TYPES["rendered_control_center"]}
    ui = dict(ident, receipt_type="rendered_control_center", receipt_version=1, ok=True,
              deployment_id="deployment-a", deployment_origin="relay.example.test",
              rendered_browser=True, events=events)
    assert not verify_operational_evidence("rendered_control_center", ui, ident, "relay.example.test", {})
    assert verify_operational_evidence("rendered_control_center", ui, ident, "wrong.example.test", {})
    assert verify_operational_evidence("rendered_control_center", dict(ui, events={}), ident, "relay.example.test", {})
    same_egress = dict(tls["evidence"], deployment_lan_egress_ip=tls["evidence"]["source_public_ip"])
    assert any("distinct" in e for e in verify_receipts(qual_func, mig, soak, dict(tls, evidence=same_egress), oauth,
        sandbox=sandbox, expected_edge_mode="wildcard", edge_config_sha="44"*32,
        edge_config_hosts=["relay.example.test", "*.t.example.test"], expected_edge_origin="relay.example.test")[0])
    unauthorized_only = dict(tls["evidence"], route=dict(tls["evidence"]["route"], authorized_initialize_validated=False))
    assert any("validated MCP initialize" in e for e in verify_receipts(qual_func, mig, soak, dict(tls, evidence=unauthorized_only), oauth,
        sandbox=sandbox, expected_edge_mode="wildcard", edge_config_sha="44"*32,
        edge_config_hosts=["relay.example.test", "*.t.example.test"], expected_edge_origin="relay.example.test")[0])
    manifest_fixture = {"commit":ident["candidate_commit"], "release_sequence":ident["release_sequence"],
                        "signing_key_id":ident["signing_key_id"], "_sha256":ident["manifest_sha256"],
                        "dirty":False, "non_production":False, "schema_version":28,
                        "artifacts":{"ocliv-linux-arm64":{"sha256":ident["binary_sha256"]}},
                        "sbom":{"sha256":ident["sbom_actual_sha256"]}}
    assert not verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=sandbox, manifest=manifest_fixture,
                               expected_edge_mode="wildcard", edge_config_sha="44"*32, edge_config_hosts=["relay.example.test", "*.t.example.test"], expected_edge_origin="relay.example.test")[0], "matching signed-manifest identity should bind"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=sandbox,
                           manifest=dict(manifest_fixture, artifacts={"ocliv-linux-arm64":{"sha256":"99"*32}}),
                           expected_edge_mode="wildcard", edge_config_sha="44"*32, edge_config_hosts=["relay.example.test", "*.t.example.test"], expected_edge_origin="relay.example.test")[0], "mismatched artifact identity must fail"
    single_host_tls = dict(tls, edge_mode="single-host", wildcard_lease_verified=False,
                           canonical_path_mcp_verified=True,
                           evidence=dict(tls["evidence"], canonical_path_mcp_endpoint="/r/route-1/mcp"))
    assert not verify_receipts(qual_func, mig, soak, single_host_tls, oauth,
                               sandbox=sandbox, expected_edge_mode="single-host", edge_config_sha="44"*32, edge_config_hosts=["relay.example.test"], expected_edge_origin="relay.example.test")[0], "valid single-host TLS topology should pass"

    # OCL-R30-007: a V28-candidate migration receipt with the OLD contract
    # version must be rejected; a pre-V28 candidate with contract v1 is
    # still valid historical evidence.
    errs_old, _ = verify_receipts(qual_func, dict(mig, reset_contract_version=1, expected_schema=28), soak, tls, oauth, sandbox=sandbox, expected_edge_mode="wildcard")
    errs_v24, _ = verify_receipts(qual_func, dict(mig, reset_contract_version=1, expected_schema=24), soak, tls, oauth, sandbox=sandbox, expected_edge_mode="wildcard")
    assert any("reset_contract_version" in e for e in errs_old), f"V28 candidate with reset_contract_version=1 must be rejected, got: {errs_old}"
    assert not any("reset_contract_version" in e for e in errs_v24), f"pre-V28 candidate with reset_contract_version=1 must remain valid: {errs_v24}"

    # Isolated-functional receipt ALONE (without --sandbox) must fail closed.
    assert verify_receipts(qual_func, mig, soak, tls, oauth)[0], "isolated-functional without --sandbox must fail"
    assert verify_receipts(dict(qual_func, pass_count=1, passed=["A: health live"]), mig, soak, tls, oauth, sandbox=sandbox, expected_edge_mode="wildcard")[0], "fabricated one-test receipt must fail"
    assert verify_receipts(qual_func, mig, dict(soak, samples=[]), tls, oauth, sandbox=sandbox, expected_edge_mode="wildcard")[0], "incomplete soak must fail"
    assert verify_receipts(qual_func, mig, dict(soak, runtime_identity=None), tls, oauth, sandbox=sandbox, expected_edge_mode="wildcard")[0], "missing soak runtime identity must fail"
    assert verify_receipts(qual_func, mig, soak, dict(tls, edge_mode="single-host"), oauth, sandbox=sandbox, expected_edge_mode="wildcard")[0], "downgraded TLS topology must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=sandbox, expected_edge_mode="single-host")[0], "wrong deployed TLS topology must fail"
    assert verify_receipts(qual_func, mig, soak, dict(tls, evidence=dict(tls["evidence"], edge_config_sha256="55"*32)), oauth,
                           sandbox=sandbox, expected_edge_mode="wildcard", edge_config_sha="44"*32)[0], "TLS evidence from a different deployed config must fail"
    bad_wildcard = json.loads(json.dumps(tls))
    bad_wildcard["evidence"]["wildcard_lease"]["hostname"] = "extra.test.t.example.test"
    assert verify_receipts(qual_func, mig, soak, bad_wildcard, oauth, sandbox=sandbox,
                           expected_edge_mode="wildcard", edge_config_sha="44"*32,
                           edge_config_hosts=["relay.example.test", "*.t.example.test"])[0], "wildcard SAN must match exactly one DNS label"
    bad_origin = json.loads(json.dumps(tls))
    bad_origin["evidence"]["origin_host"] = "other.example.test"
    assert verify_receipts(qual_func, mig, soak, bad_origin, oauth, sandbox=sandbox,
                           expected_edge_mode="wildcard", edge_config_sha="44"*32,
                           edge_config_hosts=["relay.example.test", "*.t.example.test"])[0], "TLS origin outside deployed config must fail"
    broken_lifecycle = json.loads(json.dumps(oauth))
    broken_lifecycle["evidence"]["lifecycle"]["revocation"]["grant_id"] = "other-grant"
    assert verify_receipts(qual_func, mig, soak, tls, broken_lifecycle, sandbox=sandbox,
                           expected_edge_mode="wildcard", edge_config_sha="44"*32)[0], "uncorrelated OAuth lifecycle must fail"
    malformed_lifecycle = json.loads(json.dumps(oauth))
    malformed_lifecycle["evidence"]["lifecycle"]["authorization"]["client_id"] = []
    assert verify_receipts(qual_func, mig, soak, tls, malformed_lifecycle, sandbox=sandbox,
                           expected_edge_mode="wildcard", edge_config_sha="44"*32)[0], "malformed OAuth lifecycle must fail closed"

    # Sandbox receipt with unauthorized unit name must fail closed (OCL-R11-016/017).
    bad_unit_sbx = dict(sandbox, systemd_hardening=dict(canonical_systemd, unit="ssh.service"))
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=bad_unit_sbx)[0], "unauthorized sandbox unit must fail"

    # OCL-R17-002 / OCL-R18-004: Missing/false Unix-edge behavioral flags and
    # independent evidence-consistency checks must fail closed.
    bad_peer_sbx = dict(sandbox, authorized_edge_peer_verified=False)
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=bad_peer_sbx)[0], "unverified authorized edge peer must fail"
    bad_rtdir_sbx = dict(sandbox, runtime_directory_verified=False)
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=bad_rtdir_sbx)[0], "unverified runtime directory isolation must fail"
    # Legacy combined receipt presented without --sandbox must fail closed for V25 (OCL-R18-004).
    legacy_combined_qual = dict(qual_func, qualification_stage="candidate-systemd-verified",
                                systemd_sandbox_verified=True, systemd_hardening_scope="candidate-systemd-unit",
                                systemd_hardening=canonical_systemd)
    assert verify_receipts(legacy_combined_qual, mig, soak, tls, oauth, sandbox=None)[0], "legacy combined receipt without --sandbox must fail"
    # Wrong RuntimeDirectory accompanied by runtime_directory_verified=True must fail.
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, RuntimeDirectory="ocliv-qual-other")))[0], "mismatched RuntimeDirectory must fail"
    # Production RuntimeDirectory presented as candidate runtime must fail.
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, RuntimeDirectory="ocliv")))[0], "production RuntimeDirectory must fail"
    # Inconsistent edge_socket vs run_id must fail.
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, edge_socket="/run/ocliv-qual-other/edge.sock"))[0], "mismatched edge_socket must fail"
    # Missing or changed production_runtime_evidence must fail.
    no_prod_ev = dict(sandbox); no_prod_ev.pop("production_runtime_evidence")
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=no_prod_ev)[0], "missing production_runtime_evidence must fail"
    changed_prod = dict(sandbox, production_runtime_evidence={"before": prod_snap, "after": {"changed": True}, "disposition": "production_changed"})
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=changed_prod)[0], "changed production_runtime_evidence must fail"
    # Residual candidate runtime directory after cleanup must fail.
    dirty_cleanup = dict(sandbox, cleanup_evidence=dict({c: True for c in SANDBOX_CLEANUP_REQUIRED_BOOLS}, runtime_dir_removed=False))
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dirty_cleanup)[0], "residual runtime_dir_removed=False must fail"

    # OCL-R19-001 / R19-002 / R19-003: Independently reproduced adversarial verifier regressions.
    # 1. Empty before/after snapshots declared production_absent must fail.
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, production_runtime_evidence={"before": {}, "after": {}, "disposition": "production_absent"}))[0], "empty snapshots must fail"
    # 2. Identical observation errors declared unchanged must fail.
    err_snap = dict(prod_snap, relay={"observation_error": "permission denied"})
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, production_runtime_evidence={"before": err_snap, "after": dict(err_snap), "disposition": "production_present_and_unchanged"}))[0], "identical observation errors must fail"
    # 3. Loaded production relay declared production_absent must fail.
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, production_runtime_evidence={"before": prod_snap, "after": dict(prod_snap), "disposition": "production_absent"}))[0], "loaded relay declared absent must fail"
    # 4. Complete affirmatively absent production snapshots declared production_absent must PASS.
    absent_snap = {
        "relay": {"LoadState": "not-found", "ActiveState": "inactive", "MainPID": "0", "InvocationID": ""},
        "relay_exe_sha256": None, "relay_env_sha256": None, "relay_unit_sha256": None,
        "caddy": {"LoadState": "not-found", "ActiveState": "inactive", "MainPID": "0", "InvocationID": ""},
        "runtime_dir": None, "edge_socket": None,
    }
    assert not verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, production_runtime_evidence={"before": absent_snap, "after": dict(absent_snap), "disposition": "production_absent"}), expected_edge_mode="wildcard", edge_config_sha="44"*32, edge_config_hosts=["relay.example.test", "*.t.example.test"], expected_edge_origin="relay.example.test")[0], "complete affirmatively absent production should pass"
    # 5. Missing required digest on active production relay must fail.
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, production_runtime_evidence={"before": dict(prod_snap, relay_exe_sha256=None), "after": dict(prod_snap, relay_exe_sha256=None), "disposition": "production_present_and_unchanged"}))[0], "missing active relay digest must fail"
    # 6. Additional arbitrary RuntimeDirectory accompanying expected candidate directory must fail (OCL-R19-002).
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, RuntimeDirectory="ocliv-qual-ab12cd34ef56 arbitrary-other-runtime")))[0], "extra RuntimeDirectory must fail"
    # 7. Extra ReadWritePaths or StateDirectory must fail (OCL-R19-002).
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, ReadWritePaths="/var/lib/ocliv-qual-sandbox/ab12cd34ef56/state /var/tmp")))[0], "extra ReadWritePaths must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, StateDirectory="ocliv")))[0], "unexpected StateDirectory must fail"
    # 8. Missing or inconsistent structured edge_evidence must fail (OCL-R19-003).
    no_edge_ev = dict(sandbox); no_edge_ev.pop("edge_evidence")
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=no_edge_ev)[0], "missing edge_evidence must fail"
    bad_edge_ev = dict(valid_edge_ev, authorized_probe={"effective_uid": 999, "exit_code": 0, "http_status": 403, "detail": "rejected"})
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, edge_evidence=bad_edge_ev))[0], "failed authorized_probe http_status must fail"

    # OCL-R20-001 / OCL-R20-002: Four newly reproduced adversarial verifier cases.
    # 1. Socket UID inconsistent with expected relay_uid must fail.
    bad_uid_ev = dict(valid_edge_ev, socket=dict(valid_edge_ev["socket"], uid=12345))
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, edge_evidence=bad_uid_ev))[0], "unrelated socket uid must fail"
    # 2. Negative socket GID (-1) must fail.
    neg_gid_ev = dict(valid_edge_ev, socket=dict(valid_edge_ev["socket"], gid=-1))
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, edge_evidence=neg_gid_ev))[0], "negative socket gid must fail"
    # 3. Boolean False (and string/float) exit_code must fail.
    for bad_rc in (False, "0", 0.0):
        bad_rc_ev = dict(valid_edge_ev, authorized_probe=dict(valid_edge_ev["authorized_probe"], exit_code=bad_rc))
        assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, edge_evidence=bad_rc_ev))[0], f"non-int exit_code={bad_rc!r} must fail"
    # 4. Invalid systemd LoadState/ActiveState ('nonsense' or transitional 'activating') must fail.
    nonsense_snap = dict(prod_snap, relay={"LoadState": "nonsense", "ActiveState": "nonsense"})
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, production_runtime_evidence={"before": nonsense_snap, "after": dict(nonsense_snap), "disposition": "production_present_and_unchanged"}))[0], "nonsense systemd state must fail"
    trans_snap = dict(prod_snap, relay={"LoadState": "loaded", "ActiveState": "activating", "MainPID": "101", "InvocationID": "f" * 32})
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, production_runtime_evidence={"before": trans_snap, "after": dict(trans_snap), "disposition": "production_present_and_unchanged"}))[0], "transitional activating state must fail"
    # 5. Negative inode / bogus filesystem mode must fail.
    bad_fs_snap = dict(prod_snap, edge_socket={"dev": 25, "ino": -5, "mode": "bogus"})
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, production_runtime_evidence={"before": bad_fs_snap, "after": dict(bad_fs_snap), "disposition": "production_present_and_unchanged"}))[0], "negative inode/invalid mode must fail"

    # OCL-R21-001 / OCL-R21-002: Three newly reproduced Round 21 adversarial cases + inactive PID check.
    # 1. Negative effective_gid and invalid supplementary_groups on authorized probe must fail.
    bad_gid_probe = dict(valid_edge_ev, authorized_probe=dict(valid_edge_ev["authorized_probe"], effective_gid=-1, supplementary_groups=["bad"]))
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, edge_evidence=bad_gid_probe))[0], "negative effective_gid / invalid supplementary_groups must fail"
    # 2. Authorized peer UID inconsistent with same-UID sandbox topology must fail.
    diff_exp_uid = dict(valid_edge_ev, expected_identity={"relay_uid": 999, "relay_gid": 999, "authorized_peer_uid": 888},
                        authorized_probe=dict(valid_edge_ev["authorized_probe"], effective_uid=888))
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, edge_evidence=diff_exp_uid))[0], "inconsistent authorized_peer_uid in same-uid sandbox must fail"
    # 3. Root-owned relay socket identity (uid=0) must fail.
    root_relay_ev = dict(valid_edge_ev, expected_identity={"relay_uid": 0, "relay_gid": 0, "authorized_peer_uid": 0},
                         socket=dict(valid_edge_ev["socket"], uid=0, gid=0),
                         authorized_probe=dict(valid_edge_ev["authorized_probe"], effective_uid=0, effective_gid=0),
                         unauthorized_probe=dict(valid_edge_ev["unauthorized_probe"], effective_uid=1000, effective_gid=1000))
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, edge_evidence=root_relay_ev))[0], "root-owned relay socket identity must fail"
    # 4. Inactive service claiming a positive MainPID must fail (OCL-R21-002).
    bad_inactive = dict(absent_snap, relay={"LoadState": "loaded", "ActiveState": "inactive", "MainPID": "555", "InvocationID": ""})
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, production_runtime_evidence={"before": bad_inactive, "after": dict(bad_inactive), "disposition": "production_present_and_unchanged"}))[0], "inactive service with positive MainPID must fail"

    # Sandbox receipt bound to a different candidate commit must fail closed.
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, candidate_commit="other999"))[0], "mismatched sandbox commit must fail"

    # Missing signing_key_id in migration must fail.
    bad_mig = dict(mig)
    bad_mig.pop("signing_key_id")
    assert verify_receipts(qual_func, bad_mig, soak, tls, oauth, sandbox=sandbox)[0], "missing identity field must fail"

    # Unbound staging migration (production_gate=False) must fail.
    assert verify_receipts(qual_func, dict(mig, production_gate=False), soak, tls, oauth, sandbox=sandbox)[0], "production_gate=False must fail"

    # Weak TLS/OAuth receipts must fail.
    assert verify_receipts(qual_func, mig, soak, dict(tls, wildcard_lease_verified=False), oauth, sandbox=sandbox, expected_edge_mode="wildcard")[0], "incomplete TLS receipt must fail"
    assert verify_receipts(qual_func, mig, soak, tls, dict(oauth, bearer_forwarding_blocked=False), sandbox=sandbox, expected_edge_mode="wildcard")[0], "incomplete OAuth receipt must fail"

    # OCL-V28-EXT: agent-acceptance receipt. Enforced when provided; missing
    # receipt must fail closed (main() requires --agent-auth).
    agent_ok = dict(ident, receipt_type="agent-acceptance-e2e", receipt_version=2,
                    **{b: True for b in AGENT_ACCEPTANCE_REQUIRED_BOOLS},
                    active_stream_revocation={
                        "stream_open_before_revoke":True, "credential_revoked":True,
                        "affected_stream_terminated":True, "unrelated_stream_survived":True,
                        "unrelated_stream_probe_ok":True, "publisher_assistance_required":False,
                        "credential_fingerprint":"sha256:"+"ab"*32, "route_id":"route-1",
                        "affected_exchange_id":"exchange-1", "unrelated_exchange_id":"exchange-2",
                        "source_receipt_sha256":"00"*32,
                        "observed_candidate_commit":ident["candidate_commit"],
                        "observed_binary_sha256":ident["binary_sha256"],
                        "held_stream_status":200, "unrelated_response_status":200,
                        "client_observed_error":"IncompleteRead", "post_start_partial_bytes":0,
                        "finished_marker":False,
                        "revocation_started_at":"2026-12-03T20:11:57+00:00",
                        "revocation_mutation_timestamp":"2026-12-03T20:11:58.100000+00:00",
                        "revocation_acknowledged_at":"2026-12-03T20:11:58.119304+00:00",
                        "affected_stream_terminated_at":"2026-12-03T20:11:58.113852+00:00",
                        "upstream_released_at":"2026-12-03T20:11:59+00:00",
                        "revocation_started_monotonic_ns":1_000_000_000,
                        "revocation_acknowledged_monotonic_ns":2_119_304_000,
                        "terminated_monotonic_ns":2_113_852_000,
                        "upstream_released_monotonic_ns":3_000_000_000,
                        "terminal_outcome":"truncated", "http_response_completed":False,
                    })
    agent_ok["active_stream_revocation_verified"] = True
    stream_observation = dict(ident, receipt_type="agent-revocation-boundary-observation", receipt_version=2,
        ok=True, fresh_status=401, cleanup_errors=[], route_id="route-1", denied_request_upstream_observations=0,
        upstream_authorization_header_seen=False,
        observation={k:v for k,v in agent_ok["active_stream_revocation"].items() if k != "source_receipt_sha256"})
    stream_raw = (json.dumps(stream_observation, sort_keys=True) + "\n").encode()
    stream_sha = hashlib.sha256(stream_raw).hexdigest()
    agent_ok["active_stream_revocation"]["source_receipt_sha256"] = stream_sha
    errs, _ = verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=sandbox, agent_auth=agent_ok, expected_edge_mode="wildcard", edge_config_sha="44"*32, edge_config_hosts=["relay.example.test", "*.t.example.test"], active_stream_observation=stream_observation, active_stream_observation_sha256=stream_sha, expected_edge_origin="relay.example.test")
    assert not errs, f"valid 7-receipt tuple with agent acceptance should pass, got: {errs}"
    for change in ({"terminated_monotonic_ns": 999_999_999},
                   {"terminated_monotonic_ns": 3_000_000_001},
                   {"client_observed_error": "TimeoutError"},
                   {"http_response_completed": True}):
        errors = []
        _validate_native_active_stream(dict(stream_observation,
            observation=dict(stream_observation["observation"], **change)), ident, errors)
        assert errors, f"invalid native active-stream evidence accepted: {change}"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=sandbox,
                           agent_auth=dict(agent_ok, revocation_denied_access=False))[0], "weak agent-acceptance receipt must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=sandbox,
                           agent_auth=dict(agent_ok, active_stream_revocation_verified=False))[0], "missing active-stream revocation evidence must fail"
    bad_stream_evidence = dict(agent_ok, active_stream_revocation=dict(agent_ok["active_stream_revocation"],
                                    http_response_completed=True))
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=sandbox,
                           agent_auth=bad_stream_evidence)[0], "clean HTTP completion after revocation must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=sandbox,
                           agent_auth=dict(agent_ok, active_stream_revocation=dict(agent_ok["active_stream_revocation"], observed_binary_sha256="99"*32)),
                           active_stream_observation=stream_observation, active_stream_observation_sha256=stream_sha)[0], "active-stream evidence for another artifact must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=sandbox,
                           agent_auth=dict(agent_ok, candidate_commit="other999"))[0], "mismatched agent-acceptance commit must fail"

    # Missing/drifted/mismatched sandbox hardening must fail closed.
    no_sd = dict(sandbox); no_sd.pop("systemd_hardening")
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=no_sd)[0], "missing systemd_hardening must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, PrivateDevices="no")))[0], "drifted PrivateDevices must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, binary_sha256="99" * 32)))[0], "mismatched binary_sha256 must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, exe_sha256="88" * 32)))[0], "mismatched exe_sha256 must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, InvocationID="")))[0], "missing InvocationID must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, InvocationID="0" * 32)))[0], "zero InvocationID must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, MainPID=True)))[0], "bool MainPID must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, MainPID=42.9)))[0], "float MainPID must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, MainPID="42.9")))[0], "decimal MainPID must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, SubState="start-pre")))[0], "non-running SubState must fail"

    # Mandatory stage/sandbox/interval checks (OCL-R10-014).
    no_stage = dict(sandbox); no_stage.pop("qualification_stage")
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=no_stage)[0], "omitted qualification_stage must fail"
    no_sbx_flag = dict(sandbox); no_sbx_flag.pop("systemd_sandbox_verified")
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=no_sbx_flag)[0], "omitted systemd_sandbox_verified must fail"
    no_start = dict(sandbox); no_start.pop("started_at")
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=no_start)[0], "omitted started_at must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, observed_at="2026-11-26T17:54:59+00:00")))[0], "observed_at before started_at must fail"
    assert verify_receipts(qual_func, mig, soak, tls, oauth, sandbox=dict(sandbox, systemd_hardening=dict(canonical_systemd, observed_at="2026-11-26T18:05:01+00:00")))[0], "observed_at after finished_at must fail"

    print("VERIFY_PROMOTION_SELF_TEST=OK")


def purpose_verdict(purpose, gates):
    required = {
        "artifact": ("artifact_verified",),
        "publication": ("artifact_verified", "publication_policy"),
        "promotion": ("artifact_verified", "deployed_topology_identified", "candidate_qualified"),
        "operational": ("artifact_verified", "deployed_topology_identified", "candidate_qualified",
                        "deployment_operationally_accepted"),
    }
    return "PASS" if all(gates.get(gate) == "PASS" for gate in required[purpose]) else "BLOCKED"


def release_purpose(args):
    from github_release import GitHub, TAG, publication_state, verify_published
    from signed_bundle import COMMIT, verify_bundle

    gates = {}
    errors = []
    evidence = {}
    try:
        if not COMMIT.fullmatch(args.commit):
            raise ValueError("purpose requires an exact --commit")
        if args.purpose == "publication":
            if not TAG.fullmatch(args.tag):
                raise ValueError("publication requires a canonical --tag")
            api = GitHub(args.repo)
        if args.purpose == "publication" and args.published:
            bundle, state = verify_published(api, args.tag, args.commit, args.trust)
            gates.update(artifact_verified="PASS", publication_policy="PASS")
            evidence.update(bundle=bundle, release_status="published", tag=args.tag, repo=args.repo)
        else:
            if not args.bundle:
                raise ValueError("purpose requires --bundle")
            bundle = verify_bundle(args.bundle, args.trust, args.commit)
            gates["artifact_verified"] = "PASS"
            evidence["bundle"] = bundle
            if args.purpose == "publication":
                api.verify_repo()
                with tempfile.TemporaryDirectory(prefix="ocliv-publication-policy-") as scratch:
                    state = publication_state(api, args.tag, bundle, scratch, args.trust)
                release = state["release"]
                gates["publication_policy"] = "PASS"
                evidence.update(tag=args.tag, repo=args.repo, missing_assets=state["missing"],
                    highest_other_sequence=state["highest_other_sequence"],
                    release_status="absent" if release is None else ("draft" if release["draft"] else "published"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        errors.append(str(exc))
    verdict = purpose_verdict(args.purpose, gates)
    print(json.dumps(dict(purpose=args.purpose, verdict=verdict, gates=gates, errors=errors, **evidence), sort_keys=True))
    return int(verdict != "PASS")


def main():
    parser = argparse.ArgumentParser(description="Verify mechanical agreement across all Ocliv production promotion receipts")
    parser.add_argument("--purpose", choices=("artifact", "publication", "promotion", "operational"))
    parser.add_argument("--bundle", type=Path, help="Signed bundle for artifact or publication policy verification")
    parser.add_argument("--commit", default="", help="Independently intended source commit")
    parser.add_argument("--tag", default="", help="Independently intended GitHub release tag")
    parser.add_argument("--repo", default="", help="Explicit publication repository")
    parser.add_argument("--published", action="store_true", help="Verify bytes downloaded from the published GitHub release")
    for gate in OPERATIONAL_EVENT_TYPES:
        parser.add_argument("--" + gate.replace("_", "-"), help=f"Optional post-deployment {gate} receipt")
    parser.add_argument("--expected-runtime-inventory", type=Path,
                        help="Independently supplied deployment component inventory")
    parser.add_argument("--runtime-proofs-dir", type=Path,
                        help="Directory of original publisher/backend proof JSON files")
    parser.add_argument("--deployment-origin", default="",
                        help="Observed deployed hostname, independent of the candidate --edge-origin")
    parser.add_argument("--qual", default="", help="Strict functional qualification JSON receipt")
    parser.add_argument("--sandbox", default="", help="Independent candidate systemd sandbox JSON receipt")
    parser.add_argument("--migration", default="", help="Production-gate online-snapshot migration rehearsal JSON receipt")
    parser.add_argument("--soak", default="", help="24-hour release-gate soak JSON receipt")
    parser.add_argument("--offlan-tls", default="", help="Off-LAN trusted-TLS acceptance JSON receipt")
    parser.add_argument("--chatgpt-oauth", default="", help="Official ChatGPT OAuth acceptance JSON receipt")
    parser.add_argument("--agent-auth", default="", help="External agent API-key acceptance JSON receipt (OCL-V28-EXT)")
    parser.add_argument("--active-stream-observation", default="", help="Separate structured active-stream revocation observation JSON")
    parser.add_argument("--manifest", default="", help="Independently supplied signed release-manifest.json")
    parser.add_argument("--manifest-signature", default="", help="Hex Ed25519 signature for --manifest")
    parser.add_argument("--trust", default=os.path.join(os.path.dirname(__file__), "../../internal/installer/release-trust.json"), help="Trusted release key set")
    parser.add_argument("--edge-config", default="", help="Actual deployed candidate Caddyfile; topology and digest are derived from its contents")
    parser.add_argument("--edge-origin", default="", help="Explicit intended candidate hostname configured in the deployed Caddyfile")
    parser.add_argument("--edge-proxy-target", default="", help="Expected candidate reverse_proxy target, e.g. 127.0.0.1:28080")
    parser.add_argument("--self-test", action="store_true", help="Run deterministic verifier self-tests and exit")
    parser.add_argument("--check-active-stream", choices=("arm64", "amd64"),
                        help="Verify the native and optional agent acceptance receipts against this signed architecture")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        sys.exit(0)

    if args.check_active_stream:
        if args.purpose:
            parser.error("--check-active-stream is a standalone diagnostic")
        if not (args.active_stream_observation and args.manifest and args.manifest_signature):
            parser.error("--check-active-stream requires --active-stream-observation, --manifest and --manifest-signature")
        errors = []
        manifest = _verify_signed_manifest(args.manifest, args.manifest_signature, args.trust, errors)
        if manifest is not None:
            artifact = manifest.get("artifacts", {}).get("ocliv-linux-" + args.check_active_stream, {})
            identity = {"candidate_commit": manifest.get("commit"),
                        "release_sequence": manifest.get("release_sequence"),
                        "binary_sha256": artifact.get("sha256"),
                        "manifest_sha256": manifest.get("_sha256"),
                        "signing_key_id": manifest.get("signing_key_id"),
                        "sbom_actual_sha256": (manifest.get("sbom") or {}).get("sha256")}
            with open(args.active_stream_observation, "rb") as f:
                raw = f.read()
            source = json.loads(raw)
            digest = hashlib.sha256(raw).hexdigest()
            _validate_native_active_stream(source, identity, errors)
            status = {"active_stream_observation": "FAIL" if errors else "PASS", "source_receipt_sha256": digest}
            if args.agent_auth:
                with open(args.agent_auth, encoding="utf-8") as f:
                    agent = json.load(f)
                if any(not value or agent.get(key) != value for key, value in identity.items()):
                    errors.append("agent-auth: acceptance receipt identity differs from the signed artifact")
                _validate_agent_acceptance(agent, errors, source, digest)
                status["agent_acceptance"] = "FAIL" if errors else "PASS"
            print(json.dumps(dict(status, errors=errors)))
        else:
            print(json.dumps({"active_stream_observation": "FAIL", "errors": errors}))
        sys.exit(bool(errors))

    if args.purpose is None:
        parser.error("--purpose is required for a release verdict")
    if args.purpose in ("artifact", "publication"):
        sys.exit(release_purpose(args))

    required = {
        "functional_qualification": args.qual,
        "candidate_sandbox": args.sandbox,
        "migration_rehearsal": args.migration,
        "release_soak": args.soak,
        "offlan_tls": args.offlan_tls,
        "chatgpt_oauth": args.chatgpt_oauth,
        "agent_acceptance": args.agent_auth,
        "active_stream_observation": args.active_stream_observation,
        "signed_manifest": args.manifest,
        "manifest_signature": args.manifest_signature,
        "edge_config": args.edge_config,
        "edge_origin": args.edge_origin,
        "edge_proxy_target": args.edge_proxy_target,
    }
    missing = [name for name, path in required.items() if not path]
    if missing:
        gates = {name: ("MISSING" if name in missing else "BLOCKED") for name in required}
        gates.update({"artifact_verified": "MISSING" if "signed_manifest" in missing or "manifest_signature" in missing else "BLOCKED",
                      "deployed_topology_identified": "MISSING" if "edge_config" in missing else "BLOCKED",
                      "candidate_qualified": "MISSING" if any(n in missing for n in ("functional_qualification", "candidate_sandbox", "migration_rehearsal", "release_soak")) else "BLOCKED",
                      "deployment_operationally_accepted": "BLOCKED",
                      **{gate: "BLOCKED" if getattr(args, gate) else "MISSING"
                         for gate in OPERATIONAL_EVENT_TYPES}})
        print(json.dumps({"purpose": args.purpose, "verdict": "BLOCKED",
                          "gates": gates, "errors": [f"missing required input: {name}" for name in missing],
                          "dispositions": list(GATE_DISPOSITIONS)}, sort_keys=True))
        sys.exit(1)

    def load_json(path):
        with open(path, encoding="utf-8") as f:
            value = json.load(f)
        if not isinstance(value, dict):
            raise SystemExit(f"error: receipt root must be a JSON object: {path}")
        return value

    manifest_errors = []
    manifest = _verify_signed_manifest(args.manifest, args.manifest_signature, args.trust, manifest_errors)
    edge_errors = []
    edge_mode, edge_config_sha, edge_config_hosts = inspect_edge_config(args.edge_config, edge_errors,
                                                                         args.edge_origin, args.edge_proxy_target)
    active_stream_observation = load_json(args.active_stream_observation)
    with open(args.active_stream_observation, "rb") as f:
        active_stream_observation_sha256 = hashlib.sha256(f.read()).hexdigest()
    errors, canonical = verify_receipts(
        load_json(args.qual),
        load_json(args.migration),
        load_json(args.soak),
        load_json(args.offlan_tls),
        load_json(args.chatgpt_oauth),
        sandbox=load_json(args.sandbox),
        agent_auth=load_json(args.agent_auth),
        manifest=manifest,
        expected_edge_mode=edge_mode,
        edge_config_sha=edge_config_sha,
        edge_config_hosts=edge_config_hosts,
        active_stream_observation=active_stream_observation,
        active_stream_observation_sha256=active_stream_observation_sha256,
        expected_edge_origin=args.edge_origin,
    )
    errors = manifest_errors + edge_errors + errors
    def gate_status(prefixes):
        matching = [e for e in errors if e.startswith(prefixes)]
        if not matching:
            return "PASS"
        if any(" != qual " in e for e in matching):
            return "STALE"
        return "FAIL"

    candidate_prefixes = ("manifest:", "qual:", "sandbox:", "migration:", "soak:", "offlan-tls:", "chatgpt-oauth:", "agent-auth:")
    gates = {
        "artifact_verified": "PASS" if manifest is not None and not any(e.startswith("manifest:") for e in errors) else "FAIL",
        "deployed_topology_identified": "PASS" if edge_mode in EDGE_MODES and not edge_errors else "FAIL",
        "candidate_qualified": gate_status(candidate_prefixes),
        "offlan_tls": gate_status(("offlan-tls:",)),
        "chatgpt_oauth": gate_status(("chatgpt-oauth:",)),
        "agent_acceptance": gate_status(("agent-auth:",)),
        **dict.fromkeys(OPERATIONAL_EVENT_TYPES, "MISSING"),
        "deployment_operationally_accepted": "BLOCKED",
    }
    operational_receipts = {}
    if args.purpose == "operational" and all(gates[gate] == "PASS" for gate in (
            "artifact_verified", "deployed_topology_identified", "candidate_qualified")):
        for gate in OPERATIONAL_EVENT_TYPES:
            path = getattr(args, gate)
            if path:
                receipt = load_json(path)
                operational_receipts[gate] = receipt
                inventory_raw = args.expected_runtime_inventory.read_bytes() if (
                    gate == "mixed_component_runtime_convergence" and args.expected_runtime_inventory) else None
                defects = verify_operational_evidence(gate, receipt, canonical, args.deployment_origin, manifest,
                                                      inventory_raw, args.runtime_proofs_dir)
                errors.extend(defects)
                gates[gate] = "FAIL" if defects else "PASS"
    if all(gates[gate] == "PASS" for gate in OPERATIONAL_EVENT_TYPES):
        deployment_ids = {receipt["deployment_id"] for receipt in operational_receipts.values()}
        if len(deployment_ids) == 1:
            gates["deployment_operationally_accepted"] = "PASS"
        else:
            gates["deployment_operationally_accepted"] = "FAIL"
            errors.append("operational acceptance: receipts describe different deployment instances")

    if args.purpose == "operational":
        for gate in OPERATIONAL_EVENT_TYPES:
            if not getattr(args, gate):
                errors.append(f"missing required operational input: {gate}")
    verdict = purpose_verdict(args.purpose, gates)
    ledger = {"purpose": args.purpose, "verdict": verdict,
              "gates": gates, "errors": errors, "dispositions": list(GATE_DISPOSITIONS)}
    if errors or verdict != "PASS":
        print(json.dumps(ledger, sort_keys=True))
        print("PROMOTION EVIDENCE VERIFICATION FAILED:", file=sys.stderr)
        for e in errors:
            print("  -", e, file=sys.stderr)
        sys.exit(1)

    print(json.dumps(ledger, sort_keys=True))

    print(
        f"CANDIDATE EVIDENCE VERIFIED; DEPLOYMENT OPERATIONAL ACCEPTANCE {gates['deployment_operationally_accepted']}: commit={canonical['candidate_commit']} "
        f"binary_sha256={canonical['binary_sha256']} manifest_sha256={canonical['manifest_sha256']} "
        f"release_sequence={canonical['release_sequence']} signing_key_id={canonical['signing_key_id']} "
        f"sbom_actual_sha256={canonical['sbom_actual_sha256']}"
    )


if __name__ == "__main__":
    main()
