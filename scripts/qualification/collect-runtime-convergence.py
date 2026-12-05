#!/usr/bin/env python3
"""Capture read-only systemd and runtime evidence, then assemble observations from the expected hosts."""

import argparse
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "release"))
from signed_bundle import TRUST_REGISTRY, verify_bundle
from runtime_convergence import GATE, checked_json, inventory_components, proof_matches, verify_convergence


def command(*args, env=None):
    result = subprocess.run(args, env=env, capture_output=True, timeout=30, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} returned {result.returncode}")
    return result.stdout


def systemd(spec):
    args = ["systemctl"]
    if spec["manager"] == "user":
        args.append("--user")
    args.extend(["show", "--property=MainPID,InvocationID,ActiveState,SubState", "--", spec["unit"]])
    values = dict(line.split("=", 1) for line in command(*args).decode().splitlines())
    if values.get("ActiveState") != "active" or values.get("SubState") != "running":
        raise ValueError(f"{spec['component_id']}: expected a running systemd unit")
    return int(values["MainPID"]), values["InvocationID"]


def process_ticks(pid):
    if pid <= 0:
        raise ValueError("expected a running process")
    raw = Path(f"/proc/{pid}/stat").read_text()
    return int(raw[raw.rindex(")") + 2:].split()[19])


def process_hash(pid):
    with Path(f"/proc/{pid}/exe").open("rb") as exe:
        return hashlib.file_digest(exe, "sha256").hexdigest()


def read_proof(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        file_stat = os.fstat(handle.fileno())
        if (not stat.S_ISREG(file_stat.st_mode) or stat.S_IMODE(file_stat.st_mode) != 0o600
                or file_stat.st_uid != os.geteuid()):
            raise ValueError("proof must be a private file owned by the service account")
        raw = handle.read(65537)
        if not 0 < len(raw) <= 65536:
            raise ValueError("invalid proof size")
        return raw


def write_private(path, raw):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as handle:
        handle.write(raw)


def relay_ready(spec):
    url = urlsplit(spec["health_url"])
    if (url.scheme != "http" or url.hostname not in ("127.0.0.1", "::1") or not url.port
            or url.path != "/health/ready" or url.username or url.password or url.query or url.fragment):
        raise ValueError("relay readiness must use its existing loopback endpoint")
    connection = http.client.HTTPConnection(url.hostname, url.port, timeout=10)
    try:
        connection.request("GET", url.path)
        return connection.getresponse().status == 200
    finally:
        connection.close()


def service_state(pid, spec):
    env = dict(os.environ, OCLIV_PROFILE=spec["profile"])
    status = checked_json(command(f"/proc/{pid}/exe", "service", "status", spec["service_name"], "--json", env=env))
    for key in ("service_id", "publication_id", "public_url", "profile"):
        if status.get(key) != spec[key]:
            raise ValueError(f"current service status disagrees with expected {key}")
    if status.get("desired_config_generation") != spec["desired_generation"]:
        raise ValueError("configured desired generation differs from the independent inventory")
    role = spec["role"]
    if status.get(role + "_pid") != pid:
        raise ValueError("service status does not identify the observed unit process")
    ready = (status.get("health") == "READY" and status.get("state") == "SERVING"
             and status.get("current_runtime_verified") is True and status.get("attachment_verified") is True
             and status.get("backend_available") is True
             and status.get("observed_config_generation") == spec["desired_generation"])
    return status, ready


def capture_component(spec, artifacts, proof_path, dest):
    pid, invocation = systemd(spec)
    ticks = process_ticks(pid)
    digest = process_hash(pid)
    artifact = artifacts.get((spec["architecture"], digest))
    if artifact is None:
        raise ValueError("running executable is outside the independently verified signed bundles")
    role = spec["role"]
    row = {k: spec[k] for k in ("component_id", "role", "host", "manager", "unit", "architecture")}
    row.update(build_commit=artifact["commit"], manifest_sha256=artifact["manifest_sha256"],
               release_sequence=artifact["release_sequence"], exe_sha256=digest,
               pid=pid, process_start_ticks=ticks, systemd_invocation_id=invocation)
    if role == "relay":
        row["ready"] = relay_ready(spec)
    else:
        if proof_path is None:
            raise ValueError("original proof path is mandatory for each service process")
        status, row["ready"] = service_state(pid, spec)
        if status.get(role + "_invocation_id") != invocation:
            raise ValueError("service status invocation changed during capture")
        raw = read_proof(proof_path)
        row.update({key: spec[key] for key in ("publication_id", "public_url", "service_id", "desired_generation")})
        row.update(applied_generation=status.get("applied_config_generation"),
                   generation_proof_sha256=hashlib.sha256(raw).hexdigest())
        if role == "backend":
            proof = checked_json(raw)
            child = proof["child_pid"]
            child_ticks = process_ticks(child)
            child_hash = process_hash(child)
            configured_exe = proof["exec_path"]
            running_exe = os.readlink(f"/proc/{child}/exe")
            if str(Path(configured_exe).resolve(strict=True)) != running_exe:
                raise ValueError("managed child does not execute the configured backend")
            row["child"] = {"pid": child, "process_start_ticks": child_ticks,
                            "exec_path": configured_exe, "exe_sha256": child_hash}
            if process_ticks(child) != child_ticks:
                raise ValueError("backend child changed during capture")
        if raw != read_proof(proof_path):
            raise ValueError("runtime proof changed during capture")
        write_private(dest / (spec["component_id"] + ".json"), raw)
    if systemd(spec) != (pid, invocation) or process_ticks(pid) != ticks or process_hash(pid) != digest:
        raise ValueError("running systemd process changed during capture")
    row["observed_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    if role != "relay":
        proof_matches(spec, row, dest / (spec["component_id"] + ".json"),
                      datetime.datetime.fromisoformat(row["observed_at"]))
    return row


def capture(args, expected, inventory_sha, bundles):
    host = socket.gethostname()
    target = [spec for spec in expected.values() if spec["host"] == host]
    if not target:
        raise ValueError(f"no expected components for current host {host}")
    artifacts = {}
    for bundle in bundles:
        for architecture in ("amd64", "arm64"):
            key = architecture, bundle["assets"]["ocliv-linux-" + architecture]
            if key in artifacts and artifacts[key] != bundle:
                raise ValueError("one runtime digest resolves to several release identities")
            artifacts[key] = bundle
    proofs = dict(value.split("=", 1) for value in args.proof)
    if len(proofs) != len(args.proof) or proofs.keys() != {s["component_id"] for s in target if s["role"] != "relay"}:
        raise ValueError("supply exactly the original proof path for each expected local publisher or backend")
    args.out.mkdir(mode=0o700)
    observed = []
    for spec in target:
        ident = spec["component_id"]
        try:
            observed.append(capture_component(spec, artifacts, Path(proofs[ident]) if ident in proofs else None, args.out))
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            raise ValueError(f"{ident}: {exc}") from exc
    document = {"host": host, "inventory_sha256": inventory_sha, "components": observed}
    write_private(args.out / "host.json", (json.dumps(document, sort_keys=True) + "\n").encode())


def assemble(args, expected, inventory, inventory_raw, bundle):
    receipts = []
    proofs = {}
    hosts = set()
    wanted_hash = hashlib.sha256(inventory_raw).hexdigest()
    for directory in args.host_capture:
        doc = checked_json((directory / "host.json").read_bytes())
        host = doc["host"]
        if doc["inventory_sha256"] != wanted_hash or host in hosts:
            raise ValueError("host capture repeats a host or belongs to a different deployment inventory")
        hosts.add(host)
        rows = doc["components"]
        identifiers = [row["component_id"] for row in rows]
        if (len(set(identifiers)) != len(identifiers)
                or set(identifiers) != {i for i, spec in expected.items() if spec["host"] == host}
                or any(row["host"] != host for row in rows)):
            raise ValueError("host capture does not cover its expected components")
        receipts.extend(rows)
        for row in rows:
            if row["role"] != "relay":
                filename = row["component_id"] + ".json"
                proofs[filename] = read_proof(directory / filename)
    if hosts != {spec["host"] for spec in expected.values()}:
        raise ValueError("missing host capture")
    identity = {"candidate_commit": bundle["commit"], "manifest_sha256": bundle["manifest_sha256"],
                "release_sequence": bundle["release_sequence"], "signing_key_id": bundle["signing_key_id"],
                "binary_sha256": bundle["assets"]["ocliv-linux-" + expected["relay"]["architecture"]],
                "sbom_actual_sha256": bundle["assets"]["sbom.cdx.json"]}
    converged = all(row["manifest_sha256"] == bundle["manifest_sha256"] for row in receipts)
    doc = dict(identity, receipt_type=GATE, receipt_version=2, ok=converged,
               deployment_id=inventory["deployment_id"], deployment_origin=inventory["deployment_origin"],
               inventory_sha256=wanted_hash, components=receipts,
               version_disposition="converged" if converged else "mixed_versions")
    args.out.mkdir(mode=0o700)
    for name, raw in proofs.items():
        write_private(args.out / name, raw)
    if converged:
        manifest = {"artifacts": {name: {"sha256": digest} for name, digest in bundle["assets"].items()}}
        errors = verify_convergence(doc, identity, inventory["deployment_origin"],
                                    manifest, inventory_raw, args.out)
        if errors:
            raise ValueError("; ".join(errors))
    write_private(args.out / "convergence.json", (json.dumps(doc, indent=2) + "\n").encode())
    return 0 if converged else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("capture", "assemble"))
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--trust", type=Path, default=TRUST_REGISTRY)
    parser.add_argument("--compatible-bundle", action="append", default=[], type=Path)
    parser.add_argument("--proof", action="append", default=[], metavar="COMPONENT=FILE")
    parser.add_argument("--host-capture", action="append", default=[], type=Path)
    parser.add_argument("--out", required=True, type=Path, help="New private evidence directory")
    args = parser.parse_args()
    try:
        raw = args.inventory.read_bytes()
        inventory = checked_json(raw)
        expected = inventory_components(inventory, inventory["deployment_origin"])
        bundle = verify_bundle(args.bundle, args.trust, args.commit)
        if args.mode == "capture":
            additional = [verify_bundle(path, args.trust) for path in args.compatible_bundle]
            capture(args, expected, hashlib.sha256(raw).hexdigest(), [bundle, *additional])
            return 0
        return assemble(args, expected, inventory, raw, bundle)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        print(f"runtime convergence capture failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
