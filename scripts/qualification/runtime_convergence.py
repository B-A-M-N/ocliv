"""Validate complete deployment convergence against an independent inventory and original proofs."""

import datetime
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit

GATE = "mixed_component_runtime_convergence"
IDENTITY = ("candidate_commit", "binary_sha256", "manifest_sha256", "release_sequence",
            "signing_key_id", "sbom_actual_sha256")
COMPONENT_ID = re.compile(r"[a-z][a-z0-9-]{0,79}")
UNIT = re.compile(r"[A-Za-z0-9_.@-]+\.service")
SHA256 = re.compile(r"[0-9a-f]{64}")
INVOCATION = re.compile(r"[0-9a-f]{32}")
MAX_SAMPLE_AGE = datetime.timedelta(hours=1)
MAX_WINDOW = datetime.timedelta(minutes=10)


def checked_json(raw):
    def pairs(items):
        row = {}
        for key, value in items:
            if key in row:
                raise ValueError(f"duplicate JSON member {key}")
            row[key] = value
        return row

    doc = json.loads(raw, object_pairs_hook=pairs)
    if not isinstance(doc, dict):
        raise ValueError("expected a JSON object")
    return doc


def positive(value):
    return type(value) is int and value > 0


def matches(pattern, value):
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def observed_time(value):
    timestamp = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timestamp.utcoffset() is None:
        raise ValueError("observation timestamp lacks time zone")
    return timestamp


def inventory_components(inventory, origin):
    if (inventory.get("inventory_version") != 1 or inventory.get("deployment_origin") != origin
            or not origin or not isinstance(inventory.get("deployment_id"), str)
            or not inventory["deployment_id"].strip()
            or not isinstance(inventory.get("components"), list)):
        raise ValueError("invalid independent deployment inventory")
    components = {}
    for row in inventory["components"]:
        if not isinstance(row, dict):
            raise ValueError("component inventory entry must be an object")
        ident, role = row.get("component_id"), row.get("role")
        if (not matches(COMPONENT_ID, ident) or ident in components
                or role not in ("relay", "publisher", "backend")
                or ((ident == "relay") != (role == "relay"))
                or not isinstance(row.get("host"), str) or not row["host"].strip()
                or row.get("manager") not in ("system", "user")
                or not matches(UNIT, row.get("unit"))
                or row.get("architecture") not in ("arm64", "amd64")):
            raise ValueError("invalid or duplicate inventory component")
        if role != "relay":
            required = ("publication_id", "public_url", "service_id", "service_name", "profile")
            if not all(isinstance(row.get(key), str) and row[key].strip() for key in required):
                raise ValueError(f"{ident}: incomplete service identity")
            url = urlsplit(row["public_url"])
            if (url.scheme != "https" or url.hostname != origin or url.username or url.password
                    or url.query or url.fragment or url.path != f"/r/{row['publication_id']}/mcp"
                    or not positive(row.get("desired_generation"))):
                raise ValueError(f"{ident}: invalid expected URL or generation")
        components[ident] = row
    roles = [row["role"] for row in components.values()]
    if roles.count("relay") != 1 or roles.count("publisher") < 2 or "backend" not in roles:
        raise ValueError("inventory lacks a relay, two independent publishers, or a managed backend")
    if len({(s["host"], s["manager"], s["unit"]) for s in components.values()}) != len(components):
        raise ValueError("expected inventory reuses a systemd unit")
    for row in components.values():
        if row["role"] == "backend":
            binding = ("host", "publication_id", "public_url", "service_id", "service_name", "profile",
                       "desired_generation")
            if not any(p["role"] == "publisher" and all(p.get(key) == row[key] for key in binding)
                       for p in components.values()):
                raise ValueError("backend has no matching publisher in the independent inventory")
    return components


def proof_matches(spec, observed, path, sample_time):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("original generation proof must be a regular file")
        raw = handle.read(65537)
    if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != observed.get("generation_proof_sha256"):
        raise ValueError("original generation proof digest mismatch")
    proof = checked_json(raw)
    wanted = {
        "schema_version": 2,
        "service_id": spec["service_id"],
        "service_name": spec["service_name"],
        "profile": spec["profile"],
        "role": spec["role"],
        "publication_id": spec["publication_id"],
        "config_generation": spec["desired_generation"],
        "pid": observed["pid"],
        "process_start_id": str(observed["process_start_ticks"]),
        "invocation_id": observed["systemd_invocation_id"],
    }
    if (any(proof.get(k) != value for k, value in wanted.items())
            or not positive(proof.get("pid")) or not positive(proof.get("config_generation"))
            or not matches(SHA256, proof.get("config_digest"))
            or not isinstance(proof.get("runtime_instance"), str) or not proof["runtime_instance"].strip()
            or observed_time(proof["observed_at"]) > sample_time):
        raise ValueError("original generation proof does not identify the observed process and generation")
    if spec["role"] == "backend":
        child = observed.get("child")
        if (not isinstance(child, dict) or not positive(child.get("pid")) or child["pid"] == observed["pid"]
                or not positive(child.get("process_start_ticks"))
                or child["pid"] != proof.get("child_pid")
                or str(child["process_start_ticks"]) != proof.get("child_start_id")
                or child.get("exec_path") != proof.get("exec_path")
                or not isinstance(child.get("exec_path"), str) or not child["exec_path"].startswith("/")
                or not matches(SHA256, child.get("exe_sha256"))):
            raise ValueError("original backend proof does not match the observed backend child")
    elif (not isinstance(proof.get("session_id"), str) or not proof["session_id"].strip()
          or not positive(proof.get("session_generation"))
          or not isinstance(proof.get("loaded_key_id"), str) or not proof["loaded_key_id"].strip()
          or proof["loaded_key_id"] != proof.get("authenticated_session_key_id")
          or observed_time(proof["attachment_confirmed_at"]) > sample_time):
        raise ValueError("original publisher proof has no matching relay-confirmed attachment")
    return proof["config_digest"]


def verify_convergence(receipt, identity, origin, manifest, inventory_raw, proofs_dir, now=None):
    try:
        return _verify_convergence(receipt, identity, origin, manifest, inventory_raw, proofs_dir, now)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
        return [f"{GATE}: {exc}"]


def _verify_convergence(receipt, identity, origin, manifest, inventory_raw, proofs_dir, now):
    if not inventory_raw or not proofs_dir:
        raise ValueError("supply the independent deployment inventory and original proof directory")
    inventory = checked_json(inventory_raw)
    expected = inventory_components(inventory, origin)
    if (receipt.get("receipt_type") != GATE or receipt.get("receipt_version") != 2
            or receipt.get("ok") is not True or receipt.get("deployment_origin") != origin
            or receipt.get("deployment_id") != inventory["deployment_id"]
            or receipt.get("inventory_sha256") != hashlib.sha256(inventory_raw).hexdigest()
            or any(not identity.get(k) or receipt.get(k) != identity[k] for k in IDENTITY)
            or receipt.get("version_disposition") != "converged"):
        raise ValueError("receipt must bind the independently expected deployment and exact signed release")
    items = receipt.get("components")
    if not isinstance(items, list) or not all(isinstance(row, dict) for row in items):
        raise ValueError("missing observed component inventory")
    components = {row.get("component_id"): row for row in items}
    if len(components) != len(items) or components.keys() != expected.keys():
        raise ValueError("observed component inventory is missing, unexpected or duplicated")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    samples = []
    processes = set()
    invocations = set()
    digests = {}
    for ident, spec in expected.items():
        row = components[ident]
        sample_time = observed_time(row["observed_at"])
        samples.append(sample_time)
        if not now - MAX_SAMPLE_AGE <= sample_time <= now + datetime.timedelta(minutes=1):
            raise ValueError(f"{ident}: process observation is stale or future-dated")
        digest = manifest.get("artifacts", {}).get("ocliv-linux-" + spec["architecture"], {}).get("sha256")
        if (any(row.get(key) != spec[key] for key in ("role", "host", "manager", "unit", "architecture"))
                or row.get("build_commit") != identity["candidate_commit"]
                or row.get("manifest_sha256") != identity["manifest_sha256"]
                or type(row.get("release_sequence")) is not int or row["release_sequence"] != identity["release_sequence"]
                or not matches(SHA256, digest) or row.get("exe_sha256") != digest
                or (spec["role"] == "relay" and digest != identity["binary_sha256"])
                or not positive(row.get("pid")) or not positive(row.get("process_start_ticks"))
                or not matches(INVOCATION, row.get("systemd_invocation_id"))
                or row["systemd_invocation_id"] == "0" * 32
                or row.get("ready") is not True):
            raise ValueError(f"{ident}: running executable, readiness, or process identity does not converge")
        process = (row["host"], row["pid"])
        invocation = (row["host"], row["systemd_invocation_id"])
        if process in processes or invocation in invocations:
            raise ValueError(f"{ident}: duplicate running process identity")
        processes.add(process)
        invocations.add(invocation)
        if spec["role"] == "relay":
            continue
        if (any(row.get(key) != spec[key] for key in ("publication_id", "public_url", "service_id", "desired_generation"))
                or not positive(row.get("applied_generation")) or row["applied_generation"] != spec["desired_generation"]):
            raise ValueError(f"{ident}: publication or applied generation differs from the independent inventory")
        digests[ident] = proof_matches(spec, row, Path(proofs_dir) / (ident + ".json"), sample_time)
    if max(samples) - min(samples) > MAX_WINDOW:
        raise ValueError("component observations do not describe the same observation window")
    for ident, spec in expected.items():
        if spec["role"] == "backend":
            matching = [digests[key] for key, row in expected.items()
                        if row["role"] == "publisher" and row["publication_id"] == spec["publication_id"]]
            if matching != [digests[ident]]:
                raise ValueError(f"{ident}: publisher and backend loaded different service configurations")
    return []
