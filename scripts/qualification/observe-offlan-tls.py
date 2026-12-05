#!/usr/bin/env python3
"""Collect trusted TLS and MCP evidence from an independent single-host test network."""

import argparse
import datetime
import getpass
import hashlib
import http.client
import ipaddress
import json
import os
import pathlib
import re
import runpy
import secrets
import ssl
import sys


HERE = pathlib.Path(__file__).resolve().parent
MAX_RESPONSE = 64 * 1024


def probe(origin, route, request, key=None):
    context = ssl.create_default_context()
    conn = http.client.HTTPSConnection(origin, context=context, timeout=15)
    try:
        conn.connect()
        cert = conn.sock.getpeercert()
        fingerprint = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        peer = {"verify_result": 0, "insecure_skip_verify": context.verify_mode != ssl.CERT_REQUIRED,
                "hostname_checked_by_tls": context.check_hostname, "certificate_sha256": fingerprint,
                "subject_alt_names": [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"],
                "address": conn.sock.getpeername()[0]}
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   "X-Ocliv-Qualification-Probe": request["id"]}
        if key:
            headers["Authorization"] = "Bearer " + key
        conn.request("POST", route, body=json.dumps(request), headers=headers)
        response = conn.getresponse()
        if not key or response.status != 200:
            return response.status, peer, False
        return response.status, peer, read_initialize(response, request)
    finally:
        conn.close()


def read_initialize(response, request):
    content_type = response.getheader("Content-Type", "").partition(";")[0].strip()
    if content_type == "application/json":
        raw = response.read(MAX_RESPONSE + 1)
        return len(raw) <= MAX_RESPONSE and initialize_result(raw, request)
    if content_type == "text/event-stream":
        remaining = MAX_RESPONSE
        event = []
        while remaining > 0:
            line = response.readline(remaining + 1)
            remaining -= len(line)
            if not line or remaining < 0:
                return False
            if line in (b"\n", b"\r\n"):
                if event and initialize_result(b"\n".join(event), request):
                    return True
                event.clear()
            elif line.startswith(b"data:"):
                event.append(line[5:].lstrip(b" ").rstrip(b"\r\n"))
    return False


def initialize_result(raw, request):
    try:
        message = json.loads(raw)
    except (ValueError, UnicodeError):
        return False
    if (not isinstance(message, dict) or message.get("jsonrpc") != "2.0"
            or message.get("id") != request["id"] or "error" in message):
        return False
    result = message.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("capabilities"), dict):
        return False
    identity = result.get("serverInfo")
    return (result.get("protocolVersion") == request["params"]["protocolVersion"]
            and isinstance(identity, dict)
            and all(isinstance(identity.get(key), str) and identity[key].strip() for key in ("name", "version")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-host", required=True)
    parser.add_argument("--candidate-proxy-target", required=True)
    parser.add_argument("--route-id", required=True)
    parser.add_argument("--caddyfile", required=True, type=pathlib.Path)
    parser.add_argument("--bundle", required=True, type=pathlib.Path)
    parser.add_argument("--arch", required=True, choices=("arm64", "amd64"))
    parser.add_argument("--observed-source-public-ip", required=True, type=ipaddress.ip_address)
    parser.add_argument("--observed-deployment-egress-ip", required=True, type=ipaddress.ip_address)
    parser.add_argument("--tested-from", required=True, help="Operator-observed independent device and network")
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()
    source_ip, deployment_ip = args.observed_source_public_ip, args.observed_deployment_egress_ip
    if (any(not ip.is_global or ip.is_multicast for ip in (source_ip, deployment_ip))
            or source_ip.version != deployment_ip.version or source_ip == deployment_ip):
        parser.error("use separately measured, different public egress addresses of the same IP family")
    if (not re.fullmatch(r"[A-Za-z0-9.-]+", args.candidate_host)
            or not re.fullmatch(r"[A-Za-z0-9_-]+", args.route_id) or not args.tested_from.strip()):
        parser.error("supply the exact candidate hostname, publication route ID, and independent test network")
    if args.out.exists():
        parser.error("output already exists")
    if any(os.environ.get(name) for name in ("SSL_CERT_FILE", "SSL_CERT_DIR", "SSLKEYLOGFILE")):
        parser.error("use the system trust store with TLS session key logging disabled")

    verifier = runpy.run_path(str(HERE / "verify-promotion-evidence.py"))
    errors = []
    manifest = verifier["_verify_signed_manifest"](args.bundle / "release-manifest.json",
        args.bundle / "release-manifest.json.sig", HERE / "../../internal/installer/release-trust.json", errors)
    mode, config_sha, config_hosts = verifier["inspect_edge_config"](
        args.caddyfile, errors, args.candidate_host, args.candidate_proxy_target)
    if errors:
        parser.error("; ".join(errors))
    if mode != "single-host":
        parser.error("this collector requires the deployed single-host topology")
    artifact = manifest.get("artifacts", {}).get("ocliv-linux-" + args.arch, {}).get("sha256")
    sbom_sha = hashlib.sha256((args.bundle / "sbom.cdx.json").read_bytes()).hexdigest()
    if not artifact or sbom_sha != manifest.get("sbom", {}).get("sha256"):
        parser.error("signed artifact or matching SBOM is missing")

    path = f"/r/{args.route_id}/mcp"
    request = {"jsonrpc": "2.0", "id": secrets.token_hex(16), "method": "initialize",
               "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                          "clientInfo": {"name": "ocliv-offlan-evidence", "version": "1"}}}
    denied, denied_peer, _ = probe(args.candidate_host, path, request)
    if denied != 401:
        parser.error(f"expected HTTP 401 without authorization, received {denied}")
    if ipaddress.ip_address(denied_peer["address"]).version != args.observed_source_public_ip.version:
        parser.error("the candidate connection used a different IP family from the egress measurement")
    if not sys.stdin.isatty():
        parser.error("run in a terminal to enter the disposable candidate agent key privately")
    key = getpass.getpass("Disposable candidate agent key: ").strip()
    if not key:
        parser.error("agent key is required")
    allowed, allowed_peer, initialized = probe(args.candidate_host, path, request, key)
    if (allowed != 200 or not initialized or denied_peer["certificate_sha256"] != allowed_peer["certificate_sha256"]
            or allowed_peer["address"] != denied_peer["address"]):
        parser.error(f"authorized MCP initialize or peer continuity failed (HTTP {allowed})")

    evidence = {"edge_config_sha256": config_sha, "origin_host": args.candidate_host, "tested_from": args.tested_from,
                "source_public_ip": str(args.observed_source_public_ip),
                "deployment_lan_egress_ip": str(args.observed_deployment_egress_ip),
                "network_evidence_source": "operator-attested independent egress measurements",
                "network_operator_attested_fields": ["source_public_ip", "deployment_lan_egress_ip", "tested_from"],
                "probe_id": request["id"], "candidate_ingress_correlation": "not_observed",
                "tls_peer": allowed_peer, "canonical_path_mcp_endpoint": path,
                "route": {"route_id": args.route_id, "path": path, "unauthorized_status": denied,
                          "authorized_status": allowed, "authorized_initialize_validated": initialized,
                          "exact_path_preserved": True}}
    receipt = {
        "system_trust_verified": all(p["verify_result"] == 0 and not p["insecure_skip_verify"] for p in (denied_peer, allowed_peer)),
        "insecure_tls_disabled": not denied_peer["insecure_skip_verify"] and not allowed_peer["insecure_skip_verify"],
        "hostname_verified": denied_peer["hostname_checked_by_tls"] and allowed_peer["hostname_checked_by_tls"],
        "off_lan": source_ip != deployment_ip,
        "exact_route_access_verified": denied == 401 and allowed == 200 and initialized,
    }
    receipt["ok"] = all(receipt.values())
    receipt.update(receipt_type="offlan-trusted-tls", receipt_version=2,
                   observed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                   candidate_commit=manifest["commit"], release_sequence=manifest["release_sequence"],
                   manifest_sha256=manifest["_sha256"], signing_key_id=manifest["signing_key_id"],
                   binary_sha256=artifact, sbom_actual_sha256=sbom_sha, edge_mode=mode,
                   canonical_path_mcp_verified=mode == "single-host" and receipt["exact_route_access_verified"],
                   evidence=evidence)
    verifier["_validate_tls_evidence"](receipt, mode, config_sha, config_hosts, args.candidate_host, errors)
    if errors:
        parser.error("; ".join(errors))
    with os.fdopen(os.open(args.out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as output:
        json.dump(receipt, output, indent=2)
        output.write("\n")
    print("OFFLAN_TLS_OBSERVATION_RECORDED", args.out)


if __name__ == "__main__":
    main()
