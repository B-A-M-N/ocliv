#!/usr/bin/env python3
"""Production-copy schema migration rehearsal using SQLite's online backup API.

Takes a transactionally consistent read-only online snapshot of a source SQLite
database (never copying raw -wal/-shm files independently), migrates the
snapshot with the candidate `ocliv` binary, verifies SQLite integrity, foreign
keys, full 64-hex canonical semantic digests of security-critical authority
columns, legacy pairing expiration, and full backup/validate/restore with the
first-class `--reset-authority` mutation contract + live relay readiness.

Fail-closed scratch cleanup: verifies complete removal of the temporary
directory containing the copied DB before writing a PASS receipt.

NEVER mutates the source database or touches any running production relay.

Usage:
  rehearse-prod-migration.py --bin /path/to/ocliv --src-db /path/to/ocliv.db \
      [--qualification-receipt qual-receipt.json] [--receipt-out mig-receipt.json]
"""
import argparse, datetime, hashlib, json, os, shutil, socket, sqlite3, subprocess, sys, tempfile, time
import urllib.request

PASS, FAIL = [], []

# First-class --reset-authority transformation contract (versioned for auditability).
# OCL-R30-007: version 2 extends the contract with the V28 machine-identity
# invariants (agent credential identity/digest/mode preservation, lifecycle
# transformation validation, enrollment identity preservation, and the
# unrevoked_agent_credentials / unrevoked_agent_clients reset-to-zero checks).
# The promotion-evidence verifier requires reset_contract_version >= 2 for
# candidates at schema V28+; historical version-1 receipts remain valid
# historical evidence for pre-V28 candidates.
RESET_CONTRACT_VERSION = 2

# Conservative V24 -> V25 default grant scope ceiling (OCL-R15-009).
V24_DEFAULT_GRANT_SCOPES = "mcp:tools offline_access"

INVENTORY_QUERIES = {
    "tenants": ("tenants", "SELECT id, status, quotas_json FROM tenants ORDER BY id"),
    "agent_keys": ("agent_keys", "SELECT id, tenant_id, hex(ed25519_public), status, COALESCE(revoked_at,'') FROM agent_keys ORDER BY id"),
    "leases": ("leases", "SELECT id, tenant_id, agent_key_id, hostname, label, port, access_mode, status, COALESCE(expires_at,'') FROM leases ORDER BY id"),
    "terminal_leases": ("leases", "SELECT id, status, generation, token_generation FROM leases WHERE status IN ('CLOSED','EXPIRED','REVOKED') ORDER BY id"),
    "mcp_publications": ("mcp_publications", "SELECT route_id, tenant_id, owner_key_id, external_host, profile, pub_name, COALESCE(revoked_at,'') FROM mcp_publications ORDER BY route_id"),
    "authz_clients": ("authz_clients", "SELECT id, COALESCE(tenant_id,''), COALESCE(route_id,''), COALESCE(revoked_at,'') FROM authz_clients ORDER BY id"),
    "authz_grants": ("authz_grants", "SELECT client_id, tenant_id, route_id, status, COALESCE(allowed_scopes,'') FROM authz_grants ORDER BY client_id, tenant_id, route_id"),
    "authz_publication_policies": ("authz_publication_policies", "SELECT tenant_id, route_id, purpose, allowed_scopes, revision FROM authz_publication_policies ORDER BY tenant_id, route_id"),
    "authz_revocations": ("authz_revocations", "SELECT jti, client_id, tenant_id, route_id FROM authz_revocations ORDER BY jti"),
    "agent_keys_identity": ("agent_keys", "SELECT id, tenant_id, hex(ed25519_public) FROM agent_keys ORDER BY id"),
    "leases_identity": ("leases", "SELECT id, tenant_id, agent_key_id, hostname, label, port, access_mode, COALESCE(expires_at,'') FROM leases ORDER BY id"),
    "mcp_publications_identity": ("mcp_publications", "SELECT route_id, tenant_id, owner_key_id, external_host, profile, pub_name FROM mcp_publications ORDER BY route_id"),
    "authz_clients_identity": ("authz_clients", "SELECT id, COALESCE(tenant_id,''), COALESCE(route_id,'') FROM authz_clients ORDER BY id"),
    # OCL-R29-012: V28 machine-identity inventory. The secret digest is
    # compared only as an internal invariant (hash-of-hash in the digest
    # summary); it is never written to receipts.
    "agent_credentials_identity": ("authz_agent_credentials", "SELECT id, client_id, tenant_id, route_id, owner_key_id, COALESCE(expires_at,'') FROM authz_agent_credentials ORDER BY id"),
    "agent_credentials_lifecycle": ("authz_agent_credentials", "SELECT id, COALESCE(revoked_at,'') FROM authz_agent_credentials ORDER BY id"),
    "agent_credentials_digest": ("authz_agent_credentials", "SELECT id, secret_hash FROM authz_agent_credentials ORDER BY id"),
    "agent_client_modes": ("authz_clients", "SELECT id, COALESCE(client_mode,'') FROM authz_clients ORDER BY id"),
    "enrollment_lifecycle": ("authz_enrollments", "SELECT id, state, COALESCE(revoked_at,'') FROM authz_enrollments ORDER BY id"),
    # OCL-R30-001: immutable enrollment identity only — state and revocation
    # timestamps are authority state that --reset-authority intentionally
    # withdraws, so the reset comparison uses this inventory instead.
    "enrollment_identity": ("authz_enrollments", "SELECT id, COALESCE(claimed_client_id,'') FROM authz_enrollments ORDER BY id"),
}

MUST_PRESERVE = (
    "tenants",
    "agent_keys_identity",
    "leases_identity",
    "mcp_publications_identity",
    "authz_clients_identity",
    "authz_revocations",
    # OCL-R29-012 / OCL-R30-001: machine identity AND lifecycle/authority
    # state must survive ordinary MIGRATION unchanged. These are compared
    # only for the migration step (M5*); the authority-reset restore step
    # (M10b) intentionally REVOKES lifecycle state, so it compares the
    # RESET_MUST_PRESERVE contract below instead.
    "agent_credentials_identity",
    "agent_credentials_lifecycle",
    "agent_credentials_digest",
    "agent_client_modes",
    "enrollment_lifecycle",
)

# OCL-R30-001: authority-reset preservation contract — immutable identity
# only. Lifecycle revocation timestamps are deliberately rewritten by
# --reset-authority, so they are validated as a TRANSFORMATION (previously
# revoked stay revoked; previously active become revoked; existing
# revocation timestamps are not overwritten) rather than digest equality.
RESET_MUST_PRESERVE = (
    "tenants",
    "agent_keys_identity",
    "leases_identity",
    "mcp_publications_identity",
    "authz_clients_identity",
    "authz_revocations",
    "agent_credentials_identity",
    "agent_credentials_digest",
    "agent_client_modes",
)

RESET_TO_ZERO = {
    "non_revoked_keys": "SELECT COUNT(*) FROM agent_keys WHERE status<>'revoked'",
    "live_leases": "SELECT COUNT(*) FROM leases WHERE status IN ('ACTIVE','RECONNECTING')",
    "unrevoked_publications": "SELECT COUNT(*) FROM mcp_publications WHERE revoked_at IS NULL",
    "unrevoked_authz_clients": "SELECT COUNT(*) FROM authz_clients WHERE revoked_at IS NULL",
    "non_revoked_authz_grants": "SELECT COUNT(*) FROM authz_grants WHERE status<>'revoked'",
    "non_pruned_grant_scopes": "SELECT COUNT(*) FROM authz_grants WHERE COALESCE(allowed_scopes,'')<>'__none__'",
    "privileged_publication_policies": "SELECT COUNT(*) FROM authz_publication_policies WHERE purpose<>'mcp' OR allowed_scopes<>'mcp:tools offline_access'",
    "unrevoked_opaque_refresh": "SELECT COUNT(*) FROM authz_opaque_refresh WHERE revoked_at IS NULL",
    "authz_issuer_keys": "SELECT COUNT(*) FROM authz_issuer_key",
    "unrevoked_access_tokens": "SELECT COUNT(*) FROM access_tokens WHERE revoked_at IS NULL",
    "unrevoked_visitor_sessions": "SELECT COUNT(*) FROM visitor_sessions WHERE revoked_at IS NULL",
    "unconsumed_authz_consents": "SELECT COUNT(*) FROM authz_consent WHERE consumed_at IS NULL",
    "unconsumed_oidc_tx": "SELECT COUNT(*) FROM authz_oidc_tx WHERE consumed_at IS NULL",
    "active_enrollments": "SELECT COUNT(*) FROM authz_enrollments WHERE state <> 'revoked' OR revoked_at IS NULL",
    "enrollment_candidates": "SELECT COUNT(*) FROM authz_enrollment_candidates",
    # OCL-R29-012: V28 authority reset independently verifies the machine
    # credential table — no unrevoked agent credential may survive
    # --reset-authority, and no agent-mode client may remain unrevoked.
    "unrevoked_agent_credentials": "SELECT COUNT(*) FROM authz_agent_credentials WHERE revoked_at IS NULL",
    "unrevoked_agent_clients": "SELECT COUNT(*) FROM authz_clients WHERE client_mode='agent' AND revoked_at IS NULL",
    "active_trust_policies": "SELECT COUNT(*) FROM authz_trust_policies WHERE enabled=1 OR revoked_at IS NULL",
    "active_visitor_policies": "SELECT COUNT(*) FROM authz_visitor_policies WHERE enabled=1 OR revoked_at IS NULL OR client_secret<>''",
}


def check(name, ok, note=""):
    (PASS if ok else FAIL).append(name)
    print(("[PASS]" if ok else "[FAIL]"), name, note, flush=True)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def table_exists(conn, table):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def column_exists(conn, table, column):
    if not table_exists(conn, table):
        return False
    rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return any(r[1] == column for r in rows)


def semantic_digest(conn, table, sql, allow_absent=False):
    """Return full 64-hex canonical sorted SHA-256 digest of security-critical rows."""
    if not table_exists(conn, table):
        if allow_absent:
            return "TABLE_ABSENT"
        raise RuntimeError(f"required table {table!r} is absent from database")
    rows = conn.execute(sql).fetchall()
    canon = "\n".join(json.dumps(list(r), separators=(",", ":")) for r in rows)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest() + f"(n={len(rows)})"


def collect_inventory(db_path, allow_absent=False):
    c = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        inv = {"schema": c.execute("SELECT MAX(v) FROM schema_version").fetchone()[0]}
        for key, (table, sql) in INVENTORY_QUERIES.items():
            # Schema-aware projection for pre-V25 authz_grants (OCL-R15-009):
            # V24 lacks allowed_scopes; project the exact conservative post-V25
            # scope ceiling so before/after comparison verifies both row
            # preservation and conservative scope migration.
            if key == "authz_grants" and table_exists(c, "authz_grants") and not column_exists(c, "authz_grants", "allowed_scopes"):
                if not allow_absent:
                    raise RuntimeError("required column authz_grants.allowed_scopes is absent from V25 database")
                sql = (
                    f"SELECT client_id, tenant_id, route_id, status, '{V24_DEFAULT_GRANT_SCOPES}' "
                    "FROM authz_grants ORDER BY client_id, tenant_id, route_id"
                )
            # OCL-R29-012: pre-V28 sources have no agent credential table.
            # A missing PRE-migration table is NOT equivalent to a missing
            # POST-migration table: on a V28+ database an absent table is a
            # hard error; on a pre-V28 database the digest is recorded as
            # TABLE_ABSENT and the post-migration run must show the table
            # present and initialized empty (digest "(n=0)").
            if key.startswith("agent_credentials"):
                if not table_exists(c, "authz_agent_credentials"):
                    if inv["schema"] >= 28 and not allow_absent:
                        raise RuntimeError("required table authz_agent_credentials is absent from V28+ database")
                    inv[key] = "TABLE_ABSENT"
                    continue
            if key == "agent_client_modes":
                if not table_exists(c, "authz_clients"):
                    inv[key] = "TABLE_ABSENT"
                    continue
                # Pre-V28 clients lack client_mode: project every client as
                # the pre-agent default ("public") so before/after comparison
                # verifies no client silently changed mode.
                if not column_exists(c, "authz_clients", "client_mode"):
                    sql = "SELECT id, 'public' FROM authz_clients ORDER BY id"
            if key in ("enrollment_lifecycle", "enrollment_identity"):
                # OCL-R30-001: pre-V27 sources have no enrollment table —
                # legitimate empty initialization, same semantics as the
                # agent credential table. On a V27+ database an absent table
                # is a hard error.
                if not table_exists(c, "authz_enrollments"):
                    if inv["schema"] >= 27 and not allow_absent:
                        raise RuntimeError("required table authz_enrollments is absent from V27+ database")
                    inv[key] = "TABLE_ABSENT"
                    continue
            inv[key] = semantic_digest(c, table, sql, allow_absent=allow_absent)
        return inv
    finally:
        c.close()


def pick_free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main(argv=None):
    parser = argparse.ArgumentParser(description="Ocliv transactionally consistent migration rehearsal")
    parser.add_argument("--bin", required=True, help="Path to candidate ocliv binary")
    parser.add_argument("--src-db", required=True, help="Path to source ocliv.db (read-only online snapshot)")
    parser.add_argument("--qualification-receipt", default="", help="Strict qualification receipt JSON to bind candidate provenance (required with --production-gate)")
    parser.add_argument("--expected-source-db", default="", help="Expected realpath of production source DB (required with --production-gate, e.g. /var/lib/ocliv/ocliv.db)")
    parser.add_argument("--production-gate", action="store_true", help="Enforce production migration gate (requires --qualification-receipt, --expected-source-db, --receipt-out)")
    parser.add_argument("--receipt-out", default="", help="Path to write provenance-bound JSON receipt (required with --production-gate)")
    args = parser.parse_args(argv)

    if args.production_gate:
        if not args.qualification_receipt:
            raise SystemExit("--production-gate requires --qualification-receipt PATH")
        if not args.expected_source_db:
            raise SystemExit("--production-gate requires --expected-source-db PATH (e.g. /var/lib/ocliv/ocliv.db)")
        if not args.receipt_out:
            raise SystemExit("--production-gate requires --receipt-out PATH")
        if os.path.realpath(args.src_db) != os.path.realpath(args.expected_source_db):
            raise SystemExit(
                f"--production-gate source DB mismatch: src={os.path.realpath(args.src_db)} != expected={os.path.realpath(args.expected_source_db)}"
            )

    ver_res = subprocess.run([args.bin, "version", "--json"], capture_output=True, text=True)
    if ver_res.returncode != 0:
        print("FAIL: candidate binary failed version --json:", ver_res.stderr, file=sys.stderr)
        sys.exit(1)
    ver_info = json.loads(ver_res.stdout)
    cand_commit = ver_info.get("build_commit") or ver_info.get("commit") or ""
    expected_schema = int(ver_info["schema_version"])
    bin_sha = sha256_file(args.bin)

    bound_provenance = {}
    if args.qualification_receipt:
        with open(args.qualification_receipt, encoding="utf-8") as qf:
            qr = json.load(qf)
        errs = []
        if qr.get("mode") != "strict-production":
            errs.append(f"mode={qr.get('mode')!r} != 'strict-production'")
        if qr.get("ok") is not True:
            errs.append(f"ok={qr.get('ok')!r}")
        if qr.get("skip_count") != 0:
            errs.append(f"skip_count={qr.get('skip_count')!r}")
        if qr.get("ephemeral_state_retained") is not False:
            errs.append(f"ephemeral_state_retained={qr.get('ephemeral_state_retained')!r}")
        if qr.get("candidate_commit") != cand_commit:
            errs.append(f"commit mismatch: receipt={qr.get('candidate_commit')} bin={cand_commit}")
        if qr.get("qual_binary_sha256") != bin_sha:
            errs.append(f"binary sha256 mismatch: receipt={qr.get('qual_binary_sha256')} bin={bin_sha}")
        if errs:
            raise SystemExit("FAIL: --qualification-receipt validation failed: " + "; ".join(errs))
        bound_provenance = {
            "qualification_receipt": os.path.realpath(args.qualification_receipt),
            "manifest_sha256": qr.get("manifest_sha256", ""),
            "release_sequence": qr.get("release_sequence"),
            "signing_key_id": qr.get("signing_key_id", ""),
            "sbom_actual_sha256": qr.get("sbom_actual_sha256", ""),
        }

    work = tempfile.mkdtemp(prefix="ocliv-mig-rehearsal-")
    os.chmod(work, 0o700)
    receipt_data = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "production_gate": bool(args.production_gate),
        "reset_contract_version": RESET_CONTRACT_VERSION,
        "candidate_commit": cand_commit,
        "binary_sha256": bin_sha,
        "expected_schema": expected_schema,
        "src_db": os.path.realpath(args.src_db),
        "source_db_realpath": os.path.realpath(args.src_db),
    }
    receipt_data.update(bound_provenance)

    cleanup_ok = False
    cleanup_err = ""
    try:
        copy_dir = os.path.join(work, "data")
        os.makedirs(copy_dir, mode=0o700)
        dst_db = os.path.join(copy_dir, "ocliv.db")

        src_conn = sqlite3.connect(f"file:{args.src_db}?mode=ro", uri=True)
        src_journal_mode = src_conn.execute("PRAGMA journal_mode").fetchone()[0]
        src_schema = src_conn.execute("SELECT MAX(v) FROM schema_version").fetchone()[0]
        dst_conn = sqlite3.connect(dst_db)
        src_conn.backup(dst_conn)
        dst_conn.close()
        src_conn.close()
        os.chmod(dst_db, 0o600)

        snap_sha = sha256_file(dst_db)
        receipt_data["src_journal_mode"] = src_journal_mode
        receipt_data["src_schema"] = src_schema
        receipt_data["snapshot_sha256"] = snap_sha
        print(f"SNAPSHOT: src_journal_mode={src_journal_mode} src_schema=V{src_schema} sha256={snap_sha}", flush=True)

        before = collect_inventory(dst_db, allow_absent=(src_schema < expected_schema))
        receipt_data["pre_migration"] = before
        print("PRE-MIGRATION:", json.dumps(before), flush=True)

        mig = subprocess.run([args.bin, "relay", "pending", "--data", copy_dir], capture_output=True, text=True)
        check("M1: candidate binary opens and migrates online snapshot cleanly", mig.returncode == 0, f"rc={mig.returncode} {mig.stderr[:120]}")

        after = collect_inventory(dst_db, allow_absent=False)
        receipt_data["post_migration"] = after
        print("POST-MIGRATION:", json.dumps(after), flush=True)
        check(f"M2: schema reached V{expected_schema} with all required tables present",
              after["schema"] == expected_schema and all(v != "TABLE_ABSENT" for v in after.values()),
              f"got={after['schema']}")
        check("M3: semantic digests of tenants/keys/leases/publications identical",
              after["tenants"] == before["tenants"]
              and after["agent_keys"] == before["agent_keys"]
              and after["leases"] == before["leases"]
              and after["mcp_publications"] == before["mcp_publications"],
              f"tenants={after['tenants'][:16]} keys={after['agent_keys'][:16]}")
        check("M4: terminal lease tombstones preserved identically",
              after["terminal_leases"] == before["terminal_leases"],
              f"tombstones={after['terminal_leases'][:16]}")
        check("M5: OAuth clients, grants & revocations preserved identically",
              after["authz_clients"] == before["authz_clients"]
              and after["authz_grants"] == before["authz_grants"]
              and after["authz_revocations"] == before["authz_revocations"],
              f"grants={after['authz_grants'][:16]} revocations={after['authz_revocations'][:16]}")

        # OCL-R29-012: V28 machine-identity migration checks. For a pre-V28
        # source the credential table must be initialized EMPTY; for a V28
        # source the identity, lifecycle, and digest inventories must be
        # preserved exactly.
        pre_v28 = int(before.get("schema", 0)) < 28
        if pre_v28:
            check("M5b: pre-V28 source -> V28 initializes agent credential inventory EMPTY",
                  after.get("agent_credentials_identity", "").endswith("(n=0)")
                  and after.get("agent_credentials_lifecycle", "").endswith("(n=0)")
                  and after.get("agent_credentials_digest", "").endswith("(n=0)"),
                  f"identity={after.get('agent_credentials_identity', '?')[:24]}")
        else:
            check("M5b: V28 source -> V28 preserves agent credential identity, lifecycle, and digests",
                  after["agent_credentials_identity"] == before["agent_credentials_identity"]
                  and after["agent_credentials_lifecycle"] == before["agent_credentials_lifecycle"]
                  and after["agent_credentials_digest"] == before["agent_credentials_digest"],
                  f"creds={after['agent_credentials_identity'][:24]}")
        check("M5c: agent client modes preserved identically",
              after["agent_client_modes"] == before["agent_client_modes"],
              f"modes={after['agent_client_modes'][:16]}")
        # OCL-R30-001: pre-V27 sources have no enrollment table; the migrated
        # database correctly initializes it EMPTY. Compare like-for-like:
        # TABLE_ABSENT before == empty digest after.
        pre_v27 = int(before.get("schema", 0)) < 27
        if pre_v27:
            check("M5d: pre-V27 source -> V28 initializes enrollment inventory EMPTY",
                  after.get("enrollment_lifecycle", "").endswith("(n=0)")
                  and after.get("enrollment_identity", "").endswith("(n=0)"),
                  f"enrollments={after.get('enrollment_lifecycle', '?')[:24]}")
        else:
            check("M5d: enrollment lifecycle preserved identically",
                  after["enrollment_lifecycle"] == before["enrollment_lifecycle"]
                  and after["enrollment_identity"] == before["enrollment_identity"],
                  f"enrollments={after['enrollment_lifecycle'][:16]}")

        c = sqlite3.connect(dst_db)
        ic = c.execute("PRAGMA integrity_check").fetchone()[0]
        fk = c.execute("PRAGMA foreign_key_check").fetchall()
        legacy_unpolled = c.execute("SELECT COUNT(*) FROM pairing_requests WHERE status='pending' AND poll_verifier IS NULL").fetchone()[0]
        dup_pending = c.execute("SELECT COUNT(*) FROM (SELECT key_id FROM pairing_requests WHERE status='pending' GROUP BY key_id HAVING COUNT(*)>1)").fetchone()[0]
        c.close()
        check("M6: PRAGMA integrity_check ok", ic == "ok", ic)
        check("M7: PRAGMA foreign_key_check empty", len(fk) == 0, str(fk[:3]))
        check("M8: zero unpollable legacy pending pairing rows", legacy_unpolled == 0, f"count={legacy_unpolled}")
        check("M9: at most one pending pairing row per key_id", dup_pending == 0, f"dups={dup_pending}")

        bak = os.path.join(work, "migrated.db")
        r_bak = subprocess.run([args.bin, "relay", "backup", "--data", copy_dir, "--out", bak], capture_output=True, text=True)
        r_val = subprocess.run([args.bin, "relay", "validate-backup", "--in", bak], capture_output=True, text=True)
        rst_dir = os.path.join(work, "restored")
        os.makedirs(rst_dir, mode=0o700)
        r_rst = subprocess.run([args.bin, "relay", "restore", "--data", rst_dir, "--in", bak, "--reset-authority", "--relay-stopped"], capture_output=True, text=True)
        rst_db = os.path.join(rst_dir, "ocliv.db")
        rc_ok = r_bak.returncode == 0 and r_val.returncode == 0 and r_rst.returncode == 0 and os.path.exists(rst_db)
        check("M10a: backup + validate-backup + restore --reset-authority exit 0", rc_ok, f"bak={r_bak.returncode} val={r_val.returncode} rst={r_rst.returncode}")

        if rc_ok:
            rc_conn = sqlite3.connect(f"file:{rst_db}?mode=ro", uri=True)
            r_ic = rc_conn.execute("PRAGMA integrity_check").fetchone()[0]
            r_fk = rc_conn.execute("PRAGMA foreign_key_check").fetchall()
            r_sv = rc_conn.execute("SELECT MAX(v) FROM schema_version").fetchone()[0]
            reset_counts = {name: rc_conn.execute(sql).fetchone()[0] for name, sql in RESET_TO_ZERO.items()}
            rc_conn.close()
            rst_inv = collect_inventory(rst_db, allow_absent=False)
            # OCL-R30-001: the reset contract compares IMMUTABLE IDENTITY
            # only (RESET_MUST_PRESERVE); lifecycle state is validated as a
            # TRANSFORMATION below because --reset-authority intentionally
            # revokes previously active authority records.
            preserved_diffs = [k for k in RESET_MUST_PRESERVE if rst_inv[k] != after[k]]
            # Lifecycle transformation validation: query the restored
            # lifecycle rows and verify the semantics, not digest equality.
            rc2 = sqlite3.connect(f"file:{rst_db}?mode=ro", uri=True)
            rst_ac = rc2.execute(
                "SELECT id, COALESCE(revoked_at,'') FROM authz_agent_credentials ORDER BY id"
            ).fetchall() if table_exists(rc2, "authz_agent_credentials") else []
            rst_enr = rc2.execute(
                "SELECT id, state, COALESCE(revoked_at,'') FROM authz_enrollments ORDER BY id"
            ).fetchall() if table_exists(rc2, "authz_enrollments") else []
            rc2.close()
            # Parse the pre-reset lifecycle inventories from the migrated DB.
            mig2 = sqlite3.connect(dst_db)
            mig_ac = mig2.execute(
                "SELECT id, COALESCE(revoked_at,'') FROM authz_agent_credentials ORDER BY id"
            ).fetchall() if table_exists(mig2, "authz_agent_credentials") else []
            mig_enr = mig2.execute(
                "SELECT id, state, COALESCE(revoked_at,'') FROM authz_enrollments ORDER BY id"
            ).fetchall() if table_exists(mig2, "authz_enrollments") else []
            mig2.close()
            mig_ac_revoked = {rid: rts for rid, rts in mig_ac if rts != ""}
            rst_ac_by_id = dict(rst_ac)
            lifecycle_ok = True
            lifecycle_notes = []
            # 1. Previously revoked credentials remain revoked, with their
            #    original revocation timestamp NOT overwritten.
            for rid, rts in mig_ac_revoked.items():
                rst_ts = rst_ac_by_id.get(rid)
                if rst_ts is None:
                    lifecycle_ok = False
                    lifecycle_notes.append(f"revoked credential {rid} missing after reset")
                elif rst_ts != rts:
                    lifecycle_ok = False
                    lifecycle_notes.append(f"credential {rid} revocation timestamp rewritten")
            # 2. Every credential row exists (tombstones + identities preserved).
            if len(rst_ac) < len(mig_ac):
                lifecycle_ok = False
                lifecycle_notes.append(f"credential rows lost: {len(mig_ac)} -> {len(rst_ac)}")
            # 3. Enrollment state: previously revoked enrollments stay revoked;
            #    no active (non-revoked) enrollment survives the reset (the
            #    RESET_TO_ZERO matrix independently counts this to zero).
            mig_enr_revoked = {rid: rts for rid, _s, rts in mig_enr if rts != ""}
            rst_enr_by_id = {rid: (s, rts) for rid, s, rts in rst_enr}
            for rid, rts in mig_enr_revoked.items():
                rst_row = rst_enr_by_id.get(rid)
                if rst_row is None:
                    lifecycle_ok = False
                    lifecycle_notes.append(f"revoked enrollment {rid} missing after reset")
                elif rst_row[1] != rts:
                    lifecycle_ok = False
                    lifecycle_notes.append(f"enrollment {rid} revocation timestamp rewritten")
            if len(rst_enr) < len(mig_enr):
                lifecycle_ok = False
                lifecycle_notes.append(f"enrollment rows lost: {len(mig_enr)} -> {len(rst_enr)}")
            receipt_data["post_restore_reset_authority"] = {
                "reset_contract_version": RESET_CONTRACT_VERSION,
                "inventory": rst_inv,
                "preserved_diffs": preserved_diffs,
                "lifecycle_notes": lifecycle_notes,
                "reset_counts": reset_counts,
            }

            unchanged_ok = len(preserved_diffs) == 0
            reset_ok = all(v == 0 for v in reset_counts.values())
            check("M10b: restored DB full --reset-authority contract (unchanged identities + lifecycle transformation + all authority revoked)",
                  r_ic == "ok" and len(r_fk) == 0 and r_sv == expected_schema and unchanged_ok and reset_ok and lifecycle_ok,
                  f"ic={r_ic} sv={r_sv} preserved_diffs={preserved_diffs} lifecycle={lifecycle_notes} reset_counts={reset_counts}")

            lport = pick_free_port()
            hport = pick_free_port()
            rlog = open(os.path.join(work, "restored-relay.log"), "w", encoding="utf-8")
            rproc = subprocess.Popen(
                [args.bin, "relay", "serve", f"--listen=127.0.0.1:{lport}", "--domain=rehearsal.local",
                 "--relay-host=127.0.0.1", "--data=" + rst_dir, f"--health-listen=127.0.0.1:{hport}"],
                stdout=rlog, stderr=subprocess.STDOUT,
            )
            ready_ok = False
            try:
                for _ in range(50):
                    try:
                        if urllib.request.urlopen(f"http://127.0.0.1:{hport}/health/ready", timeout=1).status == 200:
                            ready_ok = True
                            break
                    except Exception:
                        if rproc.poll() is not None:
                            break
                        time.sleep(0.1)
            finally:
                rproc.terminate()
                try:
                    rproc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    rproc.kill()
                rlog.close()
            check("M10c: candidate relay boots and reports /health/ready 200 on restored DB", ready_ok)
    finally:
        # Fail-closed scratch cleanup: prove removal without ignore_errors.
        try:
            shutil.rmtree(work)
            cleanup_ok = not os.path.exists(work)
        except Exception as exc:
            cleanup_ok = False
            cleanup_err = str(exc)

    if not cleanup_ok:
        check("M11: fail-closed scratch directory removal", False, f"work={work} err={cleanup_err}")

    receipt_data["scratch_cleanup_ok"] = cleanup_ok
    receipt_data["scratch_retained"] = not cleanup_ok
    receipt_data["pass_count"] = len(PASS)
    receipt_data["fail_count"] = len(FAIL)
    receipt_data["failed"] = FAIL
    receipt_data["ok"] = (len(FAIL) == 0) and cleanup_ok
    if args.receipt_out:
        with open(args.receipt_out, "w", encoding="utf-8") as rf:
            json.dump(receipt_data, rf, indent=2)

    print(f"\n== MIGRATION REHEARSAL SUMMARY ==\nPASS {len(PASS)}\nFAIL {len(FAIL)} {FAIL}")
    if FAIL or not cleanup_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
