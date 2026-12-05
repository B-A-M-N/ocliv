#!/usr/bin/env python3
"""Regression tests for scripts/qualification/rehearse-prod-migration.py (OCL-R15-009).

Verifies schema-aware inventory collection against an actual V24 SQLite fixture
lacking authz_grants.allowed_scopes and authz_publication_policies, and verifies
that conservative V25 migration matches the projected pre-V25 digest.
"""
import importlib.util
import os
import sqlite3
import tempfile
import unittest

SCRIPT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rehearse-prod-migration.py")
SPEC = importlib.util.spec_from_file_location("rehearse_prod_migration", SCRIPT_PATH)
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def create_v24_fixture(path):
    c = sqlite3.connect(path)
    c.executescript(
        """
        CREATE TABLE schema_version(v INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
        INSERT INTO schema_version(v, applied_at) VALUES(24, '2026-01-01T00:00:00Z');
        CREATE TABLE tenants(id TEXT PRIMARY KEY, status TEXT NOT NULL, quotas_json TEXT NOT NULL);
        INSERT INTO tenants VALUES('t1', 'active', '{}');
        CREATE TABLE agent_keys(id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, ed25519_public BLOB NOT NULL, status TEXT NOT NULL, revoked_at TEXT);
        INSERT INTO agent_keys VALUES('k1', 't1', X'00112233', 'active', NULL);
        CREATE TABLE leases(id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, agent_key_id TEXT NOT NULL, hostname TEXT NOT NULL, label TEXT NOT NULL, port INTEGER NOT NULL, access_mode TEXT NOT NULL, status TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1, token_generation INTEGER NOT NULL DEFAULT 0, expires_at TEXT);
        CREATE TABLE mcp_publications(route_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, owner_key_id TEXT NOT NULL, external_host TEXT NOT NULL, profile TEXT NOT NULL, pub_name TEXT NOT NULL, revoked_at TEXT);
        CREATE TABLE authz_clients(id TEXT PRIMARY KEY, tenant_id TEXT, route_id TEXT, revoked_at TEXT);
        INSERT INTO authz_clients VALUES('c1', 't1', 'r1', NULL);
        CREATE TABLE authz_grants(client_id TEXT NOT NULL, tenant_id TEXT NOT NULL, route_id TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY(client_id, tenant_id, route_id));
        INSERT INTO authz_grants VALUES('c1', 't1', 'r1', 'active');
        CREATE TABLE authz_revocations(jti TEXT PRIMARY KEY, client_id TEXT NOT NULL, tenant_id TEXT NOT NULL, route_id TEXT NOT NULL);
        """
    )
    c.commit()
    c.close()


class TestV24MigrationInventory(unittest.TestCase):
    def test_v24_source_projects_conservative_scopes_and_matches_v25(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "v24.db")
            create_v24_fixture(db)

            # V24 inventory with allow_absent=True must NOT fail on missing allowed_scopes.
            before = MOD.collect_inventory(db, allow_absent=True)
            self.assertEqual(before["schema"], 24)
            self.assertEqual(before["authz_publication_policies"], "TABLE_ABSENT")
            self.assertTrue(before["authz_grants"].endswith("(n=1)"))

            # Without allow_absent, a V24 DB missing allowed_scopes must fail closed.
            with self.assertRaises(RuntimeError):
                MOD.collect_inventory(db, allow_absent=False)

            # Simulate V25 conservative migration.
            c = sqlite3.connect(db)
            c.executescript(
                """
                ALTER TABLE authz_grants ADD COLUMN allowed_scopes TEXT NOT NULL DEFAULT 'mcp:tools offline_access';
                CREATE TABLE authz_publication_policies(tenant_id TEXT NOT NULL, route_id TEXT NOT NULL, purpose TEXT NOT NULL, allowed_scopes TEXT NOT NULL, revision INTEGER NOT NULL, PRIMARY KEY(tenant_id, route_id));
                INSERT INTO schema_version(v, applied_at) VALUES(25, '2026-01-02T00:00:00Z');
                """
            )
            c.commit()
            c.close()

            after = MOD.collect_inventory(db, allow_absent=False)
            self.assertEqual(after["schema"], 25)
            # Pre-V25 conservative projection MUST match actual persisted V25 scopes!
            self.assertEqual(after["authz_grants"], before["authz_grants"])
            self.assertNotEqual(after["authz_publication_policies"], "TABLE_ABSENT")

            # If a grant were erroneously escalated to ocliv:write during migration,
            # the digest comparison MUST detect it!
            c = sqlite3.connect(db)
            c.execute("UPDATE authz_grants SET allowed_scopes='mcp:tools ocliv:write offline_access'")
            c.commit()
            c.close()
            escalated = MOD.collect_inventory(db, allow_absent=False)
            self.assertNotEqual(escalated["authz_grants"], before["authz_grants"])


if __name__ == "__main__":
    unittest.main()
