package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestV29MigrationRetainsLegacyObservationWithoutProof(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v28.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Exec(schemaV1); err != nil {
		t.Fatal(err)
	}
	migrations := []string{
		schemaV2, schemaV3, schemaV4, schemaV5, schemaV6, schemaV7, schemaV8,
		schemaV9, schemaV10, schemaV11, schemaV12, schemaV13, schemaV14,
		schemaV15, schemaV16, schemaV17, schemaV18, schemaV19, schemaV20,
		schemaV21, schemaV22, schemaV23, schemaV24, schemaV25, schemaV26,
		schemaV27, schemaV28,
	}
	for i, migration := range migrations {
		if err := applyMigration(raw, i+2, migration); err != nil {
			t.Fatalf("fixture migration V%d: %v", i+2, err)
		}
	}
	if _, err := raw.Exec(`
		INSERT INTO mcp_host_observations (tenant_id,route_id,canonical_url,
		  publication_generation,stage,observed_at,mcp_op_kind)
		VALUES ('tenant','route','https://example.test/r/route/mcp',3,
		  'CLIENT_MCP_OBSERVED',?,'tools/call')`, utcNow()); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version, publication, publisher, validated, succeeded int
	var op, outcome string
	if err := db.SQL().QueryRow(`SELECT MAX(v) FROM schema_version`).Scan(&version); err != nil || version != 29 {
		t.Fatalf("migrated schema=%d: %v", version, err)
	}
	if err := db.SQL().QueryRow(`SELECT publication_generation,publisher_generation,
		protocol_validated,application_succeeded,mcp_op_kind,terminal_outcome
		FROM mcp_host_observations WHERE tenant_id='tenant' AND route_id='route'`).
		Scan(&publication, &publisher, &validated, &succeeded, &op, &outcome); err != nil {
		t.Fatal(err)
	}
	if publication != 3 || op != "tools/call" || publisher != 0 || validated != 0 || succeeded != 0 || outcome != "" {
		t.Fatalf("unexpected migrated observation: publication=%d publisher=%d protocol=%d app=%d op=%q outcome=%q",
			publication, publisher, validated, succeeded, op, outcome)
	}
}
