package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/db/sqlc"
	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// These examples exercise selected effective privileges, not a complete
// admission manifest or a proof of compatibility with arbitrary schemas.
func TestTrafficAccountingEffectivePrivileges(t *testing.T) {
	dir, admin := manifestCluster(t)
	ctx := context.Background()
	name := "traffic_priv_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	schema, role := `"`+name+`"`, `"`+name+`_role"`
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec("CREATE ROLE " + role + " LOGIN")
	exec("CREATE SCHEMA " + schema)
	cfg, err := pgxpool.ParseConfig("host=" + dir + " port=5432 user=ultra_manifest dbname=postgres sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = name
	owner, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := (&DB{Pool: owner}).migrate(ctx); err != nil {
		t.Fatal(err)
	}
	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	exec("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA " + schema + " TO " + role)
	exec("GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA " + schema + " TO " + role)
	cfg.ConnConfig.User = name + "_role"
	worker, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	repo := NewTrafficRepo(&DB{Pool: worker, Queries: sqlc.New(worker)})
	user := uuid.NewString()
	if _, err := owner.Exec(ctx, `INSERT INTO users(uuid,name) VALUES($1,'synthetic')`, user); err != nil {
		t.Fatal(err)
	}
	var account string
	if err := owner.QueryRow(ctx, `SELECT account_id FROM users WHERE uuid=$1`, user).Scan(&account); err != nil {
		t.Fatal(err)
	}
	batch := func() runtimestate.TrafficBatch {
		return runtimestate.TrafficBatch{
			Version:     1,
			NodeID:      uuid.NewString(),
			BatchID:     uuid.NewString(),
			CollectedAt: time.Now().UTC(),
			Samples:     []runtimestate.Sample{{AccountID: account, ExitID: "direct", ExitTag: "direct", UplinkBytes: 10}},
		}
	}
	setDelete := func(v bool) {
		t.Helper()
		if _, err := owner.Exec(ctx, `UPDATE traffic_compaction_state SET allow_delete=$1 WHERE singleton`, v); err != nil {
			t.Fatal(err)
		}
	}
	denied := func(err error) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "42501" {
			t.Fatalf("expected insufficient_privilege, got %v", err)
		}
	}
	for _, allow := range []bool{false, true} {
		setDelete(allow)
		b := batch()
		if err := repo.PreflightBatches(ctx, []runtimestate.TrafficBatch{b}); err != nil {
			t.Fatalf("preflight allow_delete=%v: %v", allow, err)
		}
		if err := repo.RecordBatch(ctx, b); err != nil {
			t.Fatalf("record allow_delete=%v: %v", allow, err)
		}
	}
	var hourly, seen, raw int
	if err := owner.QueryRow(ctx, `SELECT (SELECT count(*) FROM traffic_hourly WHERE user_uuid=$1), (SELECT count(*) FROM traffic_last_seen WHERE user_uuid=$1), (SELECT count(*) FROM traffic_stats WHERE user_uuid=$1 AND compacted)`, user).Scan(&hourly, &seen, &raw); err != nil {
		t.Fatal(err)
	}
	if hourly != 1 || seen != 1 || raw != 1 {
		t.Fatalf("branch effects: hourly=%d last_seen=%d compacted_raw=%d", hourly, seen, raw)
	}
	setDelete(false)
	replay := batch()
	if err := repo.RecordBatch(ctx, replay); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, revoke, grant string }{
		{"membership lock", "INSERT, UPDATE, DELETE ON " + schema + ".quota_exit_membership", "INSERT, UPDATE, DELETE ON " + schema + ".quota_exit_membership"},
		{"batch insert", "INSERT ON " + schema + ".traffic_batches", "INSERT ON " + schema + ".traffic_batches"},
		{"batch select", "SELECT ON " + schema + ".traffic_batches", "SELECT ON " + schema + ".traffic_batches"},
		{"account usage update", "UPDATE ON " + schema + ".account_exit_usage", "UPDATE ON " + schema + ".account_exit_usage"},
		{"raw sequence", "USAGE, UPDATE ON SEQUENCE " + schema + ".traffic_stats_id_seq", "USAGE, UPDATE ON SEQUENCE " + schema + ".traffic_stats_id_seq"},
		{"trigger raw update", "UPDATE ON " + schema + ".traffic_stats", "UPDATE ON " + schema + ".traffic_stats"},
		{"trigger hourly insert", "INSERT ON " + schema + ".traffic_hourly", "INSERT ON " + schema + ".traffic_hourly"},
	} {
		t.Log(tc.name)
		exec("REVOKE " + tc.revoke + " FROM " + role)
		if tc.name == "membership lock" || tc.name == "batch select" {
			denied(repo.PreflightBatches(ctx, []runtimestate.TrafficBatch{batch()}))
			if tc.name == "batch select" {
				denied(repo.RecordBatch(ctx, replay))
			}
		} else {
			denied(repo.RecordBatch(ctx, batch()))
		}
		exec("GRANT " + tc.grant + " TO " + role)
	}
	setDelete(true)
	exec("REVOKE INSERT ON " + schema + ".traffic_hourly FROM " + role)
	denied(repo.RecordBatch(ctx, batch()))
	exec("GRANT INSERT ON " + schema + ".traffic_hourly TO " + role)
	exec("REVOKE DELETE ON " + schema + ".traffic_hourly FROM " + role)
	_, err = repo.PruneOldSamples(ctx, time.Hour)
	denied(err)
	exec("GRANT DELETE ON " + schema + ".traffic_hourly TO " + role)
	exec(`REVOKE EXECUTE ON FUNCTION pg_catalog.pg_advisory_xact_lock(bigint) FROM PUBLIC`)
	denied(repo.RecordBatch(ctx, batch()))
}
