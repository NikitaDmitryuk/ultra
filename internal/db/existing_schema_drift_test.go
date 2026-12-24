package db

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestExistingSchemaAdditionalDriftPostgres(t *testing.T) {
	dir, _ := manifestCluster(t)
	dsn := "host=" + dir + " port=5432 user=ultra_manifest dbname=postgres sslmode=disable"
	for _, tc := range []struct {
		name, mutation string
		want           error
	}{
		{"accounting type", `ALTER TABLE notifications ALTER COLUMN attempts TYPE bigint`, ErrAccountingSchema},
		{"pool type", `ALTER TABLE provider_quota_pools ALTER COLUMN provider_error TYPE varchar(100)`, ErrAccountingSchema},
		{"pool column missing", `ALTER TABLE provider_quota_pools DROP COLUMN provider_error`, ErrAccountingSchema},
		{"required table missing", `DROP TABLE subscription_tokens`, errExistingSchemaPrivilege},
	} {
		t.Run(tc.name, func(t *testing.T) { testExistingSchemaPostgresCase(t, dsn, tc.mutation, tc.want) })
	}
}

func TestExistingSchemaRejectedPoolRetriesAfterDrift(t *testing.T) {
	dir, control := manifestCluster(t)
	ctx := context.Background()
	if err := (&DB{Pool: control}).migrate(ctx); err != nil {
		t.Fatal(err)
	}
	dsn := "host=" + dir + " port=5432 user=ultra_manifest dbname=postgres sslmode=disable"
	cfg, err := existingSchemaPoolConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer candidate.Close()
	if err := candidate.Ping(ctx); !errors.Is(err, ErrExistingSchemaUnaudited) {
		t.Fatalf("initial connection: %v", err)
	}
	if candidate.Stat().TotalConns() != 0 {
		t.Fatal("rejected connection entered pool")
	}
	if _, err := control.Exec(ctx, `ALTER TABLE notifications ALTER COLUMN attempts TYPE bigint`); err != nil {
		t.Fatal(err)
	}
	if err := candidate.Ping(ctx); !errors.Is(err, ErrAccountingSchema) {
		t.Fatalf("connection after drift: %v", err)
	}
	if candidate.Stat().TotalConns() != 0 {
		t.Fatal("connection after drift entered pool")
	}
}
