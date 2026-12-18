package db

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func TestReplicationStateAcceptsZeroAndPreservesMeasurements(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	id := uuid.NewString()
	if _, err := d.Pool.Exec(ctx,
		`INSERT INTO exit_nodes(id,name,address,port,tunnel_uuid) VALUES($1,'replication-test','192.0.2.10',443,$2)`,
		id, uuid.NewString(),
	); err != nil {
		t.Fatal(err)
	}
	repo := NewRouteRepo(d)
	if err := repo.ReplicationState(ctx, id, "ready", 0, 0, "initial"); err != nil {
		t.Fatalf("initial zero state: %v", err)
	}
	if err := repo.ReplicationState(ctx, id, "ready", 1024, 2048, "measured"); err != nil {
		t.Fatal(err)
	}
	if err := repo.ReplicationState(ctx, id, "ready", 0, 0, "preserve-measurements"); err != nil {
		t.Fatalf("zero refresh: %v", err)
	}
	var free, required int64
	var detail string
	if err := d.Pool.QueryRow(ctx, `SELECT free_bytes,required_bytes,detail FROM node_replication WHERE node_id=$1`, id).Scan(&free, &required, &detail); err != nil {
		t.Fatal(err)
	}
	if free != 1024 || required != 2048 || detail != "preserve-measurements" {
		t.Fatalf("replication state free=%d required=%d detail=%q", free, required, detail)
	}
}
