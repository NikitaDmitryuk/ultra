package db

import (
	"context"
	"sync"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/google/uuid"
)

func TestGamingRoutesCoexistAndFollowLocationCapability(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	users, routes := NewUserRepo(d), NewRouteRepo(d)
	u, err := users.Add(ctx, "vless", "gaming route fixture")
	if err != nil {
		t.Fatal(err)
	}
	exitID := uuid.NewString()
	if _, err := d.Pool.Exec(ctx, `INSERT INTO exit_nodes(id,name,address,port,tunnel_uuid,enabled) VALUES($1,'gaming-test','192.0.2.11',443,$2,false)`, exitID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if err := routes.PublishWithGaming(ctx, "gaming-fixture", "Fixture", exitID, true); err != nil {
		t.Fatal(err)
	}
	attached, err := routes.Attach(ctx, []auth.User{u})
	if err != nil || len(attached[0].Routes) != 2 {
		t.Fatalf("ordinary and gaming credentials missing: %v", err)
	}
	for _, route := range attached[0].Routes {
		if route.Published {
			t.Fatal("route published before apply")
		}
	}
	if err := routes.Applied(ctx, exitID); err != nil {
		t.Fatal(err)
	}
	attached, err = routes.Attach(ctx, []auth.User{u})
	if err != nil {
		t.Fatal(err)
	}
	ordinaryID := ""
	for _, route := range attached[0].Routes {
		if !route.Published {
			t.Fatal("applied route unavailable")
		}
		if route.Purpose == auth.RouteOrdinary {
			ordinaryID = route.UUID
		}
	}
	if ordinaryID == "" {
		t.Fatal("missing ordinary purpose")
	}
	newUser, err := users.Add(ctx, "vless", "gaming trigger fixture")
	if err != nil {
		t.Fatal(err)
	}
	newAttached, err := routes.Attach(ctx, []auth.User{newUser})
	if err != nil || len(newAttached[0].Routes) != 2 {
		t.Fatalf("new user trigger omitted a route purpose: %v", err)
	}
	serviceUser, err := users.EnsureMonitorAccess(ctx, []string{"https://example.com"})
	if err != nil {
		t.Fatal(err)
	}
	serviceAttached, err := routes.Attach(ctx, []auth.User{serviceUser})
	if err != nil || len(serviceAttached[0].Routes) != 0 {
		t.Fatalf("service account received route credentials: %v", err)
	}
	if err := routes.PublishWithGaming(ctx, "gaming-fixture", "Fixture", exitID, false); err != nil {
		t.Fatal(err)
	}
	attached, err = routes.Attach(ctx, []auth.User{u})
	if err != nil || len(attached[0].Routes) != 1 || attached[0].Routes[0].UUID != ordinaryID || attached[0].Routes[0].Published {
		t.Fatalf("capability change did not preserve ordinary identity and reset applied: %v", err)
	}
	if err := routes.PublishWithGaming(ctx, "gaming-fixture", "Fixture", exitID, true); err != nil {
		t.Fatal(err)
	}
	if err := routes.Unpublish(ctx, exitID); err != nil {
		t.Fatal(err)
	}
	attached, err = routes.Attach(ctx, []auth.User{u})
	if err != nil || len(attached[0].Routes) != 1 || attached[0].Routes[0].UUID != ordinaryID || attached[0].Routes[0].Published {
		t.Fatalf("unpublish failed to retire gaming credential: %v", err)
	}
}

func TestConcurrentUnpublishAndUserCreationCannotRetainGamingRoute(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	users, routes := NewUserRepo(d), NewRouteRepo(d)
	if _, err := users.Add(ctx, "vless", "gaming route seed"); err != nil {
		t.Fatal(err)
	}
	exitID := uuid.NewString()
	if _, err := d.Pool.Exec(ctx, `INSERT INTO exit_nodes(id,name,address,port,tunnel_uuid,enabled) VALUES($1,'gaming-race','192.0.2.12',443,$2,false)`, exitID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if err := routes.PublishWithGaming(ctx, "gaming-race", "Race", exitID, true); err != nil {
		t.Fatal(err)
	}
	var locationID string
	if err := d.Pool.QueryRow(ctx, `SELECT id::text FROM vpn_locations WHERE provider_region='gaming-race'`).Scan(&locationID); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		errs <- routes.Unpublish(ctx, exitID)
	}()
	go func() {
		defer wg.Done()
		<-start
		_, err := users.Add(ctx, "vless", "gaming route race")
		errs <- err
	}()
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var retained int
	if err := d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM vpn_route_credentials WHERE location_id=$1 AND purpose='gaming'`, locationID).Scan(&retained); err != nil ||
		retained != 0 {
		t.Fatalf("unpublish left %d gaming credentials: %v", retained, err)
	}
}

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
