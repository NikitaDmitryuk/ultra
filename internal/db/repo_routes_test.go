package db

import (
	"context"
	"errors"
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
	provisioned, err := routes.GamingOperationByExit(ctx, exitID)
	if err != nil || provisioned.Phase != GamingProvisioning {
		t.Fatalf("missing pending cloud capability: %+v, %v", provisioned, err)
	}
	if _, err := d.Pool.Exec(ctx, `INSERT INTO cloud_offers(id,actor,expires_at,body) VALUES($1,1,now(),'{}')`, exitID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Pool.Exec(ctx, `INSERT INTO cloud_operations(id,state,body) VALUES($1,'pending','{}')`, exitID); err != nil {
		t.Fatal(err)
	}
	if pending, err := routes.PendingGamingOperations(ctx); err != nil || len(pending) != 0 {
		t.Fatalf("picked up an active cloud operation: %+v, %v", pending, err)
	}
	if _, err := d.Pool.Exec(ctx, `UPDATE cloud_operations SET state='ready' WHERE id=$1`, exitID); err != nil {
		t.Fatal(err)
	}
	if pending, err := routes.PendingGamingOperations(ctx); err != nil || len(pending) != 1 || pending[0] != provisioned {
		t.Fatalf("missed ready operation awaiting Gaming publication: %+v, %v", pending, err)
	}
	attached, err = routes.Attach(ctx, []auth.User{u})
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range attached[0].Routes {
		if route.Published != (route.Purpose == auth.RouteOrdinary) {
			t.Fatalf("ordinary apply changed Gaming availability: %+v", route)
		}
	}
	if _, err := routes.CompleteGaming(ctx, provisioned.LocationID, provisioned.Generation); err != nil {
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
	if _, err := routes.RequestGaming(ctx, provisioned.LocationID, provisioned.Generation, false); err != nil {
		t.Fatal(err)
	}
	attached, err = routes.Attach(ctx, []auth.User{u})
	if err != nil || len(attached[0].Routes) != 1 || attached[0].Routes[0].UUID != ordinaryID || !attached[0].Routes[0].Published {
		t.Fatalf("capability change affected the ordinary route: %v", err)
	}
	if err := routes.Unpublish(ctx, exitID); err != nil {
		t.Fatal(err)
	}
	attached, err = routes.Attach(ctx, []auth.User{u})
	if err != nil || len(attached[0].Routes) != 1 || attached[0].Routes[0].UUID != ordinaryID || attached[0].Routes[0].Published {
		t.Fatalf("unpublish failed to retire gaming credential: %v", err)
	}
}

func TestGamingToggleRecoversAndFencesCredentials(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	users, routes := NewUserRepo(d), NewRouteRepo(d)
	owner, err := users.Add(ctx, "vless", "Gaming toggle subscriber")
	if err != nil {
		t.Fatal(err)
	}
	exitID := uuid.NewString()
	if _, err := d.Pool.Exec(ctx, `INSERT INTO exit_nodes(id,name,address,port,tunnel_uuid) VALUES($1,'toggle-exit','192.0.2.14',443,$2)`, exitID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if err := routes.Publish(ctx, "gaming-toggle", "Gaming toggle exit", exitID); err != nil {
		t.Fatal(err)
	}
	if err := routes.Applied(ctx, exitID); err != nil {
		t.Fatal(err)
	}
	initial, err := routes.GamingOperationByExit(ctx, exitID)
	if err != nil || !initial.OrdinaryApplied || initial.State != GamingDisabled {
		t.Fatalf("initial operation = %+v, %v", initial, err)
	}
	locations, err := routes.GamingLocations(ctx)
	if err != nil || len(locations) != 1 || locations[0] != initial || initial.Name == "" {
		t.Fatalf("disabled location missing from list: %+v, %v", locations, err)
	}
	ordinary := gamingTestRoute(t, routes, owner, auth.RouteOrdinary)
	enable, err := routes.RequestGaming(ctx, initial.LocationID, initial.Generation, true)
	if err != nil || enable.State != GamingEnabling || enable.Phase != GamingExitPending || enable.Generation != initial.Generation+1 {
		t.Fatalf("enable request = %+v, %v", enable, err)
	}
	replayed, err := routes.RequestGaming(ctx, initial.LocationID, initial.Generation, true)
	if err != nil || replayed != enable {
		t.Fatalf("enable request replay = %+v, %v", replayed, err)
	}
	if _, err := routes.RequestGaming(ctx, initial.LocationID, initial.Generation, false); !errors.Is(err, ErrGamingGenerationConflict) {
		t.Fatalf("stale disable error = %v", err)
	}
	joining, err := users.Add(ctx, "vless", "Joined before exit acknowledgement")
	if err != nil {
		t.Fatal(err)
	}
	if route := gamingTestRoute(t, routes, joining, auth.RouteGaming); route.UUID != "" {
		t.Fatalf("exit-pending subscriber received a credential: %+v", route)
	}
	if _, err := routes.CompleteGaming(ctx, enable.LocationID, enable.Generation); !errors.Is(err, ErrGamingOperationState) {
		t.Fatalf("completion before exit confirmation error = %v", err)
	}
	if _, err := routes.StageGamingCredentials(ctx, enable.LocationID, enable.Generation); err != nil {
		t.Fatal(err)
	}
	first := gamingTestRoute(t, routes, owner, auth.RouteGaming)
	if first.UUID == "" || first.Published || first.ExitID == nil || *first.ExitID != exitID {
		t.Fatalf("staged credential = %+v", first)
	}
	if route := gamingTestRoute(t, routes, joining, auth.RouteGaming); route.UUID == "" || route.Published {
		t.Fatalf("staged subscriber credential = %+v", route)
	}
	enabled, err := routes.CompleteGaming(ctx, enable.LocationID, enable.Generation)
	if err != nil || enabled.State != GamingEnabled || enabled.AppliedGeneration != enable.Generation {
		t.Fatalf("confirmed enable = %+v, %v", enabled, err)
	}
	if route := gamingTestRoute(t, routes, owner, auth.RouteGaming); route.UUID != first.UUID || !route.Published {
		t.Fatalf("confirmed credential = %+v", route)
	}
	revision, err := routes.GamingCapabilityRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	disable, err := routes.RequestGaming(ctx, enabled.LocationID, enabled.Generation, false)
	if err != nil || disable.State != GamingDisabling || disable.Phase != GamingBridgePending {
		t.Fatalf("disable request = %+v, %v", disable, err)
	}
	if current, err := routes.GamingCapabilityRevision(ctx); err != nil || current <= revision {
		t.Fatalf("disable revision = %d, wanted greater than %d, %v", current, revision, err)
	}
	if route := gamingTestRoute(t, routes, owner, auth.RouteGaming); route.UUID != "" {
		t.Fatalf("disable intent retained the old credential: %+v", route)
	}
	if route := gamingTestRoute(t, routes, owner, auth.RouteOrdinary); !route.Published || route.UUID != ordinary.UUID {
		t.Fatalf("ordinary credential changed: %+v", route)
	}
	if _, err := routes.CompleteGaming(ctx, enable.LocationID, enable.Generation); !errors.Is(err, ErrGamingGenerationConflict) {
		t.Fatalf("superseded bridge acknowledgement error = %v", err)
	}
	if _, err := routes.CompleteGaming(ctx, disable.LocationID, disable.Generation); !errors.Is(err, ErrGamingOperationState) {
		t.Fatalf("cleanup before bridge acknowledgement error = %v", err)
	}
	if _, err := routes.AcknowledgeGamingRevocation(ctx, disable.LocationID, disable.Generation); err != nil {
		t.Fatal(err)
	}
	failed, err := routes.FailGaming(ctx, disable.LocationID, disable.Generation, GamingExitCleanupFailed)
	if err != nil || failed.State != GamingFailed || failed.Phase != GamingCleanupPending || failed.ErrorCode != GamingExitCleanupFailed {
		t.Fatalf("failed cleanup = %+v, %v", failed, err)
	}
	pending, err := routes.PendingGamingOperations(ctx)
	if err != nil || len(pending) != 0 {
		t.Fatalf("failed cleanup was queued without an explicit retry: %+v, %v", pending, err)
	}
	retry, err := routes.RequestGaming(ctx, disable.LocationID, disable.Generation, false)
	if err != nil || retry.State != GamingDisabling || retry.Phase != GamingCleanupPending || retry.Generation != disable.Generation {
		t.Fatalf("cleanup retry = %+v, %v", retry, err)
	}
	pending, err = routes.PendingGamingOperations(ctx)
	if err != nil || len(pending) != 1 || pending[0] != retry {
		t.Fatalf("cleanup retry lost durable state: %+v, %v", pending, err)
	}
	disabled, err := routes.CompleteGaming(ctx, retry.LocationID, retry.Generation)
	if err != nil || disabled.State != GamingDisabled || disabled.AppliedGeneration != retry.Generation {
		t.Fatalf("confirmed disable = %+v, %v", disabled, err)
	}
	reenable, err := routes.RequestGaming(ctx, disabled.LocationID, disabled.Generation, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := routes.StageGamingCredentials(ctx, reenable.LocationID, reenable.Generation); err != nil {
		t.Fatal(err)
	}
	second := gamingTestRoute(t, routes, owner, auth.RouteGaming)
	if second.UUID == "" || second.UUID == first.UUID || second.Published {
		t.Fatalf("re-enable did not stage a fresh credential: %+v", second)
	}
	failed, err = routes.FailGaming(ctx, reenable.LocationID, reenable.Generation, GamingBridgeApplyFailed)
	if err != nil || failed.State != GamingFailed || failed.Phase != GamingExitPending {
		t.Fatalf("failed admission = %+v, %v", failed, err)
	}
	if route := gamingTestRoute(t, routes, owner, auth.RouteGaming); route.UUID != "" {
		t.Fatalf("failed enable retained a credential: %+v", route)
	}
	enableRetry, err := routes.RequestGaming(ctx, failed.LocationID, failed.Generation, true)
	if err != nil || enableRetry.State != GamingEnabling || enableRetry.Generation != failed.Generation {
		t.Fatalf("enable retry = %+v, %v", enableRetry, err)
	}
	if _, err := routes.StageGamingCredentials(ctx, enableRetry.LocationID, enableRetry.Generation); err != nil {
		t.Fatal(err)
	}
	if route := gamingTestRoute(t, routes, owner, auth.RouteGaming); route.UUID == "" || route.UUID == second.UUID {
		t.Fatalf("retry reused a previously staged credential: %+v", route)
	}

	start := make(chan struct{})
	completionResult := make(chan error, 1)
	go func() {
		<-start
		_, err := routes.CompleteGaming(ctx, enableRetry.LocationID, enableRetry.Generation)
		completionResult <- err
	}()
	close(start)
	superseding, err := routes.RequestGaming(ctx, enableRetry.LocationID, enableRetry.Generation, false)
	if err != nil || superseding.State != GamingDisabling {
		t.Fatalf("concurrent disable = %+v, %v", superseding, err)
	}
	if err := <-completionResult; err != nil && !errors.Is(err, ErrGamingGenerationConflict) {
		t.Fatalf("concurrent completion error = %v", err)
	}
	latest, err := routes.GamingOperation(ctx, superseding.LocationID)
	if err != nil || latest != superseding {
		t.Fatalf("older completion changed the current operation: %+v, %v", latest, err)
	}
	if route := gamingTestRoute(t, routes, owner, auth.RouteGaming); route.UUID != "" {
		t.Fatalf("older completion restored a revoked credential: %+v", route)
	}
}

func gamingTestRoute(t *testing.T, routes *RouteRepo, user auth.User, purpose string) auth.RouteCredential {
	t.Helper()
	attached, err := routes.Attach(context.Background(), []auth.User{user})
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range attached[0].Routes {
		if route.Purpose == purpose {
			return route
		}
	}
	return auth.RouteCredential{}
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
