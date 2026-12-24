package db

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/db/sqlc"
	"github.com/google/uuid"
)

type RouteRepo struct{ db *DB }

func NewRouteRepo(d *DB) *RouteRepo { return &RouteRepo{db: d} }
func (r *RouteRepo) AttachCredentials(ctx context.Context, users []auth.User) error {
	rows, e := r.db.Queries.AttachRouteCredentials(ctx)
	if e != nil {
		return e
	}
	byOwner := map[string][]auth.RouteCredential{}
	for _, row := range rows {
		var exitID *string
		if row.ExitID.Valid {
			value := fromPGUUID(row.ExitID)
			exitID = &value
		}
		userUUID := fromPGUUID(row.UserUuid)
		byOwner[userUUID] = append(
			byOwner[userUUID],
			auth.RouteCredential{
				Purpose:    row.Purpose,
				UUID:       fromPGUUID(row.Uuid),
				LocationID: fromPGUUID(row.LocationID),
				Name:       row.Name,
				ExitID:     exitID,
				Published:  row.Published.Bool,
			},
		)
	}

	for i := range users {
		users[i].Routes = byOwner[users[i].UUID]
	}
	return nil
}

func (r *RouteRepo) Attach(ctx context.Context, users []auth.User) ([]auth.User, error) {
	if err := r.AttachCredentials(ctx, users); err != nil {
		return nil, err
	}
	quotaRows, e := r.db.Queries.AttachBlockedExits(ctx)
	if e != nil {
		return nil, e
	}
	blocked := map[string][]string{}
	reasons := map[string]map[string]string{}
	for _, row := range quotaRows {
		userUUID, exitID := fromPGUUID(row.Uuid), fromPGUUID(row.ExitID)
		blocked[userUUID] = append(blocked[userUUID], exitID)
		if reasons[userUUID] == nil {
			reasons[userUUID] = map[string]string{}
		}
		reasons[userUUID][exitID] = row.Reason
	}
	fallbackRows, e := r.db.Queries.AttachFallbackExit(ctx)
	if e != nil {
		return nil, e
	}
	fallback := ""
	if len(fallbackRows) > 0 {
		fallback = fromPGUUID(fallbackRows[0])
	}

	for i := range users {
		users[i].FallbackExitID = fallback
		users[i].ExcludedExitIDs = blocked[users[i].UUID]
		users[i].ExitExclusionReasons = reasons[users[i].UUID]
	}
	return users, nil
}
func (r *RouteRepo) Publish(ctx context.Context, region, name, exitID string) error {
	return r.PublishWithGaming(ctx, region, name, exitID, false)
}

// PublishWithGaming prepares a new cloud route after exit verification.
// Once bound, the location's Gaming capability follows its own operation state.
func (r *RouteRepo) PublishWithGaming(ctx context.Context, region, name, exitID string, gaming bool) error {
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(817365007)`); e != nil {
		return e
	}
	var location, oldExit *string
	var wasPublished bool
	e = tx.QueryRow(ctx, `SELECT id::text,exit_id::text,published FROM vpn_locations WHERE provider_region=$1 FOR UPDATE`, region).
		Scan(&location, &oldExit, &wasPublished)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	id := uuid.NewString()
	if location != nil {
		id = *location
	}
	sameBinding := wasPublished && oldExit != nil && *oldExit == exitID
	if sameBinding {
		if _, e = tx.Exec(ctx, `UPDATE vpn_locations SET name=$2 WHERE id=$1 AND name IS DISTINCT FROM $2`, id, name); e != nil {
			return e
		}
	} else {
		_, e = tx.Exec(ctx, `INSERT INTO vpn_locations(id,provider_region,name,exit_id,published,gaming_enabled,gaming_generation,gaming_state,gaming_phase)
 VALUES($1,$2,$3,$4,true,$5,CASE WHEN $5 THEN 1 ELSE 0 END,
  CASE WHEN $5 THEN 'enabling' ELSE 'disabled' END,CASE WHEN $5 THEN 'provisioning' ELSE 'idle' END)
 ON CONFLICT(provider_region) DO UPDATE SET name=EXCLUDED.name,exit_id=EXCLUDED.exit_id,published=true,applied=false,
  gaming_enabled=EXCLUDED.gaming_enabled,gaming_state=EXCLUDED.gaming_state,gaming_phase=EXCLUDED.gaming_phase,gaming_error_code='',
  gaming_generation=vpn_locations.gaming_generation+CASE WHEN vpn_locations.gaming_generation>0 OR $5 THEN 1 ELSE 0 END,
  gaming_applied_generation=CASE WHEN $5 THEN vpn_locations.gaming_applied_generation
   ELSE vpn_locations.gaming_generation+CASE WHEN vpn_locations.gaming_generation>0 THEN 1 ELSE 0 END END`, id, region, name, exitID, gaming)
		if e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, `DELETE FROM vpn_route_credentials WHERE location_id=$1 AND purpose='gaming'`, id); e != nil {
			return e
		}
	}
	if oldExit != nil && *oldExit != exitID {
		if _, e = tx.Exec(ctx, `UPDATE users SET preferred_exit_id=$2 WHERE preferred_exit_id=$1`, *oldExit, exitID); e != nil {
			return e
		}
	}
	_, e = tx.Exec(
		ctx,
		`INSERT INTO vpn_route_credentials(uuid,user_uuid,location_id,purpose)
 SELECT gen_random_uuid(),u.uuid,$1,p.purpose FROM users u
 CROSS JOIN (VALUES ('ordinary'),('gaming')) p(purpose)
 WHERE u.kind='vless' AND (p.purpose='ordinary' OR $2)
 AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=u.account_id) ON CONFLICT DO NOTHING`,
		id, gaming && !sameBinding,
	)
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (r *RouteRepo) IsPublished(ctx context.Context, region, exitID string) (bool, error) {
	var published bool
	err := r.db.Pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM vpn_locations WHERE provider_region=$1 AND exit_id=$2 AND published)`,
		region, exitID,
	).Scan(&published)
	return published, err
}

func (r *RouteRepo) Unpublish(ctx context.Context, exitID string) error {
	id, err := toPGUUID(exitID)
	if err != nil {
		return err
	}
	tx, err := r.db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(817365007)`); err != nil {
		return err
	}
	if err = r.db.Queries.WithTx(tx).UnpublishExitRoutes(ctx, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (r *RouteRepo) SetPin(ctx context.Context, exitID, pin string) error {
	id, err := toPGUUID(exitID)
	if err != nil {
		return err
	}
	return r.db.Queries.SetExitPin(ctx, sqlc.SetExitPinParams{ID: id, PinnedPeerCertSha256: pin})
}

func (r *RouteRepo) Applied(ctx context.Context, exitID string) error {
	id, err := toPGUUID(exitID)
	if err != nil {
		return err
	}
	return r.db.Queries.MarkExitRoutesApplied(ctx, id)
}

func (r *RouteRepo) IsApplied(ctx context.Context, exitID string) (bool, error) {
	var applied bool
	err := r.db.Pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM vpn_locations WHERE exit_id=$1 AND published AND applied)`, exitID,
	).Scan(&applied)
	return applied, err
}

func (r *RouteRepo) ReplicationState(ctx context.Context, id, state string, free, required int64, detail string) error {
	nodeID, err := toPGUUID(id)
	if err != nil {
		return err
	}
	return r.db.Queries.UpsertNodeReplicationState(
		ctx,
		sqlc.UpsertNodeReplicationStateParams{NodeID: nodeID, State: state, FreeBytes: free, RequiredBytes: required, Detail: detail},
	)
}

// PrepareManual preserves the local installer path without exposing a manual cloud UI.
// Called on configuration application, never by cabinet or subscription reads.
func (r *RouteRepo) PrepareManual(ctx context.Context) error {
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(817365007)`); e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO vpn_locations(id,name,exit_id,published)
 SELECT e.id,COALESCE(NULLIF(e.display_name,''),NULLIF(e.city,''),e.name),e.id,true FROM exit_nodes e
 WHERE e.enabled AND NOT EXISTS(SELECT 1 FROM cloud_operations o WHERE o.id=e.id)
 ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name,exit_id=EXCLUDED.exit_id,published=true
 WHERE vpn_locations.name IS DISTINCT FROM EXCLUDED.name OR vpn_locations.exit_id IS DISTINCT FROM EXCLUDED.exit_id OR NOT vpn_locations.published`)
	if e != nil {
		return e
	}
	_, e = tx.Exec(
		ctx,
		`UPDATE vpn_locations l SET published=false WHERE provider_region IS NULL AND published AND NOT EXISTS(SELECT 1 FROM exit_nodes e WHERE e.id=l.exit_id AND enabled)`,
	)
	if e != nil {
		return e
	}
	_, e = tx.Exec(
		ctx,
		`INSERT INTO vpn_route_credentials(uuid,user_uuid,location_id) SELECT gen_random_uuid(),u.uuid,l.id FROM users u CROSS JOIN vpn_locations l WHERE u.kind='vless' AND l.provider_region IS NULL AND l.published AND NOT EXISTS(SELECT 1 FROM service_access s WHERE s.account_id=u.account_id) ON CONFLICT DO NOTHING`,
	)
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (r *RouteRepo) AppliedManual(ctx context.Context) error {
	return r.db.Queries.MarkManualRoutesApplied(ctx)
}
