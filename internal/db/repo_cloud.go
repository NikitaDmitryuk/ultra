package db

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/cloud"
	"github.com/NikitaDmitryuk/ultra/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type CloudRepo struct{ db *DB }

func NewCloudRepo(d *DB) *CloudRepo { return &CloudRepo{db: d} }
func (r *CloudRepo) SaveOffer(ctx context.Context, o cloud.Offer) error {
	var err error
	o, err = canonicalCloudOffer(o)
	if err != nil {
		return err
	}
	body, e := json.Marshal(o)
	if e != nil {
		return e
	}
	id, err := toPGUUID(o.ID)
	if err != nil {
		return err
	}
	return r.db.Queries.SaveCloudOffer(
		ctx,
		sqlc.SaveCloudOfferParams{ID: id, Actor: o.Actor, ExpiresAt: pgtype.Timestamptz{Time: o.ExpiresAt, Valid: true}, Body: body},
	)
}

// PostgreSQL identifiers are UUID values. Persist the same canonical identity in
// JSON so spelling differences cannot create separate replacement reservations.
func canonicalCloudOffer(o cloud.Offer) (cloud.Offer, error) {
	if o.ReplaceID != "" {
		id, err := toPGUUID(o.ReplaceID)
		if err != nil {
			return o, err
		}
		o.ReplaceID = fromPGUUID(id)
	}
	return o, nil
}

func cloudLookupError(err error) error {
	return err
}
func (r *CloudRepo) Offer(ctx context.Context, id string) (cloud.Offer, error) {
	var o cloud.Offer
	key, err := toPGUUID(id)
	if err != nil {
		return o, err
	}
	body, err := r.db.Queries.GetCloudOfferBody(ctx, key)
	if err != nil {
		return o, cloudLookupError(err)
	}
	err = json.Unmarshal(body, &o)
	return o, err
}
func (r *CloudRepo) Get(ctx context.Context, id string) (cloud.Operation, error) {
	var o cloud.Operation
	key, err := toPGUUID(id)
	if err != nil {
		return o, err
	}
	body, err := r.db.Queries.CloudOperationBody(ctx, key)
	if err != nil {
		return o, cloudLookupError(err)
	}
	err = json.Unmarshal(body, &o)
	return o, err
}
func (r *CloudRepo) List(ctx context.Context) ([]cloud.Operation, error) {
	rows, e := r.db.Queries.ListCloudOperationBodies(ctx)
	if e != nil {
		return nil, e
	}
	out := make([]cloud.Operation, 0, len(rows))
	for _, body := range rows {
		var o cloud.Operation
		if e := json.Unmarshal(body, &o); e != nil {
			return nil, e
		}
		out = append(out, o)
	}
	return out, nil
}

func (r *CloudRepo) Reserve(ctx context.Context, offer cloud.Offer) (cloud.Operation, error) {
	tx, e := r.db.Pool.Begin(ctx)
	if e != nil {
		return cloud.Operation{}, e
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	qtx := r.db.Queries.WithTx(tx)
	offerID, e := toPGUUID(offer.ID)
	if e != nil {
		return cloud.Operation{}, e
	}
	if e = qtx.LockCloudReservation(ctx); e != nil {
		return cloud.Operation{}, e
	}
	existing, e := qtx.CloudOperationBody(ctx, offerID)
	if e == nil {
		var op cloud.Operation
		e = json.Unmarshal(existing, &op)
		return op, e
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return cloud.Operation{}, e
	}
	if offer.ReplaceID != "" {
		replaceID, e := toPGUUID(offer.ReplaceID)
		if e != nil {
			return cloud.Operation{}, e
		}
		replaceable, e := qtx.CloudReplacementEligible(ctx, replaceID)
		if e != nil {
			return cloud.Operation{}, e
		}
		if !replaceable.Bool {
			return cloud.Operation{}, cloud.ErrConflict
		}
		offer.ReplaceID = fromPGUUID(replaceID)
	}
	count, e := qtx.CloudOccupiedSlots(ctx)
	if e != nil {
		return cloud.Operation{}, e
	}
	if count >= int64(cloud.MaxServers) {
		return cloud.Operation{}, cloud.ErrLimit
	}
	valid, e := qtx.CloudOfferValid(ctx, sqlc.CloudOfferValidParams{ID: offerID, Actor: offer.Actor})
	if e != nil {
		return cloud.Operation{}, e
	}
	if !valid.Bool {
		return cloud.Operation{}, cloud.ErrPriceChanged
	}
	op := cloud.Operation{ID: offer.ID, Offer: offer, State: "pending", Phase: "prepare", CreatedAt: time.Now().UTC()}
	body, e := json.Marshal(op)
	if e != nil {
		return op, e
	}
	e = qtx.InsertReservedCloudOperation(ctx, sqlc.InsertReservedCloudOperationParams{ID: offerID, State: op.State, Body: body})
	if e != nil {
		return op, e
	}
	if e = qtx.InsertCloudConfirmation(ctx, sqlc.InsertCloudConfirmationParams{Actor: offer.Actor, OperationID: offerID}); e != nil {
		return op, e
	}
	return op, tx.Commit(ctx)
}
func (r *CloudRepo) Save(ctx context.Context, op cloud.Operation) error {
	var err error
	op.Offer, err = canonicalCloudOffer(op.Offer)
	if err != nil {
		return err
	}
	body, e := json.Marshal(op)
	if e != nil {
		return e
	}
	id, err := toPGUUID(op.ID)
	if err != nil {
		return err
	}
	updated, err := r.db.Queries.SaveCloudOperation(
		ctx,
		sqlc.SaveCloudOperationParams{
			ID:           id,
			State:        op.State,
			Body:         body,
			OccupiesSlot: op.State != "cancelled" && op.State != "deleted",
			Column5:      op.ReinstallJobID,
			Column6:      op.ReinstallTarget,
		},
	)
	if err != nil {
		return err
	}
	if updated != 1 {
		return cloud.ErrConflict
	}
	return nil
}

func (r *CloudRepo) Lock(ctx context.Context) (func(), error) {
	conn, e := r.db.Pool.Acquire(ctx)
	if e != nil {
		return nil, e
	}
	q := sqlc.New(conn)
	if e = q.LockCloudWorker(ctx); e != nil {
		conn.Release()
		return nil, e
	}
	return func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := q.UnlockCloudWorker(c); err != nil {
			_ = conn.Conn().Close(c)
		}
		conn.Release()
	}, nil
}

// LockCapacity serializes the provider inventory check with a reservation
// without waiting behind the long-running cloud worker stages.
func (r *CloudRepo) LockCapacity(ctx context.Context) (func(), error) {
	conn, err := r.db.Pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	q := sqlc.New(conn)
	if err = q.LockCloudCapacity(ctx); err != nil {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = conn.Conn().Close(cleanup)
		cancel()
		conn.Release()
		return nil, err
	}
	return func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := q.UnlockCloudCapacity(cleanup); err != nil {
			_ = conn.Conn().Close(cleanup)
		}
		conn.Release()
	}, nil
}

func (r *CloudRepo) Audit(ctx context.Context, actor int64, id, action string) error {
	operationID, err := toPGUUID(id)
	if err != nil {
		return err
	}
	return r.db.Queries.InsertCloudAudit(ctx, sqlc.InsertCloudAuditParams{Actor: actor, OperationID: operationID, Action: action})
}

func (r *CloudRepo) RecordEvent(ctx context.Context, e cloud.Event) error {
	operationID, err := toPGUUID(e.OperationID)
	if err != nil {
		return err
	}
	at := e.At
	if at.IsZero() {
		at = time.Now()
	}
	return r.db.Queries.InsertCloudEvent(
		ctx,
		sqlc.InsertCloudEventParams{
			OperationID: operationID,
			Phase:       e.Phase,
			Outcome:     e.Outcome,
			Code:        e.Code,
			HttpStatus:  int32(e.HTTPStatus),
			DurationMs:  e.DurationMS,
			CreatedAt:   pgtype.Timestamptz{Time: at, Valid: true},
		},
	)
}
func (r *CloudRepo) Events(ctx context.Context, id string) ([]cloud.Event, error) {
	operationID, err := toPGUUID(id)
	if err != nil {
		return nil, err
	}
	rows, e := r.db.Queries.ListCloudEvents(ctx, operationID)
	if e != nil {
		return nil, e
	}
	out := make([]cloud.Event, 0, len(rows))
	for _, row := range rows {
		v := cloud.Event{
			OperationID: fromPGUUID(row.OperationID),
			Phase:       row.Phase,
			Outcome:     row.Outcome,
			Code:        row.Code,
			HTTPStatus:  int(row.HttpStatus),
			DurationMS:  row.DurationMs,
			At:          row.CreatedAt.Time,
		}
		if v.Code != "" {
			v.Message = cloud.ErrorMessage(v.Code)
		}
		out = append(out, v)
	}
	return out, nil
}
