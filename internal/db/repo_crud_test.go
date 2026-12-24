package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/cloud"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestUserCRUDPreservesDefaultsAndMissingRows(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	repo := NewUserRepo(d)
	u, err := repo.Add(ctx, "vless", "ORM user")
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := repo.Lookup(ctx, u.UUID)
	if err != nil || !ok || !got.IsActive || got.AccountID == "" {
		t.Fatalf("defaults %+v, found=%v: %v", got, ok, err)
	}
	if err := repo.Remove(ctx, u.UUID); err != nil {
		t.Fatal(err)
	}
	renamed, err := repo.Rename(ctx, u.UUID, "renamed")
	if err != nil || renamed.Name != "renamed" || renamed.IsActive || renamed.DisabledAt == nil || renamed.AccountID != got.AccountID {
		t.Fatalf("returning disabled user %+v: %v", renamed, err)
	}
	if _, err := repo.SetPreferredExit(ctx, u.UUID, nil); !errors.Is(err, auth.ErrUserNotFound) {
		t.Fatalf("inactive preferred-exit update: %v", err)
	}
	if err := repo.Enable(ctx, u.UUID); err != nil {
		t.Fatal(err)
	}
	updated, err := repo.SetPreferredExit(ctx, u.UUID, nil)
	if err != nil || !updated.IsActive || updated.DisabledAt != nil || updated.PreferredExitID != nil {
		t.Fatalf("NULL update %+v: %v", updated, err)
	}
	missing := uuid.NewString()
	if _, err := repo.Rename(ctx, missing, "missing"); !errors.Is(err, auth.ErrUserNotFound) {
		t.Fatalf("rename missing: %v", err)
	}
	if err := repo.Remove(ctx, missing); !errors.Is(err, auth.ErrUserNotFound) {
		t.Fatalf("disable missing: %v", err)
	}
	if err := repo.Purge(ctx, u.UUID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := repo.Lookup(ctx, u.UUID); err != nil || ok {
		t.Fatalf("purged lookup found=%v: %v", ok, err)
	}
}

func TestAdminUpsertAndNotificationDefaults(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	admins := NewBotAdminRepo(d)
	if _, err := admins.FirstAdmin(ctx); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing first admin: %v", err)
	}
	if err := admins.AddAdmin(ctx, 42, "initial"); err != nil {
		t.Fatal(err)
	}
	first, err := admins.FirstAdmin(ctx)
	if err != nil || first.AddedAt.IsZero() {
		t.Fatalf("admin defaults %+v: %v", first, err)
	}
	if err := admins.AddAdmin(ctx, 42, ""); err != nil {
		t.Fatal(err)
	}
	rows, err := admins.ListAdmins(ctx)
	if err != nil || len(rows) != 1 || rows[0].TelegramName != "" || !rows[0].AddedAt.Equal(first.AddedAt) {
		t.Fatalf("admin upsert %+v: %v", rows, err)
	}
	repo := NewTelegramRepo(d)
	if err := repo.EnqueueNotification(ctx, Notification{TelegramID: 42, Type: "test", Payload: map[string]any{"zero": float64(0)}}); err != nil {
		t.Fatal(err)
	}
	pending, err := repo.PendingNotifications(ctx, 1)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending %+v: %v", pending, err)
	}
	n := pending[0]
	if n.CreatedAt.IsZero() || n.SentAt != nil || n.UserUUID != nil || n.Payload["zero"] != float64(0) {
		t.Fatalf("notification defaults %+v", n)
	}
	claimed, err := repo.ClaimNotifications(ctx, 1, time.Minute)
	if err != nil || len(claimed) != 1 || claimed[0].Attempts != 1 {
		t.Fatalf("claim attempts %+v: %v", claimed, err)
	}
	pending, err = repo.PendingNotifications(ctx, 1)
	if err != nil || len(pending) != 1 || pending[0].Attempts != 1 {
		t.Fatalf("pending attempts %+v: %v", pending, err)
	}
	recent, err := repo.RecentNotifications(ctx, 1)
	if err != nil || len(recent) != 1 || recent[0].Attempts != 1 {
		t.Fatalf("recent attempts %+v: %v", recent, err)
	}
	if err := repo.MarkNotificationSent(ctx, n.ID); err != nil {
		t.Fatal(err)
	}
	pending, err = repo.PendingNotifications(ctx, 1)
	if err != nil || len(pending) != 0 {
		t.Fatalf("sent notification still pending %+v: %v", pending, err)
	}
	if err := admins.RemoveAdmin(ctx, 42); err != nil {
		t.Fatal(err)
	}
	if any, err := admins.HasAnyAdmin(ctx); err != nil || any {
		t.Fatalf("removed admin exists=%v: %v", any, err)
	}
}

func TestCloudReposPreserveZeroFieldsAndEventOrder(t *testing.T) {
	d := openTestDB(t)
	ctx := context.Background()
	repo := NewCloudRepo(d)
	offer := cloud.Offer{ID: uuid.NewString(), Actor: 42, ExpiresAt: time.Now().Add(time.Minute)}
	if err := repo.SaveOffer(ctx, offer); err != nil {
		t.Fatal(err)
	}
	op, err := repo.Reserve(ctx, offer)
	if err != nil {
		t.Fatal(err)
	}
	op.State = "deleted"
	if err := repo.Save(ctx, op); err != nil {
		t.Fatal(err)
	}
	var occupied bool
	if err := d.Pool.QueryRow(ctx, `SELECT occupies_slot FROM cloud_operations WHERE id=$1`, op.ID).Scan(&occupied); err != nil ||
		occupied {
		t.Fatalf("false update lost: occupied=%v %v", occupied, err)
	}
	got, err := repo.Get(ctx, op.ID)
	if err != nil || got.State != "deleted" {
		t.Fatalf("operation roundtrip %+v: %v", got, err)
	}
	at := time.Date(2026, 10, 15, 1, 2, 3, 0, time.UTC)
	if err := repo.RecordEvent(ctx, cloud.Event{OperationID: op.ID, Phase: "prepare", Outcome: "failed", Code: "unavailable", At: at}); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordEvent(ctx, cloud.Event{OperationID: op.ID, Phase: "prepare", Outcome: "ready", At: at.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	events, err := repo.Events(ctx, op.ID)
	if err != nil || len(events) != 2 || events[0].Outcome != "ready" || events[1].Code != "unavailable" || !events[1].At.Equal(at) {
		t.Fatalf("events %+v: %v", events, err)
	}
	if err := repo.Audit(ctx, offer.Actor, op.ID, "inspected"); err != nil {
		t.Fatal(err)
	}
	var audit int
	if err := d.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM cloud_audit WHERE operation_id=$1`, op.ID).Scan(&audit); err != nil || audit != 2 {
		t.Fatalf("audit=%d: %v", audit, err)
	}
}
