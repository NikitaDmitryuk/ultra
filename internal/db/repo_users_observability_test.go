package db

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestUUIDRotationFailureClassIsSanitized(t *testing.T) {
	if got := uuidRotationFailureClass(context.Canceled); got != "context_canceled" {
		t.Fatalf("canceled failure class = %q", got)
	}
	if got := uuidRotationFailureClass(context.DeadlineExceeded); got != "deadline_exceeded" {
		t.Fatalf("deadline failure class = %q", got)
	}

	pgErr := &pgconn.PgError{Code: "57014", Message: "fixture includes private detail"}
	got := uuidRotationFailureClass(errors.Join(errors.New("wrapper"), pgErr))
	if got != "postgres_57014" {
		t.Fatalf("postgres failure class = %q", got)
	}
	if got == pgErr.Message {
		t.Fatal("raw database error was not sanitized")
	}
}
