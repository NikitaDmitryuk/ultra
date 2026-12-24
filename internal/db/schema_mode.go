package db

import (
	"context"
	"fmt"
)

const SchemaModeExisting = "existing"

// OpenWithSchemaMode preserves the caller's normal fresh-install behavior when
// mode is empty. Existing-schema admission is independent of the DSN source.
func OpenWithSchemaMode(ctx context.Context, dsn, mode string, lazy bool) (*DB, error) {
	return openWithSchemaMode(ctx, dsn, mode, lazy, Open, OpenLazy, OpenExistingSchema)
}

func openWithSchemaMode(
	ctx context.Context,
	dsn, mode string,
	lazy bool,
	fresh, freshLazy, existing func(context.Context, string) (*DB, error),
) (*DB, error) {
	switch mode {
	case "":
		if lazy {
			return freshLazy(ctx, dsn)
		}
		return fresh(ctx, dsn)
	case SchemaModeExisting:
		return existing(ctx, dsn)
	default:
		return nil, fmt.Errorf("db: unsupported schema mode %q", mode)
	}
}
