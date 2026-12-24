package db

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestSchemaModeConfigRoundTrip(t *testing.T) {
	data, err := json.Marshal(SchemaModeConfig{SchemaMode: SchemaModeExisting})
	if err != nil {
		t.Fatal(err)
	}
	var restored SchemaModeConfig
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	if restored.SchemaMode != SchemaModeExisting {
		t.Fatal("schema mode lost")
	}
}

func TestSchemaModeDispatch(t *testing.T) {
	for _, tc := range []struct {
		mode string
		lazy bool
		want string
	}{
		{"", false, "fresh"}, {"", true, "lazy"},
		{SchemaModeExisting, false, "existing"}, {SchemaModeExisting, true, "existing"},
		{"unknown", false, ""},
	} {
		t.Run(tc.mode+map[bool]string{true: "-lazy", false: "-eager"}[tc.lazy], func(t *testing.T) {
			called := ""
			failure := errors.New("admission failed")
			fn := func(name string) func(context.Context, string) (*DB, error) {
				return func(_ context.Context, dsn string) (*DB, error) {
					called = name
					if dsn != "fixture" {
						t.Fatal("DSN changed")
					}
					return nil, failure
				}
			}
			_, err := openWithSchemaMode(context.Background(), "fixture", tc.mode, tc.lazy, fn("fresh"), fn("lazy"), fn("existing"))
			if called != tc.want || err == nil || (tc.want != "" && !errors.Is(err, failure)) {
				t.Fatalf("called %q, error %v", called, err)
			}
		})
	}
}
