package migrations

import (
	"io/fs"
	"testing"
	"testing/fstest"
)

func TestCatalogContract(t *testing.T) {
	cases := []struct {
		name  string
		files fstest.MapFS
		want  int
	}{
		{
			"valid",
			fstest.MapFS{"001_first.sql": &fstest.MapFile{Data: []byte("one")}, "002_next.sql": &fstest.MapFile{Data: []byte("two")}},
			2,
		},
		{"empty", fstest.MapFS{}, 0},
		{
			"gap",
			fstest.MapFS{"001_first.sql": &fstest.MapFile{Data: []byte("one")}, "003_next.sql": &fstest.MapFile{Data: []byte("three")}},
			0,
		},
		{
			"duplicate",
			fstest.MapFS{"001_first.sql": &fstest.MapFile{Data: []byte("one")}, "001_other.sql": &fstest.MapFile{Data: []byte("other")}},
			0,
		},
		{"noncanonical", fstest.MapFS{"1_first.sql": &fstest.MapFile{Data: []byte("one")}}, 0},
		{
			"invalid",
			fstest.MapFS{"001_first.sql": &fstest.MapFile{Data: []byte("one")}, "bad.sql": &fstest.MapFile{Data: []byte("bad")}},
			0,
		},
		{"empty sql", fstest.MapFS{"001_first.sql": &fstest.MapFile{}}, 0},
		{"directory", fstest.MapFS{"001_first.sql/a.sql": &fstest.MapFile{}}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			catalog, err := readCatalog(tc.files)
			if tc.want == 0 {
				if err == nil {
					t.Fatal("expected rejection")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(catalog) != tc.want {
				t.Fatalf("got %d entries", len(catalog))
			}
			for i, m := range catalog {
				if m.Version != i+1 || m.SQL != []string{"one", "two"}[i] {
					t.Fatalf("unexpected entry: %+v", m)
				}
			}
		})
	}
}

func TestEmbeddedCatalogMatchesFiles(t *testing.T) {
	catalog, err := Catalog()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := fs.ReadDir(source, ".")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(catalog) {
		t.Fatal("catalog does not cover embedded files")
	}
	for i, m := range catalog {
		if m.Version != i+1 || m.SQL == "" {
			t.Fatalf("invalid embedded migration %d", i+1)
		}
	}
}
