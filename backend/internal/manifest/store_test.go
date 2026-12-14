package manifest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)
	if got := s.Path(); got != filepath.Join(dir, "builds.jsonl") {
		t.Fatalf("path = %q", got)
	}
	// Empty store lists nothing (and does not create the file).
	got, err := s.List(10)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty list = %v, %v", got, err)
	}
	for i, name := range []string{"a", "b", "c"} {
		if err := s.Add(Entry{Name: name, SHA256: "sha-" + name, Size: 100 + i, Score: 90 - i}); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.List(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || all[0].Name != "c" || all[2].Name != "a" {
		t.Fatalf("newest-first order broken: %+v", all)
	}
	if all[0].Time == "" {
		t.Fatal("timestamp not filled")
	}
	limited, _ := s.List(2)
	if len(limited) != 2 || limited[0].Name != "c" {
		t.Fatalf("limit ignored: %+v", limited)
	}
}

func TestStoreRejectsEmptyName(t *testing.T) {
	if err := New(t.TempDir()).Add(Entry{}); err == nil {
		t.Fatal("empty name must be rejected")
	}
}

// A corrupted line (interrupted write) must not hide the rest of the file.
func TestListSkipsBadLines(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)
	if err := s.Add(Entry{Name: "good1", Score: 50}); err != nil {
		t.Fatal(err)
	}
	f, err := openAppend(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("{broken json\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := s.Add(Entry{Name: "good2", Score: 60}); err != nil {
		t.Fatal(err)
	}
	got, err := s.List(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "good2" || got[1].Name != "good1" {
		t.Fatalf("bad line handling = %+v", got)
	}
}

func openAppend(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
}
