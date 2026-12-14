// Package manifest keeps a local record of every implant build this UI asked
// the teamserver to produce: name, SHA-256, size, C2/transport settings and the
// OPSEC score at build time.
//
// Why: "which build is on which host" is the first question of every debrief,
// and reusing one artifact across hosts is exactly the correlation a blue team
// looks for. The record lives on the UI host ($SLIVER_UI_DATA/builds.jsonl), the
// same place as the operator store.
package manifest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sliverui/internal/operator"
)

const fileName = "builds.jsonl"

// Entry is one build record.
type Entry struct {
	Time          string   `json:"time"`
	Name          string   `json:"name"`
	SHA256        string   `json:"sha256,omitempty"`
	Size          int      `json:"size,omitempty"`
	OS            string   `json:"os,omitempty"`
	Arch          string   `json:"arch,omitempty"`
	Format        string   `json:"format,omitempty"`
	C2            []string `json:"c2,omitempty"`
	Interval      int64    `json:"interval,omitempty"`
	Jitter        int64    `json:"jitter,omitempty"`
	HTTPC2Profile string   `json:"http_c2_profile,omitempty"`
	TrimProfile   string   `json:"trim_profile,omitempty"`
	Score         int      `json:"score,omitempty"`
	Level         string   `json:"level,omitempty"`
	Donor         string   `json:"donor,omitempty"`
}

// Store is a JSON-lines file on this UI host (not a Sliver RPC).
type Store struct {
	mu   sync.Mutex
	path string
}

// New returns a store rooted at dir ("" → default data dir).
func New(dir string) *Store {
	if strings.TrimSpace(dir) == "" {
		dir = operator.DefaultDir()
	}
	return &Store{path: filepath.Join(dir, fileName)}
}

// Default uses $SLIVER_UI_DATA (or the XDG fallback) like the operator store.
func Default() *Store { return New("") }

// Path is the backing file (exported for logs/tests).
func (s *Store) Path() string { return s.path }

// Add appends one record.
func (s *Store) Add(e Entry) error {
	if e.Name == "" {
		return fmt.Errorf("manifest: name is required")
	}
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(raw, '\n'))
	return err
}

// List returns the most recent records first (limit <= 0 means all).
func (s *Store) List(limit int) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.Open(s.path)
	if os.IsNotExist(err) {
		return []Entry{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := make([]Entry, 0, 64)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue // a half-written line must not break the list
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
