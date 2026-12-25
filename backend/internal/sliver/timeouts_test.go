package sliver

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Budgets must accept Go durations and plain seconds, and fall back on junk.
func TestDurationEnv(t *testing.T) {
	def := 42 * time.Second
	cases := []struct {
		env  string
		want time.Duration
	}{
		{"", def},
		{"10m", 10 * time.Minute},
		{"90s", 90 * time.Second},
		{"120", 120 * time.Second},
		{"garbage", def},
		{"-5", def},
		{"0", def},
	}
	for _, c := range cases {
		t.Setenv("SLIVER_UI_TEST_BUDGET", c.env)
		if got := durationEnv("SLIVER_UI_TEST_BUDGET", def); got != c.want {
			t.Errorf("%q -> %s, want %s", c.env, got, c.want)
		}
	}
}

// Long operations must not be stuck on the old 15 s / 30 s / 120 s caps.
func TestDefaultBudgetsAreGenerous(t *testing.T) {
	b := TimeoutBudgets()
	for name, min := range map[string]int{
		"exec":     600,  // a recursive find / dir /s can take minutes
		"ls":       180,  // huge directory listing
		"transfer": 3600, // big download / upload
		"heavy":    600,  // assembly / sideload / process dump
		"build":    1800, // implant / stage generation
		"connect":  30,
		"op":       60,
		"quick":    15,
	} {
		if b[name] < min {
			t.Errorf("%s budget = %ds, want >= %ds", name, b[name], min)
		}
	}
}

// A deadline error becomes an actionable message naming the env override;
// other errors (and nil) pass through untouched.
func TestTimeoutErr(t *testing.T) {
	msg := timeoutErr("running /usr/bin/find", execTimeout, "SLIVER_UI_EXEC_TIMEOUT", context.DeadlineExceeded).Error()
	for _, want := range []string{"/usr/bin/find", "10m0s", "SLIVER_UI_EXEC_TIMEOUT"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message missing %q: %s", want, msg)
		}
	}
	other := errors.New("rpc error: code = NotFound desc = session not found")
	if got := timeoutErr("x", time.Second, "ENV", other); got != other {
		t.Fatalf("non-deadline error changed: %v", got)
	}
	if timeoutErr("x", time.Second, "ENV", nil) != nil {
		t.Fatal("nil must stay nil")
	}
}
