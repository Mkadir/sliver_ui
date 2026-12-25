package sliver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Timeout budgets for sliver-server RPCs.
//
// The old code hard-coded 15 s / 30 s / 120 s caps everywhere, so a recursive
// `find`/`dir /s`, a listing of a 100k-entry directory, a slow link or a large
// download died with a bare "context deadline exceeded". Every budget below can
// be raised without a rebuild:
//
//	SLIVER_UI_QUICK_TIMEOUT      list/kill/metadata                 (default 15s)
//	SLIVER_UI_OP_TIMEOUT         ps/env/netstat/pwd/cd              (default 60s)
//	SLIVER_UI_LS_TIMEOUT         directory listing                  (default 3m)
//	SLIVER_UI_EXEC_TIMEOUT       session command, alias, runas      (default 10m)
//	SLIVER_UI_HEAVY_TIMEOUT      assembly, sideload, dump, RDI, msf (default 10m)
//	SLIVER_UI_TRANSFER_TIMEOUT   download / upload                  (default 60m)
//	SLIVER_UI_CONNECT_TIMEOUT    dialing the teamserver             (default 30s)
//	SLIVER_UI_BUILD_TIMEOUT      implant/stage generation           (default 30m)
//
// Values accept Go durations ("10m", "90s") or a plain number of seconds.
func durationEnv(name string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return def
}

var (
	quickTimeout    = durationEnv("SLIVER_UI_QUICK_TIMEOUT", 15*time.Second)
	opTimeout       = durationEnv("SLIVER_UI_OP_TIMEOUT", 60*time.Second)
	lsTimeout       = durationEnv("SLIVER_UI_LS_TIMEOUT", 3*time.Minute)
	execTimeout     = durationEnv("SLIVER_UI_EXEC_TIMEOUT", 10*time.Minute)
	heavyTimeout    = durationEnv("SLIVER_UI_HEAVY_TIMEOUT", 10*time.Minute)
	transferTimeout = durationEnv("SLIVER_UI_TRANSFER_TIMEOUT", 60*time.Minute)
	connectTimeout  = durationEnv("SLIVER_UI_CONNECT_TIMEOUT", 30*time.Second)
	buildTimeout    = durationEnv("SLIVER_UI_BUILD_TIMEOUT", 30*time.Minute)
)

// TimeoutBudgets reports the effective RPC budgets (seconds) so the UI can show
// what "default" means and operators can see an env override took effect.
func TimeoutBudgets() map[string]int {
	return map[string]int{
		"quick":    int(quickTimeout / time.Second),
		"op":       int(opTimeout / time.Second),
		"ls":       int(lsTimeout / time.Second),
		"exec":     int(execTimeout / time.Second),
		"heavy":    int(heavyTimeout / time.Second),
		"transfer": int(transferTimeout / time.Second),
		"connect":  int(connectTimeout / time.Second),
		"build":    int(buildTimeout / time.Second),
	}
}

// isDeadline reports whether err is (or wraps) a context / gRPC deadline or
// sliver's own "implant timeout" (the server-side Request.Timeout fired).
func isDeadline(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if status.Code(err) == codes.DeadlineExceeded {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "implant timeout")
}

// timeoutErr turns a bare "context deadline exceeded" into an operator-facing
// explanation that names the budget and the env var that raises it. Everything
// else passes through unchanged.
func timeoutErr(op string, budget time.Duration, env string, err error) error {
	if err == nil {
		return nil
	}
	if !isDeadline(err) {
		return err
	}
	hint := ""
	if env != "" {
		hint = fmt.Sprintf(" — raise %s (e.g. %s=30m) for operations that legitimately take longer", env, env)
	}
	return fmt.Errorf(
		"%s gave up after %s: the teamserver RPC hit the deadline; the task may still be running on the target%s",
		op, budget, hint,
	)
}
