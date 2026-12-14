package api

import (
	"errors"
	"strings"
	"testing"
)

// A host LAN IP in the listener bind field must not surface as a raw Go error.
func TestListenerBindErrExplainsLanIP(t *testing.T) {
	raw := errors.New("rpc error: code = Internal desc = listen tcp 192.168.1.7:8891: bind: cannot assign requested address")
	err := listenerBindErr("192.168.1.7", 8891, raw)
	msg := err.Error()
	for _, want := range []string{"192.168.1.7", "0.0.0.0", "LAN IP", "C2", "8891"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("message missing %q: %s", want, msg)
		}
	}
	// Unrelated errors pass through untouched (port in use, permission, ...).
	other := errors.New("listen tcp 0.0.0.0:8888: bind: address already in use")
	if got := listenerBindErr("0.0.0.0", 8888, other); got != other {
		t.Fatalf("unrelated error changed: %v", got)
	}
	if listenerBindErr("x", 1, nil) != nil {
		t.Fatal("nil must stay nil")
	}
}
