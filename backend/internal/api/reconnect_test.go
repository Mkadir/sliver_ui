package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestBackoffFor(t *testing.T) {
	base, max := time.Second, 30*time.Second
	cases := map[int]time.Duration{
		0: 0,
		1: time.Second,
		2: 2 * time.Second,
		3: 4 * time.Second,
		4: 8 * time.Second,
		5: 16 * time.Second,
		6: 30 * time.Second, // capped
		9: 30 * time.Second,
	}
	for attempt, want := range cases {
		if got := backoffFor(base, max, attempt); got != want {
			t.Fatalf("backoffFor(%d) = %s, want %s", attempt, got, want)
		}
	}
}

// The supervisor must switch to "reconnecting" as soon as the probe fails and
// re-dial (with retries) instead of leaving the UI dead until a manual click.
func TestSupervisorReconnects(t *testing.T) {
	var dials int32
	var healthy int32
	states := make(chan string, 128)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runSupervisor(ctx, supervisorConfig{
		interval:      2 * time.Millisecond,
		probeTimeout:  50 * time.Millisecond,
		redialTimeout: 50 * time.Millisecond,
		threshold:     1,
		baseBackoff:   time.Millisecond,
		maxBackoff:    2 * time.Millisecond,
		probe: func(context.Context) error {
			if atomic.LoadInt32(&healthy) == 1 {
				return nil
			}
			return context.DeadlineExceeded
		},
		redial: func(context.Context) error {
			if atomic.AddInt32(&dials, 1) < 3 {
				return context.DeadlineExceeded
			}
			atomic.StoreInt32(&healthy, 1)
			return nil
		},
		publish: func(st connStatus) { states <- st.State },
	})

	deadline := time.After(2 * time.Second)
	sawReconnecting, sawConnected := false, false
	for !(sawReconnecting && sawConnected) {
		select {
		case st := <-states:
			switch st {
			case stateReconnecting:
				sawReconnecting = true
			case stateConnected:
				sawConnected = true
			}
		case <-deadline:
			t.Fatalf("supervisor did not recover (reconnecting=%v connected=%v)", sawReconnecting, sawConnected)
		}
	}
	if got := atomic.LoadInt32(&dials); got != 3 {
		t.Fatalf("re-dials = %d, want 3", got)
	}
}

// Without a remembered profile the supervisor stays quiet (no dial storm).
func TestSupervisorIdleWithoutProfile(t *testing.T) {
	var dials int32
	states := make(chan string, 32)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runSupervisor(ctx, supervisorConfig{
		interval:    time.Millisecond,
		threshold:   1,
		baseBackoff: time.Millisecond,
		probe:       func(context.Context) error { return errIdle },
		redial:      func(context.Context) error { atomic.AddInt32(&dials, 1); return nil },
		publish:     func(st connStatus) { states <- st.State },
	})
	select {
	case st := <-states:
		if st != stateIdle {
			t.Fatalf("state = %q, want %q", st, stateIdle)
		}
	case <-time.After(time.Second):
		t.Fatal("no state published")
	}
	time.Sleep(20 * time.Millisecond)
	if got := atomic.LoadInt32(&dials); got != 0 {
		t.Fatalf("dials = %d, want 0 when no profile is remembered", got)
	}
}

func TestSupervisorExitsOnCancel(t *testing.T) {
	done := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		runSupervisor(ctx, supervisorConfig{
			interval: time.Millisecond,
			probe:    func(context.Context) error { return nil },
			redial:   func(context.Context) error { return nil },
		})
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runSupervisor did not return after cancel")
	}
}

func TestConnInfoStates(t *testing.T) {
	srv := New()

	// No client, no profile -> disconnected.
	if got := srv.connInfo(); got.Connected || got.State != stateIdle {
		t.Fatalf("disconnected state = %+v", got)
	}

	// Remembered profile but no live client -> reconnecting (the supervisor's job).
	srv.RememberProfile("lab", "")
	got := srv.connInfo()
	if got.Connected || got.State != stateReconnecting {
		t.Fatalf("reconnecting state = %+v", got)
	}
	if got.Error == "" {
		t.Fatal("reconnecting state must carry an error")
	}

	// Explicit disconnect forgets the profile again.
	srv.ForgetProfile()
	if got := srv.connInfo(); got.State != stateIdle {
		t.Fatalf("after ForgetProfile state = %+v", got)
	}
	if srv.hasProfile() {
		t.Fatal("profile must be forgotten")
	}
}

func TestHandleInfoReportsState(t *testing.T) {
	srv := New()
	srv.RememberProfile("lab", "")
	rec := httptest.NewRecorder()
	srv.handleInfo(rec, httptest.NewRequest(http.MethodGet, "/api/info", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var body struct {
		Connected bool   `json:"connected"`
		State     string `json:"state"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Connected || body.State != stateReconnecting {
		t.Fatalf("body = %+v", body)
	}
}

func TestConnStatusRoundTrip(t *testing.T) {
	srv := New()
	if st := srv.connStatus(); st.State != stateIdle {
		t.Fatalf("initial state = %q", st.State)
	}
	srv.setConnStatus(connStatus{State: stateReconnecting, Error: "boom", Attempts: 3})
	st := srv.connStatus()
	if st.State != stateReconnecting || st.Error != "boom" || st.Attempts != 3 {
		t.Fatalf("status = %+v", st)
	}
}

func TestProfileConfigWithoutProfile(t *testing.T) {
	srv := New()
	if _, err := srv.profileConfig(); err != errIdle {
		t.Fatalf("err = %v, want errIdle", err)
	}
}
