package api

import (
	"context"
	"errors"
	"log"
	"time"

	"sliverui/internal/sliver"
)

// Connection states reported by GET /api/info (and shown in the UI banner).
const (
	stateConnected    = "connected"
	stateReconnecting = "reconnecting"
	stateIdle         = "disconnected"
)

// errIdle tells the supervisor there is nothing to reconnect to: no profile has
// been remembered, so it must not dial.
var errIdle = errors.New("no profile")

// connStatus is the last supervisor view of the link.
type connStatus struct {
	State    string    `json:"state"`
	Error    string    `json:"error,omitempty"`
	Attempts int       `json:"attempts"`
	Updated  time.Time `json:"updated"`
}

// supervisorConfig drives the reconnect loop. Every field has a default and the
// hooks are injected, so the loop can be tested without gRPC.
type supervisorConfig struct {
	interval      time.Duration
	probeTimeout  time.Duration
	redialTimeout time.Duration
	threshold     int // consecutive failures before a re-dial is attempted
	baseBackoff   time.Duration
	maxBackoff    time.Duration
	probe         func(context.Context) error
	redial        func(context.Context) error
	publish       func(connStatus)
}

func (c supervisorConfig) withDefaults() supervisorConfig {
	if c.interval <= 0 {
		c.interval = 5 * time.Second
	}
	if c.probeTimeout <= 0 {
		c.probeTimeout = 4 * time.Second
	}
	if c.redialTimeout <= 0 {
		// One re-dial attempt: a WAN teamserver can take longer than 15 s to
		// handshake; the loop retries with backoff, so a larger per-attempt
		// budget only makes slow links succeed sooner.
		c.redialTimeout = 30 * time.Second
	}
	if c.threshold <= 0 {
		c.threshold = 2
	}
	if c.baseBackoff <= 0 {
		c.baseBackoff = 2 * time.Second
	}
	if c.maxBackoff <= 0 {
		c.maxBackoff = 30 * time.Second
	}
	if c.publish == nil {
		c.publish = func(connStatus) {}
	}
	return c
}

// backoffFor returns base*2^(attempt-1) capped at max.
func backoffFor(base, max time.Duration, attempt int) time.Duration {
	if attempt < 1 {
		return 0
	}
	d := base
	for i := 1; i < attempt; i++ {
		d *= 2
		if d >= max {
			return max
		}
	}
	if d > max {
		return max
	}
	return d
}

// runSupervisor keeps the gRPC link healthy: it probes on an interval, reports
// "reconnecting" as soon as the probe fails (so the UI does not look dead while
// gRPC heals itself), and after `threshold` failures performs a full re-dial
// from the remembered profile, backing off exponentially.
func runSupervisor(ctx context.Context, in supervisorConfig) {
	cfg := in.withDefaults()
	if cfg.probe == nil || cfg.redial == nil {
		return
	}
	ticker := time.NewTicker(cfg.interval)
	defer ticker.Stop()

	var failures, attempts int
	var nextDial time.Time
	publish := func(state, errMsg string) {
		cfg.publish(connStatus{State: state, Error: errMsg, Attempts: attempts, Updated: time.Now()})
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		pctx, cancel := context.WithTimeout(ctx, cfg.probeTimeout)
		err := cfg.probe(pctx)
		cancel()
		if errors.Is(err, errIdle) {
			failures, attempts = 0, 0
			nextDial = time.Time{}
			publish(stateIdle, "")
			continue
		}
		if err == nil {
			if failures > 0 || attempts > 0 {
				log.Printf("[supervisor] connection healthy again (failed probes: %d, re-dials: %d)", failures, attempts)
			}
			failures, attempts = 0, 0
			nextDial = time.Time{}
			publish(stateConnected, "")
			continue
		}

		failures++
		publish(stateReconnecting, err.Error())
		if failures < cfg.threshold || time.Now().Before(nextDial) {
			continue
		}

		attempts++
		rctx, cancelRedial := context.WithTimeout(ctx, cfg.redialTimeout)
		rerr := cfg.redial(rctx)
		cancelRedial()
		if rerr == nil {
			log.Printf("[supervisor] re-dial succeeded (attempt %d)", attempts)
			failures, attempts = 0, 0
			nextDial = time.Time{}
			publish(stateConnected, "")
			continue
		}
		wait := backoffFor(cfg.baseBackoff, cfg.maxBackoff, attempts)
		nextDial = time.Now().Add(wait)
		log.Printf("[supervisor] re-dial attempt %d failed: %v (next in %s)", attempts, rerr, wait)
		publish(stateReconnecting, rerr.Error())
	}
}

var _ = sliver.ProfileConfig{}

// RememberProfile stores the credentials used for the current connection so the
// supervisor can re-dial without operator input. Pass either a profile name (the
// JSON is read back from the config dirs) or the raw profile content.
func (s *Server) RememberProfile(name, content string) {
	s.profileMu.Lock()
	s.profileName = name
	s.profileContent = content
	s.profileMu.Unlock()
}

// ForgetProfile drops the remembered credentials (explicit disconnect).
func (s *Server) ForgetProfile() {
	s.RememberProfile("", "")
	s.setConnStatus(connStatus{State: stateIdle, Updated: time.Now()})
}

func (s *Server) hasProfile() bool {
	s.profileMu.Lock()
	defer s.profileMu.Unlock()
	return s.profileName != "" || s.profileContent != ""
}

// profileConfig rebuilds the gRPC profile for a re-dial.
func (s *Server) profileConfig() (*sliver.ProfileConfig, error) {
	s.profileMu.Lock()
	name, content := s.profileName, s.profileContent
	s.profileMu.Unlock()
	if content != "" {
		return sliver.ParseProfile([]byte(content))
	}
	if name != "" {
		return sliver.LoadProfile(name)
	}
	return nil, errIdle
}

func (s *Server) setConnStatus(st connStatus) {
	s.statusMu.Lock()
	s.status = st
	s.statusMu.Unlock()
}

// connStatus returns the last supervisor view.
func (s *Server) connStatus() connStatus {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	st := s.status
	if st.State == "" {
		st.State = stateIdle
	}
	return st
}

// pingCached probes the link at most once per ttl so N browser tabs polling
// /api/info do not translate into N GetVersion RPCs.
func (s *Server) pingCached(ttl time.Duration) (string, error) {
	s.pingMu.Lock()
	defer s.pingMu.Unlock()
	if !s.pingAt.IsZero() && time.Since(s.pingAt) < ttl {
		return s.pingVersion, s.pingErr
	}
	c := s.Client()
	var ver string
	var err error
	if c == nil {
		err = errors.New("not connected")
	} else {
		ver, err = c.Version()
	}
	s.pingAt, s.pingVersion, s.pingErr = time.Now(), ver, err
	return ver, err
}

// startSupervisor launches the reconnect loop once.
func (s *Server) startSupervisor() {
	s.supOnce.Do(func() {
		cfg := supervisorConfig{
			probe: func(ctx context.Context) error {
				c := s.Client()
				if c == nil {
					if !s.hasProfile() {
						return errIdle
					}
					return errors.New("not connected")
				}
				return c.Probe(ctx)
			},
			redial: func(ctx context.Context) error {
				profile, err := s.profileConfig()
				if err != nil {
					return err
				}
				dial := s.dial
				if dial == nil {
					dial = sliver.Connect
				}
				client, err := dial(profile)
				if err != nil {
					return err
				}
				if err := client.Probe(ctx); err != nil {
					client.Close()
					return err
				}
				log.Printf("[supervisor] re-dialed sliver-server (%s)", client.Profile)
				s.SetClient(client)
				return nil
			},
			publish: s.setConnStatus,
		}
		go runSupervisor(context.Background(), cfg)
	})
}

// connInfo is the health view GET /api/info returns.
type connInfo struct {
	Connected bool   `json:"connected"`
	State     string `json:"state"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
	Attempts  int    `json:"attempts,omitempty"`
}

func (s *Server) connInfo() connInfo {
	ver, err := s.pingCached(2 * time.Second)
	st := s.connStatus()
	if err == nil {
		return connInfo{Connected: true, State: stateConnected, Version: ver}
	}
	state := stateIdle
	if s.hasProfile() {
		state = stateReconnecting
	}
	msg := err.Error()
	if st.State == stateReconnecting && st.Error != "" {
		msg = st.Error
	}
	return connInfo{Connected: false, State: state, Error: msg, Attempts: st.Attempts}
}
