package opsec

import (
	"strings"
	"testing"
)

func find(rep Report, id string) *Finding {
	for i := range rep.Findings {
		if rep.Findings[i].ID == id {
			return &rep.Findings[i]
		}
	}
	return nil
}

// The checklist must catch the mistakes that actually get engagements burned.
// Name reuse is a layer-7 problem: two artifacts that share a build name share
// provenance in the debrief, and the manifest is what knows about it.
func TestScoreNameReused(t *testing.T) {
	rep := Score(Input{Protocols: []string{"mtls"}, Beacon: true, Interval: 60, Jitter: 30,
		Name: "lab-1", NameReused: true})
	f := find(rep, "name-reused")
	if f == nil || f.Level != LevelWarn {
		t.Fatalf("name-reused = %+v", f)
	}
	clean := Score(Input{Protocols: []string{"mtls"}, Beacon: true, Interval: 60, Jitter: 30, Name: "lab-2"})
	if find(clean, "name-reused") != nil {
		t.Fatal("unused name must not warn")
	}
}

func TestScoreWorstCase(t *testing.T) {
	rep := Score(Input{
		Protocols:       []string{"https"},
		Beacon:          true,
		Interval:        5,
		Jitter:          0,
		Format:          "exe",
		Debug:           true,
		ReplaceExisting: true,
		HTTPC2Profile:   "default",
		Persistence:     "runkey_hkcu",
		TrimProfile:     "full",
	})
	for _, id := range []string{
		"http-profile-stock", "interval-fast", "jitter-low", "debug-build",
		"replace-existing", "no-donor", "persistence-on", "no-canary",
		"no-limits", "trim-full",
	} {
		if find(rep, id) == nil {
			t.Errorf("missing finding %q in %+v", id, rep.Findings)
		}
	}
	if rep.Level != "poor" || rep.Score >= 60 {
		t.Fatalf("worst case scored %d (%s), want poor", rep.Score, rep.Level)
	}
	if rep.Findings[0].Level != LevelHigh {
		t.Fatalf("high findings must sort first: %+v", rep.Findings[0])
	}
	if !strings.Contains(rep.Summary, "high") {
		t.Fatalf("summary = %q", rep.Summary)
	}
}

func TestScoreGoodCase(t *testing.T) {
	rep := Score(Input{
		Protocols:     []string{"mtls"},
		Beacon:        true,
		Interval:      60,
		Jitter:        30,
		Format:        "exe",
		DonorUsed:     true,
		CanaryDomains: 2,
		LimitHostname: "ws-lab-01",
		TrimProfile:   "minimal",
		Evasion:       true,
		Obfuscate:     true,
	})
	if rep.Score != 100 || rep.Level != "good" {
		t.Fatalf("clean plan scored %d (%s): %+v", rep.Score, rep.Level, rep.Findings)
	}
	if find(rep, "trim-minimal") == nil {
		t.Error("minimal trim should be reported as an ok finding")
	}
}

func TestScoreHTTPProfileOK(t *testing.T) {
	rep := Score(Input{
		Protocols:     []string{"https"},
		Beacon:        true,
		Interval:      45,
		Jitter:        20,
		HTTPC2Profile: "blend-updater-abc123",
		TrimProfile:   "lite",
	})
	if f := find(rep, "http-profile-set"); f == nil || f.Level != LevelOK {
		t.Fatalf("blended profile = %+v", f)
	}
	if find(rep, "http-profile-stock") != nil {
		t.Fatal("blended profile must not be reported as stock")
	}
}

func TestScoreIntervalBands(t *testing.T) {
	for _, tc := range []struct {
		interval, jitter int64
		want             string
	}{
		{0, 10, "interval-unset"},
		{10, 30, "interval-fast"},
		{25, 30, "interval-short"},
		{120, 30, ""},
	} {
		rep := Score(Input{Protocols: []string{"mtls"}, Beacon: true, Interval: tc.interval, Jitter: tc.jitter})
		if tc.want == "" {
			for _, id := range []string{"interval-unset", "interval-fast", "interval-short"} {
				if find(rep, id) != nil {
					t.Errorf("interval %ds should not trip %s", tc.interval, id)
				}
			}
			continue
		}
		if find(rep, tc.want) == nil {
			t.Errorf("interval %ds should trip %s: %+v", tc.interval, tc.want, rep.Findings)
		}
	}
}

func TestScoreSessionModeAndJitter(t *testing.T) {
	rep := Score(Input{Protocols: []string{"mtls"}, Beacon: false})
	if find(rep, "session-mode") == nil {
		t.Fatal("session mode should be reported")
	}
	rep = Score(Input{Protocols: []string{"mtls"}, Beacon: true, Interval: 60, Jitter: 5})
	if find(rep, "jitter-low") == nil {
		t.Fatalf("5%% jitter should warn: %+v", rep.Findings)
	}
}
