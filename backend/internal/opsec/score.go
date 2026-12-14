// Package opsec scores a *planned* implant build against the operational
// mistakes that cause most detections (docs/EVASION_REALITY.md §3): fast loud
// beacons, stock HTTP C2 URIs, debug builds, reused artifact names, persistence
// by default, no execution limits.
//
// Pure logic: no teamserver, no execution, no network. The score is a checklist,
// not a detection prediction — "ok" findings mean "you did the thing operators
// usually forget", not "you are invisible".
package opsec

import (
	"fmt"
	"sort"
	"strings"
)

// Layer numbers refer to the seven detection layers in docs/EVASION_REALITY.md.
type Layer int

const (
	LayerFile      Layer = 1
	LayerExec      Layer = 3
	LayerMemory    Layer = 4
	LayerBehaviour Layer = 5
	LayerNetwork   Layer = 6
	LayerCloud     Layer = 7
)

// Severity levels.
const (
	LevelHigh = "high" // stop and fix: near-certain detection signal
	LevelWarn = "warn" // fix if the engagement allows it
	LevelInfo = "info" // tradeoff worth knowing
	LevelOK   = "ok"   // the good case, shown for feedback
)

// Input is the knobs the generate form actually has.
type Input struct {
	Protocols         []string `json:"protocols"`
	Interval          int64    `json:"interval"`
	Jitter            int64    `json:"jitter"`
	Beacon            bool     `json:"beacon"`
	Format            string   `json:"format"`
	Debug             bool     `json:"debug"`
	Evasion           bool     `json:"evasion"`
	Obfuscate         bool     `json:"obfuscate"`
	ReplaceExisting   bool     `json:"replace_existing"`
	HTTPC2Profile     string   `json:"http_c2_profile"`
	Persistence       string   `json:"persistence"`
	DonorUsed         bool     `json:"donor_used"`
	CanaryDomains     int      `json:"canary_domains"`
	LimitHostname     string   `json:"limit_hostname"`
	LimitDomainJoined bool     `json:"limit_domain_joined"`
	TrimProfile       string   `json:"trim_profile"`
	// Name is the implant/build name; NameReused means this UI host already has a
	// build record under that name (artifact reuse correlates hosts).
	Name       string `json:"name,omitempty"`
	NameReused bool   `json:"name_reused,omitempty"`
}

// Finding is one checklist item.
type Finding struct {
	ID      string `json:"id"`
	Level   string `json:"level"`
	Layer   Layer  `json:"layer"`
	Message string `json:"message"`
	Fix     string `json:"fix,omitempty"`
}

// Report is the scorecard.
type Report struct {
	Score    int       `json:"score"`
	Level    string    `json:"level"`
	Findings []Finding `json:"findings"`
	Summary  string    `json:"summary"`
}

var levelWeight = map[string]int{LevelHigh: 25, LevelWarn: 10, LevelInfo: 0, LevelOK: 0}

// Score evaluates a planned build.
func Score(in Input) Report {
	f := make([]Finding, 0, 12)
	add := func(id, level string, layer Layer, msg, fix string) {
		f = append(f, Finding{ID: id, Level: level, Layer: layer, Message: msg, Fix: fix})
	}

	hasHTTP := false
	for _, p := range in.Protocols {
		switch strings.ToLower(strings.TrimSpace(p)) {
		case "http", "https":
			hasHTTP = true
		}
	}
	profile := strings.TrimSpace(in.HTTPC2Profile)
	if hasHTTP {
		if profile == "" || strings.EqualFold(profile, "default") {
			add("http-profile-stock", LevelHigh, LayerNetwork,
				"HTTP(S) with the stock \"default\" profile: public .php/.js/.woff paths and a 1-character nonce are a documented fingerprint",
				"pick a blended profile (Implants → Blend a profile) or an ms-update style profile")
		} else {
			add("http-profile-set", LevelOK, LayerNetwork,
				fmt.Sprintf("custom HTTP C2 profile %q in use", profile), "")
		}
	}

	if in.Beacon {
		switch {
		case in.Interval <= 0:
			add("interval-unset", LevelHigh, LayerNetwork, "beacon interval is 0 (as fast as possible)", "use 30-120 s")
		case in.Interval < 15:
			add("interval-fast", LevelHigh, LayerNetwork,
				fmt.Sprintf("beacon interval %ds is sub-15s: trivially correlated", in.Interval), "30-120 s")
		case in.Interval < 30:
			add("interval-short", LevelWarn, LayerNetwork,
				fmt.Sprintf("beacon interval %ds is below the usual 30-60 s", in.Interval), "30-120 s")
		}
		pct := int64(0)
		if in.Interval > 0 {
			pct = in.Jitter * 100 / in.Interval
		}
		if in.Jitter <= 0 || pct < 20 {
			add("jitter-low", LevelWarn, LayerNetwork,
				fmt.Sprintf("jitter %d (%d%% of interval) leaves the beacon periodic", in.Jitter, pct),
				"20-40% jitter")
		}
	} else {
		add("session-mode", LevelInfo, LayerNetwork,
			"interactive session keeps a connection open; a beacon with jitter blends better", "")
	}

	if in.Debug {
		add("debug-build", LevelHigh, LayerFile,
			"debug build: -N -l, no inlining, larger binary and debug strings", "regenerate without debug")
	}
	if in.ReplaceExisting {
		add("replace-existing", LevelWarn, LayerCloud,
			"replace_existing overwrites the previous build with the same name: artifact reuse correlates hosts",
			"give every build a unique name")
	}
	if in.NameReused {
		add("name-reused", LevelWarn, LayerCloud,
			fmt.Sprintf("build name %q was used before on this host: two artifacts then share provenance", in.Name),
			"use a per-host name (e.g. lab-01-updater)")
	}
	if strings.EqualFold(in.Format, "exe") && !in.DonorUsed {
		add("no-donor", LevelInfo, LayerFile,
			"no donor metadata: the EXE ships with no version info/manifest, which is itself a signal",
			"Implants → Spoof PE metadata (donor report first)")
	}
	if p := strings.ToLower(strings.TrimSpace(in.Persistence)); p != "" && p != "off" {
		add("persistence-on", LevelWarn, LayerBehaviour,
			fmt.Sprintf("startup persistence %q is one of the loudest single events (T1547/T1053)", p),
			"keep persistence off unless the objective needs it")
	}
	if in.CanaryDomains == 0 {
		add("no-canary", LevelInfo, LayerCloud,
			"no canary domains: you cannot prove the implant ran without waiting for a session", "")
	}
	if strings.TrimSpace(in.LimitHostname) == "" && !in.LimitDomainJoined {
		add("no-limits", LevelInfo, LayerBehaviour,
			"no execution limits: the implant runs on any host it is copied to, including your own test boxes",
			"set hostname or domain-join limits for delivery test builds")
	}
	if !in.Evasion {
		add("evasion-off", LevelInfo, LayerMemory,
			"evasion off: the Donut/shellcode AMSI bypass stays disabled (build default); that is the safer side of the tradeoff", "")
	}
	if !in.Obfuscate {
		add("obfuscate-off", LevelInfo, LayerFile,
			"obfuscate off: symbols are stripped but garble would change the binary structure at +1-3 MB", "")
	}
	switch strings.ToLower(strings.TrimSpace(in.TrimProfile)) {
	case "full":
		add("trim-full", LevelWarn, LayerFile,
			"full implant profile: every feature (wasm/ssh/screenshot/tunnels/pivots) is linked",
			"rebuild the teamserver with SLIVER_TRIM=lite or minimal")
	case "minimal+", "minimalplus":
		add("trim-minimalplus", LevelOK, LayerFile,
			"minimal+ implant profile: no process dump, no debugger probe, no AMSI/ETW patch strings", "")
	case "minimal":
		add("trim-minimal", LevelOK, LayerFile, "minimal implant profile: no process dump, no debugger probe", "")
	}

	score := 100
	for _, x := range f {
		score -= levelWeight[x.Level]
	}
	if score < 0 {
		score = 0
	}
	level := "good"
	switch {
	case score < 60:
		level = "poor"
	case score < 85:
		level = "fair"
	}
	sort.SliceStable(f, func(i, j int) bool { return severity(f[i].Level) < severity(f[j].Level) })
	high, warn := countLevel(f, LevelHigh), countLevel(f, LevelWarn)
	summary := fmt.Sprintf("%d/100 (%s): %d high, %d warn, %d notes",
		score, level, high, warn, len(f)-high-warn)
	return Report{Score: score, Level: level, Findings: f, Summary: summary}
}

func severity(level string) int {
	switch level {
	case LevelHigh:
		return 0
	case LevelWarn:
		return 1
	case LevelInfo:
		return 2
	default:
		return 3
	}
}

func countLevel(f []Finding, level string) int {
	n := 0
	for _, x := range f {
		if x.Level == level {
			n++
		}
	}
	return n
}
