package api

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"sliverui/internal/httpc2profile"
	"sliverui/internal/manifest"
	"sliverui/internal/opsec"
	"sliverui/internal/sliver"
)

// handleOpsecScore evaluates a *planned* build (no teamserver call) and returns
// the checklist operators should see before pressing Generate.
func (s *Server) handleOpsecScore(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var in opsec.Input
	if !decodeBody(w, r, &in) {
		return
	}
	if in.TrimProfile == "" {
		in.TrimProfile = CurrentImplantProfile().Profile
	}
	// Name reuse is checked against the local build manifest, so the scorecard
	// can warn *before* a duplicate artifact is produced.
	if name := strings.TrimSpace(in.Name); name != "" {
		if entries, err := manifest.Default().List(0); err == nil {
			for _, e := range entries {
				if e.Name == name {
					in.NameReused = true
					break
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, opsec.Score(in))
}

// handleBuildManifest lists the local build records (newest first).
func (s *Server) handleBuildManifest(w http.ResponseWriter, r *http.Request) {
	limit := 25
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	entries, err := manifest.Default().List(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"builds": entries})
}

// httpProtocols reports whether the request uses HTTP(S) — the only transports
// that carry an HTTP C2 profile.
func httpProtocols(req *sliver.GenerateRequest) bool {
	if req == nil {
		return false
	}
	for _, c2 := range req.C2 {
		switch strings.ToLower(strings.TrimSpace(c2.Protocol)) {
		case "http", "https":
			return true
		}
	}
	return false
}

// needsAutoBlend is true when the operator left the HTTP C2 profile empty or on
// the stock "default" — the teamserver rejects that (ErrDefaultHTTPC2), so the
// UI blends a per-build profile instead of failing.
func needsAutoBlend(req *sliver.GenerateRequest) bool {
	if !httpProtocols(req) {
		return false
	}
	p := strings.TrimSpace(req.HTTPC2Profile)
	return p == "" || strings.EqualFold(p, "default")
}

// ensureHTTPC2Profile blends + saves a per-build profile when needed and returns
// the profile name the generate will use ("" when the transport is not HTTP).
func (s *Server) ensureHTTPC2Profile(c *sliver.Client, req *sliver.GenerateRequest) (string, error) {
	if !needsAutoBlend(req) {
		return req.HTTPC2Profile, nil
	}
	preset := httpc2profile.NormalizePreset(req.AutoBlendPreset)
	// Seed with the implant name so two builds never share a URI set, and a
	// re-run of the same name regenerates the same profile.
	cfg := httpc2profile.Blend(req.Name+"|"+preset, preset)
	if err := c.SaveHTTPC2Profile(cfg, false); err != nil {
		// Name already exists (regenerate of the same seed): overwrite once.
		if err2 := c.SaveHTTPC2Profile(cfg, true); err2 != nil {
			return "", fmt.Errorf("auto-blend http c2 profile: %w", err)
		}
	}
	req.HTTPC2Profile = cfg.Name
	return cfg.Name, nil
}

// recordBuild appends a manifest entry for a successful generate and returns
// uniqueness warnings (reused name / identical artifact under another name).
// Failures are logged, never fatal: a missing record must not lose the artifact.
func recordBuild(req *sliver.GenerateRequest, result map[string]any) []string {
	if req == nil {
		return nil
	}
	warnings := make([]string, 0, 2)
	prior, _ := manifest.Default().List(0)
	nameHits := 0
	latestSHA := ""
	latestIsNewest := false
	for _, e := range prior {
		if e.Name != req.Name {
			continue
		}
		nameHits++
		if !latestIsNewest {
			latestSHA, latestIsNewest = e.SHA256, true // List is newest-first
		}
	}
	if nameHits > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"build name %q already exists on this host (%d previous build(s), newest sha %s): provenance now spans several artifacts",
			req.Name, nameHits, shortSHA(latestSHA)))
	}
	entry := manifest.Entry{
		Name:          req.Name,
		OS:            req.OS,
		Arch:          req.Arch,
		Format:        req.Format,
		Interval:      req.Interval,
		Jitter:        req.Jitter,
		HTTPC2Profile: req.HTTPC2Profile,
		TrimProfile:   CurrentImplantProfile().Profile,
	}
	for _, c := range req.C2 {
		if c.Protocol != "" {
			entry.C2 = append(entry.C2, c.Protocol)
		}
	}
	if v, ok := result["sha256"].(string); ok {
		entry.SHA256 = v
	}
	if v, ok := result["size"].(float64); ok {
		entry.Size = int(v)
	}
	// Identical bytes under a different name: the hash already exists here.
	if entry.SHA256 != "" {
		for _, e := range prior {
			if e.SHA256 == entry.SHA256 && e.Name != entry.Name {
				warnings = append(warnings, fmt.Sprintf(
					"identical artifact already built as %q (sha %s): two names, one file",
					e.Name, shortSHA(e.SHA256)))
				break
			}
		}
	}
	rep := opsec.Score(opsec.Input{
		Protocols:         entry.C2,
		Interval:          req.Interval,
		Jitter:            req.Jitter,
		Beacon:            req.IsBeacon,
		Format:            req.Format,
		Debug:             req.Debug,
		Evasion:           req.Evasion,
		Obfuscate:         req.Obfuscate,
		ReplaceExisting:   req.ReplaceExisting,
		HTTPC2Profile:     req.HTTPC2Profile,
		CanaryDomains:     len(req.CanaryDomains),
		LimitHostname:     req.LimitHostname,
		LimitDomainJoined: req.LimitDomainJoined,
		TrimProfile:       entry.TrimProfile,
		Name:              req.Name,
	})
	entry.Score, entry.Level = rep.Score, rep.Level
	if err := manifest.Default().Add(entry); err != nil {
		log.Printf("[manifest] record %q: %v", entry.Name, err)
	}
	return warnings
}

// shortSHA trims a hash for operator-facing messages.
func shortSHA(sha string) string {
	if len(sha) <= 12 {
		return sha
	}
	return sha[:12]
}
