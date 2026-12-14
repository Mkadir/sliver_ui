// Package httpc2profile generates and validates HTTP C2 profiles for the
// implants page.
//
// The point is layer 6 of docs/EVASION_REALITY.md: C2 *metadata* is what hosted
// detection actually catches, so a profile must not look like Sliver's stock
// `/news` `.php`/`.woff` `.png` set, must not use a 1-character nonce, and
// should look like traffic from the service it pretends to be.
//
// Blend is deterministic for a given seed so a profile can be regenerated and a
// report can say "which seed produced this". Validate reuses the server-side
// fingerprint analyzer (internal/sliver.AnalyzeHTTPC2Fingerprint) and adds
// structural checks the analyzer does not cover.
package httpc2profile

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"sliverui/internal/sliver"
)

// Presets select the cover service the profile imitates.
const (
	PresetUpdater = "updater" // Windows Update / Delivery Optimization
	PresetCDN     = "cdn"     // static asset CDN (js/css/fonts)
	PresetAPI     = "api"     // JSON sync API
)

var presets = []string{PresetUpdater, PresetCDN, PresetAPI}

// Presets returns the supported preset names.
func Presets() []string { return append([]string{}, presets...) }

// NormalizePreset falls back to the updater preset for unknown input.
func NormalizePreset(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case PresetCDN:
		return PresetCDN
	case PresetAPI:
		return PresetAPI
	default:
		return PresetUpdater
	}
}

// rng is a tiny deterministic byte stream (sha256 counter mode).
type rng struct{ seed []byte }

func newRNG(seed string) *rng { return &rng{seed: []byte(seed)} }

func (r *rng) bytes(n int) []byte {
	out := make([]byte, 0, n)
	for i := 0; len(out) < n; i++ {
		h := sha256.Sum256(append(append([]byte{}, r.seed...), byte(i)))
		out = append(out, h[:]...)
	}
	return out[:n]
}

func (r *rng) pick(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[int(r.bytes(1)[0])%len(list)]
}

func (r *rng) n(min, max int) int {
	if max <= min {
		return min
	}
	return min + int(r.bytes(1)[0])%(max-min+1)
}

func (r *rng) suffix(n int) string {
	return hex.EncodeToString(r.bytes((n + 1) / 2))[:n]
}

// Blend builds a profile for the given preset. Same seed + preset => same
// profile, so the UI can regenerate and the report can cite the seed.
func Blend(seed, preset string) *clientpb.HTTPC2Config {
	preset = NormalizePreset(preset)
	if strings.TrimSpace(seed) == "" {
		seed = "default"
	}
	r := newRNG(seed + "|" + preset)
	cfg := &clientpb.HTTPC2Config{
		Name:          "blend-" + preset + "-" + r.suffix(6),
		ServerConfig:  &clientpb.HTTPC2ServerConfig{RandomVersionHeaders: true},
		ImplantConfig: &clientpb.HTTPC2ImplantConfig{},
	}
	ic := cfg.ImplantConfig
	sc := cfg.ServerConfig
	ic.NonceQueryLength = int32(r.n(6, 12))
	ic.NonceMode = r.pick([]string{"Hex", "Base64URL"})
	ic.NonceQueryArgChars = "abcdefghijklmnopqrstuvwxyz0123456789"
	ic.MinPathGen, ic.MaxPathGen = 2, 3
	ic.MinFileGen, ic.MaxFileGen = 1, 2
	ic.MinPathLength, ic.MaxPathLength = 8, 48

	switch preset {
	case PresetCDN:
		ic.UserAgent = r.pick([]string{
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" +
				fmt.Sprintf("%d", r.n(118, 130)) + ".0.0.0 Safari/537.36",
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:1" + fmt.Sprintf("%d", r.n(20, 34)) + ".0) Gecko/20100101 Firefox/1" + fmt.Sprintf("%d", r.n(20, 34)) + ".0",
		})
		ic.ChromeBaseVersion = int32(r.n(118, 130))
		ic.Extensions = []string{".js", ".css", r.pick([]string{".woff2", ".png", ".svg", ".map"})}
		ic.PathSegments = []*clientpb.HTTPC2PathSegment{
			{Value: r.pick([]string{"static", "assets", "cdn"})},
			{Value: r.pick([]string{"v3", "v11", "dist", "chunks"})},
			{IsFile: true, Value: r.pick([]string{"bundle", "app", "main"})},
		}
		ic.Headers = []*clientpb.HTTPC2Header{
			{Name: "Accept", Value: "*/*", Probability: 100},
			{Name: "Accept-Encoding", Value: "gzip, deflate, br", Probability: 100},
			{Name: "Referer", Value: "https://" + r.pick([]string{"cdn", "static", "assets"}) + "." + r.suffix(5) + ".com/", Probability: 40},
		}
		sc.Headers = []*clientpb.HTTPC2Header{
			{Name: "Content-Type", Value: r.pick([]string{"application/javascript", "text/css", "font/woff2"}), Probability: 100},
			{Name: "Cache-Control", Value: "public, max-age=31536000", Probability: 100},
		}
		sc.Cookies = []*clientpb.HTTPC2Cookie{{Name: r.pick([]string{"_cdn_sid", "edge-cache", "ak_bmsc"})}}

	case PresetAPI:
		ic.UserAgent = r.pick([]string{
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" +
				fmt.Sprintf("%d", r.n(118, 130)) + ".0.0.0 Safari/537.36",
			"Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.1" + fmt.Sprintf("%d", r.n(700, 800)) + "; Pro)",
		})
		ic.Extensions = []string{".json", r.pick([]string{".bin", ".dat", ".msg"})}
		ic.PathSegments = []*clientpb.HTTPC2PathSegment{
			{Value: "api"},
			{Value: r.pick([]string{"v2", "v3", "sync", "graph"})},
			{IsFile: true, Value: r.pick([]string{"sync", "messages", "updates"})},
		}
		ic.Headers = []*clientpb.HTTPC2Header{
			{Name: "Accept", Value: "application/json", Probability: 100},
			{Name: "Accept-Encoding", Value: "gzip, deflate", Probability: 100},
			{Name: "X-Requested-With", Value: "XMLHttpRequest", Probability: 60},
		}
		sc.Headers = []*clientpb.HTTPC2Header{
			{Name: "Content-Type", Value: "application/json", Probability: 100},
			{Name: "X-Content-Type-Options", Value: "nosniff", Probability: 100},
		}
		sc.Cookies = []*clientpb.HTTPC2Cookie{{Name: r.pick([]string{"_api_sid", "session-token", "__Host-sid"})}}

	default: // updater
		ic.UserAgent = r.pick([]string{
			"Microsoft-Delivery-Optimization/10.0",
			"Microsoft BITS/7.8",
			"Windows-Update-Agent/10.0.10011.16384",
		})
		ic.Extensions = []string{".cab", r.pick([]string{".dll", ".exe", ".ps1", ".dat"})}
		ic.PathSegments = []*clientpb.HTTPC2PathSegment{
			{Value: r.pick([]string{"v11", "v10", "do"})},
			{Value: r.pick([]string{"deliveryoptimization", "windowsupdate", "content"})},
			{IsFile: true, Value: r.pick([]string{"files", "download", "payload"})},
		}
		ic.Headers = []*clientpb.HTTPC2Header{
			{Name: "Accept", Value: "*/*", Probability: 100},
			{Name: "Accept-Encoding", Value: "gzip, deflate", Probability: 100},
			{Name: "Range", Value: "bytes=0-", Probability: 30},
		}
		sc.Headers = []*clientpb.HTTPC2Header{
			{Name: "Content-Type", Value: "application/octet-stream", Probability: 100},
			{Name: "Accept-Ranges", Value: "bytes", Probability: 100},
		}
		sc.Cookies = []*clientpb.HTTPC2Cookie{{Name: r.pick([]string{"do-session", "wu-session", "bits-sid"})}}
	}
	return cfg
}

// Validate returns operator-facing warnings for a profile (empty = clean).
// It combines structural checks with the server-side fingerprint analyzer, so a
// profile that still looks like Sliver's stock defaults is reported as such.
func Validate(cfg *clientpb.HTTPC2Config) []string {
	if cfg == nil {
		return []string{"config is empty"}
	}
	w := make([]string, 0, 6)
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		w = append(w, "profile name is empty")
	}
	ic := cfg.ImplantConfig
	if ic == nil {
		w = append(w, "implant config is missing (the client side of the profile)")
		return w
	}
	ua := strings.TrimSpace(ic.UserAgent)
	var exts []string
	for _, e := range ic.Extensions {
		if !strings.HasPrefix(strings.TrimSpace(e), ".") {
			w = append(w, fmt.Sprintf("extension %q should start with a dot", e))
		}
		exts = append(exts, e)
	}
	switch {
	case len(exts) == 0:
		w = append(w, "no extensions: every request URI ends with the same suffix")
	case ic.NonceQueryLength == 0:
		w = append(w, "nonce query length is 0: request URIs are fully predictable")
	case ic.NonceQueryLength < 6:
		w = append(w, fmt.Sprintf("nonce query length %d is short; 6-12 is normal for the cover service", ic.NonceQueryLength))
	}
	if ua == "" {
		w = append(w, "user-agent is empty (the server fills the Sliver default, which is a known IOC)")
	}
	if len(ic.PathSegments) == 0 {
		w = append(w, "no path segments defined")
	}
	for i, seg := range ic.PathSegments {
		if seg == nil || strings.TrimSpace(seg.Value) == "" {
			w = append(w, fmt.Sprintf("path segment %d is empty", i+1))
		}
	}
	if ic.MaxPathGen < ic.MinPathGen {
		w = append(w, "max path gen is below min path gen")
	}
	if ic.MaxFileGen < ic.MinFileGen {
		w = append(w, "max file gen is below min file gen")
	}
	for _, h := range ic.Headers {
		if h == nil || strings.TrimSpace(h.Name) == "" {
			w = append(w, "a header without a name is set on the implant side")
			continue
		}
		if h.Probability <= 0 {
			w = append(w, fmt.Sprintf("header %s has probability %d (never sent)", h.Name, h.Probability))
		}
	}
	if cfg.ServerConfig == nil {
		w = append(w, "server config is missing (response headers/cookies are what a proxy sees)")
	} else if cfg.ServerConfig.RandomVersionHeaders && len(cfg.ServerConfig.Headers) == 0 {
		w = append(w, "random version headers are on but the server sends nothing else")
	}

	var cookies []string
	if cfg.ServerConfig != nil {
		for _, c := range cfg.ServerConfig.Cookies {
			if c != nil && c.Name != "" {
				cookies = append(cookies, c.Name)
			}
		}
	}
	fp := sliver.AnalyzeHTTPC2Fingerprint(name, exts, ic.NonceQueryLength, ua, cookies)
	if fp.LooksDefault {
		// The analyzer explains the stock-default problems in its own words; add
		// them so the operator sees the concrete reason, then dedupe the overlap.
		w = append(w, "profile still matches Sliver's public default fingerprint")
		w = append(w, fp.Reasons...)
	}
	return dedupe(w)
}

// dedupe keeps the first occurrence of each warning (the analyzer and the
// structural checks overlap on purpose, the operator should see it once).
func dedupe(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := in[:0]
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
