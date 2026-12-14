package sliver

import (
	"context"
	"fmt"
	"time"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/mmqembjv"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// HTTPC2ProfileView is a JSON-friendly HTTP C2 profile summary / full document.
type HTTPC2ProfileView struct {
	Name          string            `json:"name"`
	Created       int64             `json:"created,omitempty"`
	ServerConfig  map[string]any    `json:"server_config,omitempty"`
	ImplantConfig map[string]any    `json:"implant_config,omitempty"`
	Raw           any               `json:"raw,omitempty"`
	LooksDefault  bool              `json:"looks_default"`
	Fingerprint   HTTPC2Fingerprint `json:"fingerprint"`
}

// ListHTTPC2Profiles returns HTTP C2 profiles known to the Sliver server.
func (c *Client) ListHTTPC2Profiles() ([]HTTPC2ProfileView, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	resp, err := c.RPC.GetHTTPC2Profiles(ctx, &mmqembjv.Empty{})
	if err != nil {
		return nil, err
	}
	out := make([]HTTPC2ProfileView, 0, len(resp.Configs))
	for _, cfg := range resp.Configs {
		if cfg == nil {
			continue
		}
		// GetHTTPC2Profiles returns top-level rows only (no ImplantConfig /
		// cookies). Hydrate by name so the fingerprint checker sees nonce,
		// extensions, UA, and cookies.
		full, err := c.RPC.GetHTTPC2ProfileByName(ctx, &clientpb.C2ProfileReq{Name: cfg.Name})
		if err != nil || full == nil {
			out = append(out, summarizeHTTPC2(cfg))
			continue
		}
		out = append(out, summarizeHTTPC2(full))
	}
	return out, nil
}

// GetHTTPC2Profile returns one profile by name (includes full nested config).
func (c *Client) GetHTTPC2Profile(name string) (*HTTPC2ProfileView, error) {
	if name == "" {
		return nil, fmt.Errorf("profile name is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cfg, err := c.RPC.GetHTTPC2ProfileByName(ctx, &clientpb.C2ProfileReq{Name: name})
	if err != nil {
		return nil, err
	}
	v := summarizeHTTPC2(cfg)
	v.Raw = cfg
	return &v, nil
}

// SaveHTTPC2ProfileRequest is the JSON body for creating/updating a profile.
// Prefer passing a full clientpb-shaped document in `config`, or a raw map that
// unmarshals into HTTPC2Config.
type SaveHTTPC2ProfileRequest struct {
	Overwrite bool                   `json:"overwrite"`
	Config    *clientpb.HTTPC2Config `json:"config"`
}

// SaveHTTPC2Profile stores an HTTP C2 profile on the server.
// Overwrite=true updates an existing profile and fails with NotFound otherwise
// (upstream semantics); use UpsertHTTPC2Profile for editor saves.
func (c *Client) SaveHTTPC2Profile(cfg *clientpb.HTTPC2Config, overwrite bool) error {
	if cfg == nil || cfg.Name == "" {
		return fmt.Errorf("config.name is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := c.RPC.SaveHTTPC2Profile(ctx, &clientpb.HTTPC2ConfigReq{
		Overwrite: overwrite,
		C2Config:  cfg,
	})
	return err
}

// UpsertHTTPC2Profile saves a profile by name, creating it when the name is new
// and updating it in place when it already exists.
//
// Sliver's SaveHTTPC2Profile treats Overwrite=true as "update an existing
// profile" and answers NotFound when the name is unknown (and AlreadyExists for
// a create of a known name), so the editor's single "Save" button has to map to
// one or the other. Try update first (the common case after the first save) and
// fall back to create; both RPC errors are unambiguous, so a race cannot loop.
func (c *Client) UpsertHTTPC2Profile(cfg *clientpb.HTTPC2Config) error {
	if cfg == nil || cfg.Name == "" {
		return fmt.Errorf("config.name is required")
	}
	err := c.SaveHTTPC2Profile(cfg, true)
	if err == nil {
		return nil
	}
	switch status.Code(err) {
	case codes.NotFound: // no such profile yet
		return c.SaveHTTPC2Profile(cfg, false)
	case codes.AlreadyExists: // created between our attempt and the check
		return c.SaveHTTPC2Profile(cfg, true)
	}
	return err
}

func summarizeHTTPC2(cfg *clientpb.HTTPC2Config) HTTPC2ProfileView {
	v := HTTPC2ProfileView{
		Name:    cfg.Name,
		Created: cfg.Created,
	}
	var exts []string
	var nonce int32
	var ua string
	if ic := cfg.ImplantConfig; ic != nil {
		exts = ic.Extensions
		nonce = ic.NonceQueryLength
		ua = ic.UserAgent
		v.ImplantConfig = map[string]any{
			"user_agent":         ic.UserAgent,
			"extensions":         ic.Extensions,
			"path_segment_count": len(ic.PathSegments),
			"header_count":       len(ic.Headers),
			"nonce_query_length": ic.NonceQueryLength,
		}
	}
	var cookies []string
	if sc := cfg.ServerConfig; sc != nil {
		for _, c := range sc.Cookies {
			if c != nil && c.Name != "" {
				cookies = append(cookies, c.Name)
			}
		}
		v.ServerConfig = map[string]any{
			"random_version_headers": sc.RandomVersionHeaders,
			"header_count":           len(sc.Headers),
			"cookie_count":           len(sc.Cookies),
			"cookies":                cookies,
		}
	}
	fp := AnalyzeHTTPC2Fingerprint(cfg.Name, exts, nonce, ua, cookies)
	v.Fingerprint = fp
	v.LooksDefault = fp.LooksDefault
	return v
}
