package sliver

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bishopfox/sliver/protobuf/cpmfczjv"
	"github.com/bishopfox/sliver/protobuf/mmqembjv"
)

// lsTimeout (see timeouts.go) is separate from opTimeout: listing a directory
// with tens of thousands of entries (or a slow link) routinely needs longer
// than a simple pwd/cd/rm call.

// defaultLsLimit caps a single listing so a 100k-entry directory cannot turn into
// a multi-megabyte JSON response. The UI can ask for more with ?limit=.
const defaultLsLimit = 20000

// maxLsLimit is a hard ceiling even when the client asks for "everything".
const maxLsLimit = 200000

// DefaultLsLimit is the cap the HTTP layer applies when the client does not ask
// for a specific limit.
func DefaultLsLimit() int { return defaultLsLimit }

// FileInfoView is the JSON shape for a directory entry.
type FileInfoView struct {
	Name    string `json:"Name"`
	IsDir   bool   `json:"IsDir"`
	Size    int64  `json:"Size"`
	ModTime int64  `json:"ModTime"`
	Mode    string `json:"Mode"`
}

// DirView is the JSON shape for a directory listing.
//
// Total is the number of entries the implant reported; when it is larger than
// len(Files) the response was capped (limit) and Truncated is true, so the UI can
// offer "load all" instead of silently hiding entries.
type DirView struct {
	Path      string         `json:"Path"`
	Exists    bool           `json:"Exists"`
	Files     []FileInfoView `json:"Files"`
	Total     int            `json:"Total"`
	Truncated bool           `json:"Truncated,omitempty"`
}

func dirToView(d *cpmfczjv.Ls) *DirView {
	return dirToViewLimit(d, 0)
}

// dirToViewLimit converts a listing and keeps at most limit entries (0 = no cap).
func dirToViewLimit(d *cpmfczjv.Ls, limit int) *DirView {
	if d == nil {
		return nil
	}
	out := &DirView{Path: d.Path, Exists: d.Exists}
	files := make([]FileInfoView, 0, len(d.Files))
	for _, f := range d.Files {
		if f == nil {
			continue
		}
		files = append(files, FileInfoView{
			Name:    f.Name,
			IsDir:   f.IsDir,
			Size:    f.Size,
			ModTime: f.ModTime,
			Mode:    f.Mode,
		})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].IsDir != files[j].IsDir {
			return files[i].IsDir
		}
		return files[i].Name < files[j].Name
	})
	out.Total = len(files)
	if limit > 0 && len(files) > limit {
		files = files[:limit]
		out.Truncated = true
	}
	out.Files = files
	return out
}

// Ls lists a directory on the session (uncapped; use LsLimit for big directories).
func (c *Client) Ls(sessionID, path string) (*DirView, error) {
	return c.LsLimit(sessionID, path, 0)
}

// LsLimit lists a directory and keeps at most limit entries (0 = no cap, capped
// at maxLsLimit).
func (c *Client) LsLimit(sessionID, path string, limit int) (*DirView, error) {
	if limit > maxLsLimit {
		limit = maxLsLimit
	}
	ctx, cancel := context.WithTimeout(context.Background(), lsTimeout)
	defer cancel()
	resp, err := c.RPC.Ls(ctx, &cpmfczjv.LsReq{
		Path: path,
		Request: &mmqembjv.Request{
			SessionID: sessionID,
		},
	})
	if err != nil {
		return nil, timeoutErr(fmt.Sprintf("listing %s", path), lsTimeout, "SLIVER_UI_LS_TIMEOUT", err)
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return nil, fmt.Errorf("%s", resp.Response.Err)
	}
	return dirToViewLimit(resp, limit), nil
}

// Pwd returns the current working directory of the session.
func (c *Client) Pwd(sessionID string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.Pwd(ctx, &cpmfczjv.PwdReq{
		Request: &mmqembjv.Request{
			SessionID: sessionID,
		},
	})
	if err != nil {
		return "", err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return "", fmt.Errorf("%s", resp.Response.Err)
	}
	return resp.Path, nil
}

// Cd changes the working directory on the session.
func (c *Client) Cd(sessionID, path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.Cd(ctx, &cpmfczjv.CdReq{
		Path: path,
		Request: &mmqembjv.Request{
			SessionID: sessionID,
		},
	})
	if err != nil {
		return "", err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return "", fmt.Errorf("%s", resp.Response.Err)
	}
	return resp.Path, nil
}

// Download reads a file from the session and returns its base64-encoded data.
func (c *Client) Download(sessionID, path string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), transferTimeout)
	defer cancel()
	resp, err := c.RPC.Download(ctx, &cpmfczjv.VmadlastRoc{
		Path: path,
		Request: &mmqembjv.Request{
			SessionID: sessionID,
		},
	})
	if err != nil {
		return "", "", timeoutErr(fmt.Sprintf("downloading %s", path), transferTimeout, "SLIVER_UI_TRANSFER_TIMEOUT", err)
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return "", "", fmt.Errorf("%s", resp.Response.Err)
	}
	if !resp.Exists {
		return "", "", fmt.Errorf("remote file %q does not exist", path)
	}
	raw, err := decodeDownloadPayload(resp.GetEncoder(), resp.Data)
	if err != nil {
		return "", "", fmt.Errorf("decode download (%s): %w", resp.GetEncoder(), err)
	}
	// Browser <a download> needs a basename, not a remote absolute path.
	name := filepath.Base(strings.ReplaceAll(resp.Path, "\\", "/"))
	if name == "" || name == "." || name == "/" {
		name = filepath.Base(strings.ReplaceAll(path, "\\", "/"))
	}
	return encodeBase64(raw), name, nil
}

// decodeDownloadPayload mirrors the official Sliver client: implant often
// sets Encoder=gzip and sends compressed bytes. Without this, UI downloads
// look like mojibake / unreadable even for plain .txt/.env files.
func decodeDownloadPayload(encoder string, data []byte) ([]byte, error) {
	enc := strings.ToLower(strings.TrimSpace(encoder))
	if enc == "" || enc == "raw" || enc == "none" {
		return data, nil
	}
	if enc != "gzip" {
		return nil, fmt.Errorf("unsupported download encoder %q", encoder)
	}
	if len(data) == 0 {
		return data, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Upload writes data to a file on the session.
func (c *Client) Upload(sessionID, path string, data []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), transferTimeout)
	defer cancel()
	resp, err := c.RPC.Upload(ctx, &cpmfczjv.KnrcyvFsi{
		Path: path,
		Data: data,
		Request: &mmqembjv.Request{
			SessionID: sessionID,
		},
	})
	if err != nil {
		return timeoutErr(fmt.Sprintf("uploading %s (%s)", path, humanArtifactSize(len(data))), transferTimeout, "SLIVER_UI_TRANSFER_TIMEOUT", err)
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return fmt.Errorf("%s", resp.Response.Err)
	}
	return nil
}

// Mkdir creates a directory on the session.
func (c *Client) Mkdir(sessionID, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.Mkdir(ctx, &cpmfczjv.CijirFwg{
		Path: path,
		Request: &mmqembjv.Request{
			SessionID: sessionID,
		},
	})
	if err != nil {
		return err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return fmt.Errorf("%s", resp.Response.Err)
	}
	return nil
}

// Rm removes a file or directory on the session.
func (c *Client) Rm(sessionID, path string, recursive bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.Rm(ctx, &cpmfczjv.RmReq{
		Path:      path,
		Recursive: recursive,
		Force:     true,
		Request: &mmqembjv.Request{
			SessionID: sessionID,
		},
	})
	if err != nil {
		return err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return fmt.Errorf("%s", resp.Response.Err)
	}
	return nil
}

// Mv moves or renames a file on the session.
func (c *Client) Mv(sessionID, src, dst string) error {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.Mv(ctx, &cpmfczjv.MvReq{
		Src: src,
		Dst: dst,
		Request: &mmqembjv.Request{
			SessionID: sessionID,
		},
	})
	if err != nil {
		return err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return fmt.Errorf("%s", resp.Response.Err)
	}
	return nil
}
