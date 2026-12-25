package sliver

import (
	"context"
	"encoding/base64"
	"fmt"
	"sort"
	"time"

	"github.com/bishopfox/sliver/protobuf/cpmfczjv"
	"github.com/bishopfox/sliver/protobuf/mmqembjv"
)

func encodeBase64(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

func decodeOptionalB64(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// IfaceView is the JSON shape for a network interface.
type IfaceView struct {
	Index       int32    `json:"Index"`
	Name        string   `json:"Name"`
	MAC         string   `json:"MAC"`
	IPAddresses []string `json:"IPAddresses"`
}

// Yfgcntaq returns network interfaces of the session.
func (c *Client) Yfgcntaq(sessionID string) ([]IfaceView, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.Yfgcntaq(ctx, &cpmfczjv.YfgcntaqRoc{
		Request: &mmqembjv.Request{SessionID: sessionID},
	})
	if err != nil {
		return nil, err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return nil, fmt.Errorf("%s", resp.Response.Err)
	}
	out := make([]IfaceView, 0, len(resp.NetInterfaces))
	for _, ni := range resp.NetInterfaces {
		if ni == nil {
			continue
		}
		ips := ni.IPAddresses
		if ips == nil {
			ips = []string{}
		}
		out = append(out, IfaceView{
			Index:       ni.Index,
			Name:        ni.Name,
			MAC:         ni.MAC,
			IPAddresses: ips,
		})
	}
	return out, nil
}

// ProcessView is the JSON shape for a process.
type ProcessView struct {
	PID        int32    `json:"PID"`
	PPID       int32    `json:"PPID"`
	Executable string   `json:"Executable"`
	Owner      string   `json:"Owner"`
	SessionID  int32    `json:"SessionID"`
	CmdLine    []string `json:"CmdLine"`
}

// Ps lists processes running on the session.
func (c *Client) Ps(sessionID string) ([]ProcessView, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.Ps(ctx, &cpmfczjv.PsReq{
		Request: &mmqembjv.Request{SessionID: sessionID},
	})
	if err != nil {
		return nil, err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return nil, fmt.Errorf("%s", resp.Response.Err)
	}
	out := make([]ProcessView, 0, len(resp.Processes))
	for _, p := range resp.Processes {
		if p == nil {
			continue
		}
		cmd := p.CmdLine
		if cmd == nil {
			cmd = []string{}
		}
		out = append(out, ProcessView{
			PID:        p.Pid,
			PPID:       p.Ppid,
			Executable: p.Executable,
			Owner:      p.Owner,
			SessionID:  p.SessionID,
			CmdLine:    cmd,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}

// KillProcess terminates a process on the session.
func (c *Client) KillProcess(sessionID string, pid int32, force bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.Lgxegbsdw(ctx, &cpmfczjv.LgxegbsdwZqs{
		Pid:   pid,
		Force: force,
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

// SockEntryView is the JSON shape for a netstat entry.
type SockEntryView struct {
	Protocol    string `json:"Protocol"`
	LocalAddr   string `json:"LocalAddr"`
	LocalPort   uint32 `json:"LocalPort"`
	RemoteAddr  string `json:"RemoteAddr"`
	RemotePort  uint32 `json:"RemotePort"`
	State       string `json:"State"`
	UID         uint32 `json:"UID"`
	ProcessName string `json:"ProcessName"`
}

// Netstat lists open network connections on the session.
func (c *Client) Netstat(sessionID string) ([]SockEntryView, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.Netstat(ctx, &cpmfczjv.FgzitqnZwu{
		TCP: true,
		UDP: true,
		IP4: true,
		IP6: true,
		Request: &mmqembjv.Request{
			SessionID: sessionID,
		},
	})
	if err != nil {
		return nil, err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return nil, fmt.Errorf("%s", resp.Response.Err)
	}
	out := make([]SockEntryView, 0, len(resp.Entries))
	for _, e := range resp.Entries {
		if e == nil {
			continue
		}
		entry := SockEntryView{
			Protocol: e.Protocol,
			State:    e.SkState,
			UID:      e.UID,
		}
		if e.LocalAddr != nil {
			entry.LocalAddr = e.LocalAddr.Ip
			entry.LocalPort = e.LocalAddr.Port
		}
		if e.RemoteAddr != nil {
			entry.RemoteAddr = e.RemoteAddr.Ip
			entry.RemotePort = e.RemoteAddr.Port
		}
		if e.Process != nil {
			entry.ProcessName = e.Process.Executable
		}
		out = append(out, entry)
	}
	return out, nil
}

// EnvView is the JSON shape for an environment variable.
type EnvView struct {
	Key   string `json:"Key"`
	Value string `json:"Value"`
}

// GetEnv lists environment variables of the session.
func (c *Client) GetEnv(sessionID string) ([]EnvView, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.GetEnv(ctx, &cpmfczjv.EnvReq{
		Request: &mmqembjv.Request{SessionID: sessionID},
	})
	if err != nil {
		return nil, err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return nil, fmt.Errorf("%s", resp.Response.Err)
	}
	out := make([]EnvView, 0, len(resp.Variables))
	for _, v := range resp.Variables {
		if v == nil {
			continue
		}
		out = append(out, EnvView{Key: v.Key, Value: v.Value})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// SetEnv sets an environment variable on the session.
func (c *Client) SetEnv(sessionID, key, value string) error {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.SetEnv(ctx, &cpmfczjv.IgzQndFsi{
		Variable: &mmqembjv.EnvVar{Key: key, Value: value},
		Request:  &mmqembjv.Request{SessionID: sessionID},
	})
	if err != nil {
		return err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return fmt.Errorf("%s", resp.Response.Err)
	}
	return nil
}

// KnwwtAhb removes an environment variable on the session.
func (c *Client) KnwwtAhb(sessionID, key string) error {
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	resp, err := c.RPC.KnwwtAhb(ctx, &cpmfczjv.KnwwtAhbRoc{
		Name:    key,
		Request: &mmqembjv.Request{SessionID: sessionID},
	})
	if err != nil {
		return err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return fmt.Errorf("%s", resp.Response.Err)
	}
	return nil
}

// ExecResult is the JSON shape of an execute result.
type ExecResult struct {
	Status uint32 `json:"Status"`
	Stdout string `json:"Stdout"`
	Stderr string `json:"Stderr"`
	PID    uint32 `json:"PID"`
}

// Execute runs a binary on the session and captures output.
func (c *Client) Execute(sessionID, path string, args []string) (*ExecResult, error) {
	return c.ExecuteTimeout(sessionID, path, args, 0)
}

// ExecuteTimeout is Execute with an explicit budget (0 = the SLIVER_UI_EXEC_TIMEOUT
// default, 10 minutes). Recursive searches (find, dir /s, Get-ChildItem -Recurse,
// grep -r) routinely need minutes, so a fixed 120 s cap used to cut them off.
func (c *Client) ExecuteTimeout(sessionID, path string, args []string, timeout time.Duration) (*ExecResult, error) {
	budget := execTimeout
	if timeout > 0 {
		budget = timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	resp, err := c.RPC.Execute(ctx, &cpmfczjv.UviysfwZwu{
		Path:   path,
		Args:   args,
		Output: true,
		Request: &mmqembjv.Request{
			SessionID: sessionID,
		},
	})
	if err != nil {
		return nil, timeoutErr(fmt.Sprintf("running %s", path), budget, "SLIVER_UI_EXEC_TIMEOUT", err)
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return nil, fmt.Errorf("%s", resp.Response.Err)
	}
	return &ExecResult{
		Status: resp.Status,
		Stdout: string(resp.Stdout),
		Stderr: string(resp.Stderr),
		PID:    resp.Pid,
	}, nil
}

// Screenshot takes a screenshot on the session and returns base64 PNG data.
func (c *Client) Screenshot(sessionID string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), heavyTimeout)
	defer cancel()
	resp, err := c.RPC.Screenshot(ctx, &cpmfczjv.IaxwcbkpqzZew{
		Request: &mmqembjv.Request{SessionID: sessionID},
	})
	if err != nil {
		return "", err
	}
	if resp.Response != nil && resp.Response.Err != "" {
		return "", fmt.Errorf("%s", resp.Response.Err)
	}
	return encodeBase64(resp.Data), nil
}
