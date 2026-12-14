package api

import (
	"fmt"
	"strings"
)

// listenerBindErr explains the most common listener mistake: typing the host's
// LAN address into the listener's bind address. The teamserver binds inside its
// own network namespace (normally a container), where the host's LAN IP does not
// exist — Docker publishes the port on that IP instead. Sliver only reports the
// raw Go error ("bind: cannot assign requested address"), which reads like a bug.
func listenerBindErr(addr string, port uint32, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if !strings.Contains(msg, "cannot assign requested address") {
		return err
	}
	return fmt.Errorf("%s does not exist on the teamserver host, so nothing can bind %s:%d. "+
		"Use bind address 0.0.0.0 (the container publishes the port on your LAN IP), "+
		"and put that LAN IP in the implant's C2 address — e.g. listener 0.0.0.0:%d, "+
		"implant C2 mtls://<lan-ip>:%d", addr, addr, port, port, port)
}
