package sliver

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/bishopfox/sliver/protobuf/mmqembjv"
)

type fakeEnvelope struct{ req *mmqembjv.Request }

func (f *fakeEnvelope) GetRequest() *mmqembjv.Request { return f.req }

func TestPropagateRequestTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	invoked := false
	invoker := func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, opts ...grpc.CallOption) error {
		invoked = true
		return nil
	}

	// Deadline copied into the envelope: sliver's server would otherwise cut at 30 s.
	r := &fakeEnvelope{req: &mmqembjv.Request{SessionID: "s1"}}
	if err := propagateRequestTimeout(ctx, "/rpc.Execute", r, nil, nil, invoker); err != nil {
		t.Fatal(err)
	}
	if !invoked {
		t.Fatal("invoker not called")
	}
	if r.req.Timeout < int64(80*time.Second) || r.req.Timeout > int64(90*time.Second) {
		t.Fatalf("timeout = %d, want ~90s in ns", r.req.Timeout)
	}

	// Async beacon requests are not session round-trips; leave them alone.
	a := &fakeEnvelope{req: &mmqembjv.Request{BeaconID: "b1", Async: true}}
	_ = propagateRequestTimeout(ctx, "/rpc.BeaconExecute", a, nil, nil, invoker)
	if a.req.Timeout != 0 {
		t.Fatalf("async envelope got a timeout: %d", a.req.Timeout)
	}

	// An explicit Request.Timeout wins.
	e := &fakeEnvelope{req: &mmqembjv.Request{SessionID: "s1", Timeout: int64(5 * time.Second)}}
	_ = propagateRequestTimeout(ctx, "/rpc.Execute", e, nil, nil, invoker)
	if e.req.Timeout != int64(5*time.Second) {
		t.Fatalf("explicit timeout overwritten: %d", e.req.Timeout)
	}

	// No deadline → nothing to copy.
	u := &fakeEnvelope{req: &mmqembjv.Request{SessionID: "s1"}}
	_ = propagateRequestTimeout(context.Background(), "/rpc.Execute", u, nil, nil, invoker)
	if u.req.Timeout != 0 {
		t.Fatalf("timeout set without a deadline: %d", u.req.Timeout)
	}
}

// Sliver's server-side "implant timeout" must be reported like a deadline.
func TestTimeoutErrRecognisesImplantTimeout(t *testing.T) {
	err := timeoutErr("listing /", lsTimeout, "SLIVER_UI_LS_TIMEOUT", errString("rpc error: code = Unknown desc = implant timeout"))
	if err == nil || !strings.Contains(err.Error(), "SLIVER_UI_LS_TIMEOUT") {
		t.Fatalf("implant timeout not mapped: %v", err)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
