package sliver

import (
	"context"
	"time"

	"google.golang.org/grpc"

	"github.com/bishopfox/sliver/protobuf/mmqembjv"
)

// propagateRequestTimeout copies the client-side context deadline into the
// sliver request envelope (Request.Timeout).
//
// Sliver's server uses Request.Timeout — not the gRPC context — as the deadline
// for a session round-trip, and silently falls back to 30 s when it is unset
// (server/rpc/rpc.go: getTimeout → minTimeout). Without this interceptor every
// ls/exec/download/assembly taking longer than 30 s failed server-side with
// "implant timeout", no matter what budget the UI passed in its context.
//
// One interceptor covers every RPC whose request embeds *mmqembjv.Request
// (GetRequest()); async beacon requests are left alone.
func propagateRequestTimeout(
	ctx context.Context,
	method string,
	req, reply any,
	cc *grpc.ClientConn,
	invoker grpc.UnaryInvoker,
	opts ...grpc.CallOption,
) error {
	if r, ok := req.(interface{ GetRequest() *mmqembjv.Request }); ok {
		if pr := r.GetRequest(); pr != nil && pr.Timeout == 0 && !pr.Async {
			if dl, ok := ctx.Deadline(); ok {
				if remaining := time.Until(dl); remaining > time.Second {
					pr.Timeout = int64(remaining)
				}
			}
		}
	}
	return invoker(ctx, method, req, reply, cc, opts...)
}
