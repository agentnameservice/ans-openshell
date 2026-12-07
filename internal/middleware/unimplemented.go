package middleware

import (
	"context"
	"log/slog"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// UnaryInterceptors returns the unary interceptors of a server that serves s,
// in the order they run: auth, then a logger of calls to RPCs s does not
// implement. Running after auth, the logger names the caller and stays silent
// for a call auth refused.
func (s *Service) UnaryInterceptors(auth grpc.UnaryServerInterceptor) []grpc.UnaryServerInterceptor {
	return []grpc.UnaryServerInterceptor{auth, s.logUnimplemented}
}

// logUnimplemented logs a call that ends in Unimplemented. The generated stubs
// answer such a call before any service code runs, so without this a
// supervisor that calls an RPC this service does not serve, the legacy request
// RPC for one, leaves no trace here.
func (s *Service) logUnimplemented(ctx context.Context, req any, info *grpc.UnaryServerInfo,
	handler grpc.UnaryHandler) (any, error) {
	resp, err := handler(ctx, req)
	if status.Code(err) == codes.Unimplemented {
		s.log.LogAttrs(ctx, slog.LevelWarn, "unimplemented RPC called",
			append([]slog.Attr{slog.String("method", info.FullMethod)}, callerAttrs(ctx)...)...)
	}
	return resp, err
}
