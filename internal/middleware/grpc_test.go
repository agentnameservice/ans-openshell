package middleware

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/agentnameservice/ans-openshell/gen/openshell/extensionv1"
	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/config"
	"github.com/agentnameservice/ans-openshell/internal/extauth"
	"github.com/agentnameservice/ans-openshell/internal/hooktest"
	"github.com/agentnameservice/ans-openshell/internal/vetting"
)

const (
	bufSize      = 1 << 20
	testIssuer   = "openshell-gateway:test"
	testAudience = "urn:openshell:extension:middleware:ans"
	tokenTTL     = time.Minute
	// logWait bounds the wait for a handler's last log line, which the
	// service writes after the client already has its answer.
	logWait = 5 * time.Second
)

// lockedBuffer is a log sink the server's handlers write to while the test
// reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// wire is the service behind a real gRPC server: the interceptor chain the
// binary installs, both of its gRPC services, and a gateway whose tokens its
// verifier accepts.
type wire struct {
	conn    *grpc.ClientConn
	hooks   middlewarev1.HttpHooksClient
	legacy  middlewarev1.SupervisorMiddlewareClient
	gateway *hooktest.Gateway
	logs    *lockedBuffer
}

// newWire serves a Service with one fake-signer identity over an in-memory
// connection.
func newWire(t *testing.T, insecureAuth bool) *wire {
	t.Helper()
	ids := lookup{testIdentity: newIdentity(t, testIdentity, &fakeSigner{}, fullArtifacts())}
	return newWireFor(t, ids, nil, insecureAuth)
}

// newWireFor serves a Service over ids and vet. With insecureAuth the verifier
// lets every call through unauthenticated, as allow_insecure_no_auth does.
func newWireFor(t *testing.T, ids IdentityLookup, vet vetting.Verifier, insecureAuth bool) *wire {
	t.Helper()
	gw, err := hooktest.NewGateway(testIssuer, testAudience)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	auth := config.Auth{AllowInsecureNoAuth: true}
	if !insecureAuth {
		jwks := filepath.Join(t.TempDir(), "jwks.json")
		if err := os.WriteFile(jwks, gw.JWKS(), 0o600); err != nil {
			t.Fatal(err)
		}
		auth = config.Auth{GatewayIssuer: testIssuer, Audience: testAudience, JWKSFile: jwks}
	}
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	verifier, err := extauth.NewVerifier(auth, logger)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	svc := NewService(ids, sandboxAuthorizer(testSandbox), vet,
		Config{Audience: testAudience, RequireAuthenticatedCaller: !insecureAuth}, logger)

	lis := bufconn.Listen(bufSize)
	server := grpc.NewServer(
		grpc.ChainUnaryInterceptor(svc.UnaryInterceptors(verifier.UnaryInterceptor())...),
		grpc.ChainStreamInterceptor(verifier.StreamInterceptor()),
	)
	svc.Register(server)
	go func() { _ = server.Serve(lis) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &wire{
		conn: conn, hooks: middlewarev1.NewHttpHooksClient(conn), legacy: middlewarev1.NewSupervisorMiddlewareClient(conn),
		gateway: gw, logs: logs,
	}
}

// token mints the credential of sandboxID's supervisor.
func (w *wire) token(sandboxID string) string {
	return w.gateway.SupervisorToken(sandboxID, time.Now(), tokenTTL)
}

// as returns ctx carrying token as the call's bearer credential.
func as(ctx context.Context, token string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
}

// awaitLog waits for a log line with msg and returns it.
func (w *wire) awaitLog(t *testing.T, msg string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(logWait)
	for {
		for _, rec := range decodeLog(t, w.logs.String()) {
			if rec["msg"] == msg {
				return rec
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q log line within %s:\n%s", msg, logWait, w.logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func hooksPeer() *extensionv1.PeerMetadata {
	return peer(1, 0, []string{CapabilityContract, CapabilityHTTPHooks}, []string{CapabilityContract})
}

func TestGRPCManifestAndPolicy(t *testing.T) {
	t.Parallel()
	w := newWire(t, false)
	ctx := as(t.Context(), w.token(testSandbox))

	m, err := w.legacy.Describe(ctx, &middlewarev1.MiddlewareDescribeRequest{Gateway: hooksPeer()})
	if err != nil || m.GetName() != ManifestName || len(m.GetBindings()) != 1 || m.GetExpectedAudience() != testAudience {
		t.Fatalf("Describe() = %v, %v", m, err)
	}
	_, err = w.legacy.Describe(ctx, &middlewarev1.MiddlewareDescribeRequest{
		Gateway: peer(1, 0, []string{CapabilityContract}, []string{CapabilityContract})})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("Describe(gateway without HTTP hooks) error = %v, want FailedPrecondition", err)
	}

	v, err := w.legacy.ValidateConfig(ctx, &middlewarev1.ValidateConfigRequest{Config: structOf(t, signPolicy())})
	if err != nil || !v.GetValid() {
		t.Fatalf("ValidateConfig() = %v, %v", v, err)
	}
	v, err = w.legacy.ValidateConfig(ctx, &middlewarev1.ValidateConfigRequest{Config: structOf(t, map[string]any{"identity": "ghost"})})
	if err != nil || v.GetValid() || v.GetReason() == "" {
		t.Fatalf("ValidateConfig(ghost) = %v, %v", v, err)
	}
	if _, nilErr := w.legacy.ValidateConfig(ctx, &middlewarev1.ValidateConfigRequest{}); status.Code(nilErr) != codes.InvalidArgument {
		t.Fatalf("ValidateConfig(nil) error = %v, want InvalidArgument", nilErr)
	}
}

// TestGRPCRequestHook runs request exchanges the way a supervisor does, through
// the server's authentication.
func TestGRPCRequestHook(t *testing.T) {
	t.Parallel()
	body := []byte(`{"amount":1}`)
	tests := []struct {
		name string
		// tokenFor is the sandbox the supervisor's credential names. Empty
		// sends no credential.
		tokenFor     string
		insecureAuth bool
		policy       map[string]any
		wantCode     codes.Code
		wantDenied   string
		wantWrites   int
		wantFindings []string
		wantLog      string
		// wantTrailers are the names of the request trailers OpenShell
		// forwards.
		wantTrailers []string
	}{
		{name: "supervisor of the sandbox signs", tokenFor: testSandbox, policy: signPolicy(), wantWrites: 3,
			wantFindings: []string{FindingIdentityAttached}, wantLog: "request signed", wantTrailers: []string{"x-checksum"}},
		{name: "strip ends at the head and leaves the trailers", tokenFor: testSandbox, policy: map[string]any{"mode": "strip"},
			wantFindings: []string{FindingIdentityStripped}, wantLog: "identity headers stripped",
			wantTrailers: []string{"DPoP", "x-scitt-receipt", "X-ANS-Status-Token", "x-checksum"}},
		{name: "unknown identity is denied", tokenFor: testSandbox, policy: map[string]any{"identity": "ghost"},
			wantDenied: ReasonIdentityUnknown, wantLog: "request denied"},
		{name: "supervisor of another sandbox is denied", tokenFor: "sb-other", policy: signPolicy(),
			wantDenied: ReasonCallerSandboxMismatch, wantLog: "request denied"},
		{name: "no credential is refused before the handler", policy: signPolicy(), wantCode: codes.Unauthenticated,
			wantLog: "rejected unauthenticated call"},
		{name: "no credential signs when authentication is off", insecureAuth: true, policy: signPolicy(), wantWrites: 3,
			wantFindings: []string{FindingIdentityAttached}, wantLog: "request signed", wantTrailers: []string{"x-checksum"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := newWire(t, tt.insecureAuth)
			req := hookRequest(t, tt.policy, body)
			req.Chunked = true
			for _, name := range []string{"DPoP", "x-scitt-receipt", "X-ANS-Status-Token", "x-checksum"} {
				req.Trailers = append(req.Trailers, &middlewarev1.HttpHeader{Name: name, Value: smuggledProof})
			}
			if tt.tokenFor != "" {
				req.Token = w.token(tt.tokenFor)
			}

			v, err := hooktest.Evaluate(t.Context(), w.hooks, req)
			if status.Code(err) != tt.wantCode {
				t.Fatalf("Evaluate() error = %v, want code %v", err, tt.wantCode)
			}
			w.awaitLog(t, tt.wantLog)
			if tt.wantCode != codes.OK {
				return
			}
			if v.Denied != (tt.wantDenied != "") || v.ReasonCode() != tt.wantDenied {
				t.Fatalf("verdict denied = %v with %q, want %q", v.Denied, v.ReasonCode(), tt.wantDenied)
			}
			writes := 0
			for _, m := range v.HeaderMutations {
				if m.GetWrite() != nil {
					writes++
				}
			}
			if writes != tt.wantWrites {
				t.Errorf("header writes = %d, want %d: %v", writes, tt.wantWrites, v.HeaderMutations)
			}
			if got := v.FindingTypes(); len(got) != len(tt.wantFindings) || (len(got) == 1 && got[0] != tt.wantFindings[0]) {
				t.Errorf("findings = %v, want %v", got, tt.wantFindings)
			}
			trailers := make([]string, 0, len(v.Trailers))
			for _, h := range v.Trailers {
				trailers = append(trailers, h.GetName())
			}
			if !slices.Equal(trailers, tt.wantTrailers) {
				t.Errorf("forwarded trailers = %q, want %q", trailers, tt.wantTrailers)
			}
		})
	}
}

// TestGRPCUnimplemented calls the RPCs this service does not serve. The
// removed request RPC is called by its method name, as a supervisor that read
// the 0.1.x manifest still does.
func TestGRPCUnimplemented(t *testing.T) {
	t.Parallel()
	legacyRequest := func(ctx context.Context, w *wire) error {
		return w.conn.Invoke(ctx, middlewarev1.SupervisorMiddleware_EvaluateHttpRequest_FullMethodName,
			&emptypb.Empty{}, &emptypb.Empty{})
	}
	webSocket := func(ctx context.Context, w *wire) error {
		stream, err := w.legacy.EvaluateWebSocketSession(ctx)
		if err != nil {
			return err
		}
		if err := stream.Send(&middlewarev1.WebSocketSessionEvent{}); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		_, err = stream.Recv()
		return err
	}
	responseHook := func(ctx context.Context, w *wire) error {
		stream, err := w.hooks.EvaluateHttpResponseHook(ctx)
		if err != nil {
			return err
		}
		if err := stream.Send(&middlewarev1.HttpResponseHookEvent{}); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		_, err = stream.Recv()
		return err
	}
	tests := []struct {
		name         string
		call         func(context.Context, *wire) error
		insecureAuth bool
		noToken      bool
		wantCode     codes.Code
		// wantLogged reports whether the call leaves an "unimplemented RPC
		// called" line, and wantCaller whether that line names the caller.
		wantLogged bool
		wantCaller bool
	}{
		{name: "legacy request RPC from an authenticated supervisor", call: legacyRequest, wantCode: codes.Unimplemented,
			wantLogged: true, wantCaller: true},
		{name: "legacy request RPC when authentication is off", call: legacyRequest, insecureAuth: true, noToken: true,
			wantCode: codes.Unimplemented, wantLogged: true},
		{name: "legacy request RPC without a credential", call: legacyRequest, noToken: true, wantCode: codes.Unauthenticated},
		{name: "WebSocket session RPC", call: webSocket, wantCode: codes.Unimplemented},
		{name: "response hook RPC", call: responseHook, wantCode: codes.Unimplemented},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w := newWire(t, tt.insecureAuth)
			ctx := t.Context()
			if !tt.noToken {
				ctx = as(ctx, w.token(testSandbox))
			}

			if err := tt.call(ctx, w); status.Code(err) != tt.wantCode {
				t.Fatalf("call error = %v, want code %v", err, tt.wantCode)
			}
			var logged []map[string]any
			for _, rec := range decodeLog(t, w.logs.String()) {
				if rec["msg"] == "unimplemented RPC called" {
					logged = append(logged, rec)
				}
			}
			if !tt.wantLogged {
				if len(logged) != 0 {
					t.Fatalf("logged %v, want no unimplemented-call line", logged)
				}
				return
			}
			if len(logged) != 1 || logged[0]["level"] != "WARN" ||
				logged[0]["method"] != middlewarev1.SupervisorMiddleware_EvaluateHttpRequest_FullMethodName {
				t.Fatalf("logged %v, want one WARN naming the method", logged)
			}
			kind, hasKind := logged[0]["caller_kind"]
			sandbox, hasSandbox := logged[0]["sandbox_id"]
			if tt.wantCaller && (kind != "supervisor" || sandbox != testSandbox) {
				t.Fatalf("log line names caller %v of sandbox %v, want the supervisor of %s", kind, sandbox, testSandbox)
			}
			if !tt.wantCaller && (hasKind || hasSandbox) {
				t.Fatalf("log line names a caller without authentication: %v", logged[0])
			}
		})
	}
}

// TestGRPCRequestHookCancelled opens an exchange, reads the inspect result and
// cancels, as a supervisor does when the workload goes away. The handler must
// return and say the exchange ended early.
func TestGRPCRequestHookCancelled(t *testing.T) {
	t.Parallel()
	w := newWire(t, false)
	ctx, cancel := context.WithCancel(as(t.Context(), w.token(testSandbox)))
	defer cancel()
	stream, err := w.hooks.EvaluateHttpRequestHook(ctx)
	if err != nil {
		t.Fatalf("open the hook stream: %v", err)
	}
	if err := stream.Send(hooktest.Preflight(hookRequest(t, signPolicy(), []byte("body")))); err != nil {
		t.Fatalf("send the preflight: %v", err)
	}
	res, err := stream.Recv()
	if err != nil || res.GetPreflightResult().GetInspect().GetWholeBody().GetMaxBodyBytes() != testLimit {
		t.Fatalf("first result = %v, %v, want an inspect of the whole body", res, err)
	}

	cancel()

	rec := w.awaitLog(t, "exchange ended before a decision was delivered")
	if rec["level"] != "INFO" || rec["end_reason"] != "Canceled" || rec["step"] != stepBody || rec["sandbox_id"] != testSandbox {
		t.Fatalf("log line = %v, want INFO, Canceled, at the body step, for %s", rec, testSandbox)
	}
}
