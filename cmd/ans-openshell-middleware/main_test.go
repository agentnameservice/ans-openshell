package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/config"
	"github.com/agentnameservice/ans-openshell/internal/hooktest"
	"github.com/agentnameservice/ans-openshell/internal/middleware"
	"github.com/agentnameservice/ans-openshell/internal/testfixtures"
)

func TestServeSandboxApprovals(t *testing.T) {
	t.Parallel()
	const startupTimeout = 10 * time.Second
	for _, tt := range []struct {
		name     string
		approval string
		want     map[string]string
		wantErr  string
	}{
		{name: "approved sandbox", approval: "{sb-1: test-agent}", want: map[string]string{"sb-1": "test-agent"}},
		{name: "empty approvals", approval: "{}", want: map[string]string{}},
		{name: "unknown identity", approval: "{sb-1: unknown}", want: map[string]string{"sb-1": "unknown"}, wantErr: "sandbox_identities: sandbox \"sb-1\" names unknown identity"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := loadStartupConfig(t, tt.approval, "  allow_insecure_no_auth: true", "")
			if !maps.Equal(cfg.SandboxIdentities, tt.want) {
				t.Fatalf("loaded sandbox approvals = %v, want %v", cfg.SandboxIdentities, tt.want)
			}
			if tt.wantErr != "" {
				cfg.Listen = "not-an-address"
			}
			ctx, cancel := context.WithTimeout(t.Context(), startupTimeout)
			defer cancel()
			logs := &startupLogWriter{cancel: cancel}
			err := serve(ctx, cfg, slog.New(slog.NewTextHandler(logs, nil)))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("serve() error = %v, want %q before listener validation", err, tt.wantErr)
				}
				if logs.started.Load() {
					t.Fatal("invalid approval reached server startup")
				}
				return
			}
			if err != nil || !logs.started.Load() {
				t.Fatalf("serve() = %v, started = %v", err, logs.started.Load())
			}
		})
	}
}

// loadStartupConfig writes a complete middleware configuration with one static
// identity; auth is the indented body of the auth block.
func loadStartupConfig(t *testing.T, approval, auth, healthListen string) fileConfig {
	t.Helper()
	dir := t.TempDir()
	id := testfixtures.MustNewIdentity("test-agent-id", "ans://v1.0.0.test.example")
	tl := testfixtures.MustNewTL()
	for name, content := range map[string][]byte{
		"key.pem":      id.KeyPEM,
		"cert.pem":     id.CertPEM,
		"receipt.cose": tl.Receipt(id.AgentID, id.AnsName),
		"status.cose":  tl.FreshStatusToken(id),
		"roots.txt":    []byte(tl.RootKeyC2SP()),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	yaml := fmt.Sprintf(`listen: "127.0.0.1:0"
health_listen: %q
auth:
%s
transparency_log:
  root_keys_file: %q
identities:
  test-agent:
    ans_name: %q
    agent_id: %q
    key_file: %q
    cert_file: %q
    receipt_file: %q
    status_token_file: %q
sandbox_identities: %s
`, healthListen, auth, filepath.Join(dir, "roots.txt"), id.AnsName, id.AgentID,
		filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem"),
		filepath.Join(dir, "receipt.cose"), filepath.Join(dir, "status.cose"), approval)
	path := filepath.Join(dir, "middleware.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg fileConfig
	if err := config.Load(path, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

type startupLogWriter struct {
	cancel  context.CancelFunc
	started atomic.Bool
}

func (w *startupLogWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("ans-openshell-middleware starting")) {
		w.started.Store(true)
		w.cancel()
	}
	return len(p), nil
}

func TestServiceConfig(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		cfg  fileConfig
		want middleware.Config
	}{
		{
			name: "vetting budget propagates",
			cfg: fileConfig{Auth: config.Auth{Audience: "aud"}, MaxPayloadBytes: 1024, RequestTimeout: time.Second,
				Vetting: &config.Vetting{RequestBudget: 150 * time.Millisecond}},
			want: middleware.Config{Audience: "aud", MaxPayloadBytes: 1024, RequestTimeout: time.Second,
				ImplementationVersion: version, VettingBudget: 150 * time.Millisecond, RequireAuthenticatedCaller: true},
		},
		{
			name: "no vetting block",
			cfg:  fileConfig{Auth: config.Auth{Audience: "aud"}},
			want: middleware.Config{Audience: "aud", ImplementationVersion: version, RequireAuthenticatedCaller: true},
		},
		{
			name: "insecure local mode does not require an authenticated caller",
			cfg:  fileConfig{Auth: config.Auth{AllowInsecureNoAuth: true}},
			want: middleware.Config{ImplementationVersion: version},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := serviceConfig(tt.cfg); got != tt.want {
				t.Fatalf("serviceConfig() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

type fakeHealth struct {
	ready     bool
	names     []string
	unhealthy []string
}

func (f *fakeHealth) Ready() bool         { return f.ready }
func (f *fakeHealth) Names() []string     { return f.names }
func (f *fakeHealth) Unhealthy() []string { return f.unhealthy }

func TestReadinessProbe(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		states    []fakeHealth
		want      []bool
		wantLogs  int
		wantLevel string
	}{
		{name: "no gateway key with healthy identities", states: []fakeHealth{{names: []string{"a"}}}, want: []bool{false}, wantLogs: 1, wantLevel: "WARN"},
		{name: "key held and identities healthy", states: []fakeHealth{{ready: true, names: []string{"a"}}}, want: []bool{true}, wantLogs: 1, wantLevel: "INFO"},
		{name: "one unhealthy identity of two stays ready", states: []fakeHealth{{ready: true, names: []string{"a", "b"}, unhealthy: []string{"b"}}}, want: []bool{true}, wantLogs: 1, wantLevel: "WARN"},
		{name: "every identity unhealthy", states: []fakeHealth{{ready: true, names: []string{"a"}, unhealthy: []string{"a"}}}, want: []bool{false}, wantLogs: 1, wantLevel: "WARN"},
		{name: "unchanged state is logged once", states: []fakeHealth{{names: []string{"a"}}, {names: []string{"a"}}}, want: []bool{false, false}, wantLogs: 1, wantLevel: "WARN"},
		{name: "recovery is applied and logged", states: []fakeHealth{{names: []string{"a"}}, {ready: true, names: []string{"a"}}}, want: []bool{false, true}, wantLogs: 2, wantLevel: "INFO"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			src := &fakeHealth{}
			probe := readinessProbe(t.Context(), src, src, slog.New(slog.NewTextHandler(&logs, nil)))
			for i, st := range tt.states {
				*src = st
				if got := probe(); got != tt.want[i] {
					t.Fatalf("probe() #%d = %v, want %v", i+1, got, tt.want[i])
				}
			}
			if n := strings.Count(logs.String(), "readiness evaluated"); n != tt.wantLogs {
				t.Fatalf("logged %d readiness evaluations, want %d:\n%s", n, tt.wantLogs, logs.String())
			}
			lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
			if last := lines[len(lines)-1]; !strings.Contains(last, "level="+tt.wantLevel) {
				t.Fatalf("last readiness log %q, want level %s", last, tt.wantLevel)
			}
		})
	}
}

func TestServeNotReadyWithoutGatewayKeys(t *testing.T) {
	t.Parallel()
	cfg := loadStartupConfig(t, "{sb-1: test-agent}",
		"  gateway_issuer: openshell-gateway:test\n  audience: urn:openshell:extension:middleware:ans\n  jwks_url: https://127.0.0.1:1/.well-known/jwks.json",
		"127.0.0.1:0")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	logs := newHealthLogWatcher()
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, slog.New(slog.NewTextHandler(logs, nil))) }()
	if code := readyzStatus(ctx, t, logs); code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz without gateway keys = %d, want 503", code)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve() error = %v", err)
	}
	if out := logs.String(); !strings.Contains(out, "readiness evaluated") || !strings.Contains(out, "gateway_keys=false") {
		t.Fatalf("readiness was not evaluated as lacking gateway keys:\n%s", out)
	}
}

// logWatcher captures the service log and reports the address of the first
// line whose message is announces, which is how grpcserver names a listener it
// bound.
type logWatcher struct {
	announces string
	mu        sync.Mutex
	buf       bytes.Buffer
	addr      chan string
	once      sync.Once
}

func newLogWatcher(announces string) *logWatcher {
	return &logWatcher{announces: announces, addr: make(chan string, 1)}
}

func newHealthLogWatcher() *logWatcher { return newLogWatcher("health endpoints listening") }

func (w *logWatcher) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	if addr, ok := announcedAddr(p, w.announces); ok {
		w.once.Do(func() { w.addr <- addr })
	}
	return len(p), nil
}

// announcedAddr returns the addr attribute of the text log line in p whose
// message is msg.
func announcedAddr(p []byte, msg string) (string, bool) {
	marker := []byte(`msg="` + msg + `" addr=`)
	i := bytes.Index(p, marker)
	if i < 0 {
		return "", false
	}
	rest := p[i+len(marker):]
	if end := bytes.IndexAny(rest, " \n"); end >= 0 {
		rest = rest[:end]
	}
	return string(rest), true
}

func (w *logWatcher) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// await waits for a log line holding every one of parts.
func (w *logWatcher) await(ctx context.Context, t *testing.T, parts ...string) {
	t.Helper()
	for {
		for line := range strings.Lines(w.String()) {
			missing := false
			for _, part := range parts {
				missing = missing || !strings.Contains(line, part)
			}
			if !missing {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no log line with %q:\n%s", parts, w.String())
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// readyzStatus waits for the health listener to be announced and returns the
// first /readyz status it answers with.
func readyzStatus(ctx context.Context, t *testing.T, logs *logWatcher) int {
	t.Helper()
	var addr string
	select {
	case addr = <-logs.addr:
	case <-ctx.Done():
		t.Fatalf("health listener was never announced:\n%s", logs.String())
	}
	for range 50 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/readyz", nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			return resp.StatusCode
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("GET /readyz on %s never answered", addr)
	return 0
}

// TestServeWiring runs the binary's own server and checks what only its wiring
// provides: both gRPC services are registered behind authentication, and a
// call to the removed request RPC is answered Unimplemented and logged with
// the sandbox whose supervisor made it.
//
//nolint:tparallel // the cases share one server, which stops when they are done, so they run in order
func TestServeWiring(t *testing.T) {
	t.Parallel()
	const (
		issuer   = "openshell-gateway:test"
		audience = "urn:openshell:extension:middleware:ans"
		sandbox  = "sb-1"
		// forgedProof is an identity header the workload sets itself.
		forgedProof = "forged-by-the-workload"
	)
	gw, err := hooktest.NewGateway(issuer, audience)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	jwks := filepath.Join(t.TempDir(), "jwks.json")
	if err = os.WriteFile(jwks, gw.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := loadStartupConfig(t, "{sb-1: test-agent}",
		fmt.Sprintf("  gateway_issuer: %s\n  audience: %s\n  jwks_file: %q", issuer, audience, jwks), "")
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	logs := newLogWatcher("grpc server listening")
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, slog.New(slog.NewTextHandler(logs, nil))) }()
	var addr string
	select {
	case addr = <-logs.addr:
	case err = <-done:
		t.Fatalf("serve() ended before listening: %v\n%s", err, logs.String())
	case <-ctx.Done():
		t.Fatalf("the gRPC listener was never announced:\n%s", logs.String())
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer conn.Close()
	hooks := middlewarev1.NewHttpHooksClient(conn)
	token := gw.SupervisorToken(sandbox, time.Now(), time.Minute)
	policy, err := structpb.NewStruct(map[string]any{"identity": "test-agent"})
	if err != nil {
		t.Fatal(err)
	}
	legacy := func(ctx context.Context) error {
		return conn.Invoke(ctx, middlewarev1.SupervisorMiddleware_EvaluateHttpRequest_FullMethodName, &emptypb.Empty{}, &emptypb.Empty{})
	}
	hook := func(token string) (hooktest.Verdict, error) {
		return hooktest.Evaluate(ctx, hooks, hooktest.Request{
			Context: &middlewarev1.RequestContext{RequestId: "req-1", SandboxId: sandbox},
			Config:  policy,
			Target:  &middlewarev1.HttpRequestTarget{Scheme: "https", Host: "tools.example.com", Port: 443, Method: "POST", Path: "/v1/do"},
			Headers: []*middlewarev1.HttpHeader{{Name: "dpop", Value: forgedProof}},
			Body:    []byte(`{"amount":1}`),
			Limit:   1 << 20,
			Token:   token,
		})
	}
	signedHook := func() error {
		v, hookErr := hook(token)
		if hookErr != nil {
			return hookErr
		}
		proofs := v.Header().Values("DPoP")
		inspected := len(v.Results) == 2 && v.Results[0].GetPreflightResult().GetInspect() != nil && v.Results[1].GetWholeBodyResult() != nil
		if v.Denied || !inspected || len(proofs) != 1 || proofs[0] == forgedProof {
			return fmt.Errorf("verdict = denied %v %q over %d results with proofs %q, want one fresh proof after inspect and whole_body_result",
				v.Denied, v.ReasonCode(), len(v.Results), proofs)
		}
		return nil
	}
	tests := []struct {
		name     string
		call     func() error
		wantCode codes.Code
		// wantLog is the parts of the log line the call must leave.
		wantLog []string
	}{
		{name: "legacy request RPC is unimplemented and logged with the sandbox", wantCode: codes.Unimplemented,
			call: func() error { return legacy(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)) },
			wantLog: []string{`msg="unimplemented RPC called"`, "level=WARN", "caller_kind=supervisor", "sandbox_id=" + sandbox,
				"method=" + middlewarev1.SupervisorMiddleware_EvaluateHttpRequest_FullMethodName}},
		{name: "legacy request RPC without a credential is refused by authentication", wantCode: codes.Unauthenticated,
			call: func() error { return legacy(ctx) }},
		{name: "request hook signs for the sandbox's supervisor", wantCode: codes.OK, call: signedHook,
			wantLog: []string{`msg="request signed"`, "sandbox_id=" + sandbox, "step=body"}},
		{name: "request hook without a credential is refused by authentication", wantCode: codes.Unauthenticated,
			call: func() error { _, hookErr := hook(""); return hookErr }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if callErr := tt.call(); status.Code(callErr) != tt.wantCode {
				t.Fatalf("call error = %v, want code %v", callErr, tt.wantCode)
			}
			if tt.wantLog != nil {
				logs.await(ctx, t, tt.wantLog...)
			}
		})
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve() error = %v", err)
	}
}
