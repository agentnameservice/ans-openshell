package hooktest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/config"
	"github.com/agentnameservice/ans-openshell/internal/extauth"
)

const (
	testIssuer          = "openshell-gateway:test"
	testAudience        = "urn:openshell:extension:middleware:ans"
	testSandbox         = "sb-1"
	testToken           = "supervisor-token"
	testLimit    uint64 = 1 << 20

	wholeBodyMode = middlewarev1.HttpBodyMode_HTTP_BODY_MODE_WHOLE_BODY
	duplexMode    = middlewarev1.HttpBodyMode_HTTP_BODY_MODE_DUPLEX

	appendValue = middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_APPEND
	overwrite   = middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_OVERWRITE
	skip        = middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_SKIP
	unspecified = middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_UNSPECIFIED
)

func baseRequest() Request {
	return Request{
		Context: &middlewarev1.RequestContext{RequestId: "req-1", SandboxId: testSandbox},
		Config:  &structpb.Struct{},
		Target: &middlewarev1.HttpRequestTarget{
			Scheme: "https", Host: "tools.example.com", Port: 443, Method: "POST", Path: "/v1/do",
		},
		Headers: head("content-type: application/json", "dpop: from-the-workload"),
		Body:    []byte(`{"n":1}`),
		Limit:   testLimit,
	}
}

// head builds a header list from "name: value" lines.
func head(lines ...string) []*middlewarev1.HttpHeader {
	out := make([]*middlewarev1.HttpHeader, 0, len(lines))
	for _, line := range lines {
		name, value, _ := strings.Cut(line, ": ")
		out = append(out, &middlewarev1.HttpHeader{Name: name, Value: value})
	}
	return out
}

func lines(headers []*middlewarev1.HttpHeader) []string {
	out := make([]string, 0, len(headers))
	for _, h := range headers {
		out = append(out, h.GetName()+": "+h.GetValue())
	}
	return out
}

func write(name, value string, action middlewarev1.ExistingHeaderAction) *middlewarev1.HeaderMutation {
	return &middlewarev1.HeaderMutation{Operation: &middlewarev1.HeaderMutation_Write{
		Write: &middlewarev1.WriteHeader{Name: name, Value: value, OnExisting: action},
	}}
}

func remove(name string) *middlewarev1.HeaderMutation {
	return &middlewarev1.HeaderMutation{Operation: &middlewarev1.HeaderMutation_Remove{
		Remove: &middlewarev1.RemoveHeader{Name: name},
	}}
}

func diagnostics(code string, findings ...string) *middlewarev1.MiddlewareDiagnostics {
	d := &middlewarev1.MiddlewareDiagnostics{ReasonCode: code}
	for _, f := range findings {
		d.Findings = append(d.Findings, &middlewarev1.Finding{Type: f})
	}
	return d
}

func denyResult(code string, findings ...string) *middlewarev1.HttpRequestHookResult {
	return &middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_Deny{
		Deny: &middlewarev1.HttpDenial{Diagnostics: diagnostics(code, findings...)},
	}}
}

func preflightResult(pre *middlewarev1.HttpPreflightResult) *middlewarev1.HttpRequestHookResult {
	return &middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_PreflightResult{PreflightResult: pre}}
}

func continueResult(d *middlewarev1.MiddlewareDiagnostics, mutations ...*middlewarev1.HeaderMutation) *middlewarev1.HttpRequestHookResult {
	return preflightResult(&middlewarev1.HttpPreflightResult{
		Decision:        &middlewarev1.HttpPreflightResult_ContinueWithoutBody{ContinueWithoutBody: &middlewarev1.HttpContinue{}},
		HeaderMutations: mutations,
		Diagnostics:     d,
	})
}

func inspectResult(maxBody uint64, d *middlewarev1.MiddlewareDiagnostics, mutations ...*middlewarev1.HeaderMutation) *middlewarev1.HttpRequestHookResult {
	return preflightResult(&middlewarev1.HttpPreflightResult{
		Decision: &middlewarev1.HttpPreflightResult_Inspect{Inspect: &middlewarev1.HttpInspect{
			Mode: &middlewarev1.HttpInspect_WholeBody{WholeBody: &middlewarev1.HttpWholeBodyMode{MaxBodyBytes: maxBody}},
		}},
		HeaderMutations: mutations,
		Diagnostics:     d,
	})
}

func wholeBodyResult(res *middlewarev1.HttpWholeBodyResult) *middlewarev1.HttpRequestHookResult {
	return &middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_WholeBodyResult{WholeBodyResult: res}}
}

func unchangedResult(d *middlewarev1.MiddlewareDiagnostics, mutations ...*middlewarev1.HeaderMutation) *middlewarev1.HttpRequestHookResult {
	return wholeBodyResult(&middlewarev1.HttpWholeBodyResult{
		Body:             &middlewarev1.HttpWholeBodyResult_Unchanged{Unchanged: &middlewarev1.HttpUnchanged{}},
		HeaderMutations:  mutations,
		TrailerMutations: []*middlewarev1.HeaderMutation{remove("dpop")},
		Diagnostics:      d,
	})
}

// scriptedStream is the client half of a hook stream. It records what is sent
// and replays results; a spent script ends the stream.
type scriptedStream struct {
	grpc.ClientStream
	results  []recvStep
	sendErrs map[int]error
	closeErr error
	sent     []*middlewarev1.HttpRequestHookEvent
}

type recvStep struct {
	res *middlewarev1.HttpRequestHookResult
	err error
}

func replay(results ...*middlewarev1.HttpRequestHookResult) []recvStep {
	steps := make([]recvStep, 0, len(results))
	for _, res := range results {
		steps = append(steps, recvStep{res: res})
	}
	return steps
}

func (s *scriptedStream) Send(ev *middlewarev1.HttpRequestHookEvent) error {
	i := len(s.sent)
	s.sent = append(s.sent, ev)
	return s.sendErrs[i]
}

func (s *scriptedStream) Recv() (*middlewarev1.HttpRequestHookResult, error) {
	if len(s.results) == 0 {
		return nil, io.EOF
	}
	step := s.results[0]
	s.results = s.results[1:]
	return step.res, step.err
}

func (s *scriptedStream) CloseSend() error { return s.closeErr }

// events names what was sent, in order.
func (s *scriptedStream) events() []string {
	out := make([]string, 0, len(s.sent))
	for _, ev := range s.sent {
		switch e := ev.GetEvent().(type) {
		case *middlewarev1.HttpRequestHookEvent_Preflight:
			out = append(out, "preflight")
		case *middlewarev1.HttpRequestHookEvent_Begin:
			out = append(out, "begin "+strings.Join(lines(e.Begin.GetHeaders()), ", "))
		case *middlewarev1.HttpRequestHookEvent_WholeBody:
			line := "whole_body " + string(e.WholeBody.GetData())
			if trailers := e.WholeBody.GetTrailers(); len(trailers) > 0 {
				line += " | " + strings.Join(lines(trailers), ", ")
			}
			out = append(out, line)
		case *middlewarev1.HttpRequestHookEvent_SessionEnd:
			out = append(out, "session_end "+strings.TrimPrefix(e.SessionEnd.GetReason().String(), "MIDDLEWARE_SESSION_END_REASON_"))
		default:
			out = append(out, "unexpected")
		}
	}
	return out
}

type scriptedClient struct {
	middlewarev1.HttpHooksClient
	stream  *scriptedStream
	openErr error
	ctx     context.Context
}

//nolint:revive,staticcheck // the generated gRPC interface fixes the name
func (c *scriptedClient) EvaluateHttpRequestHook(ctx context.Context, _ ...grpc.CallOption) (
	grpc.BidiStreamingClient[middlewarev1.HttpRequestHookEvent, middlewarev1.HttpRequestHookResult], error) {
	c.ctx = ctx
	if c.openErr != nil {
		return nil, c.openErr
	}
	return c.stream, nil
}

func TestSupervisorToken(t *testing.T) {
	t.Parallel()
	gw, err := NewGateway(testIssuer, testAudience)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	jwks := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(jwks, gw.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	verifier, err := extauth.NewVerifier(config.Auth{GatewayIssuer: testIssuer, Audience: testAudience, JWKSFile: jwks},
		slog.New(slog.DiscardHandler), extauth.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	tests := []struct {
		name    string
		issued  time.Time
		ttl     time.Duration
		wantErr error
	}{
		{name: "token in its lifetime", issued: now, ttl: time.Minute},
		{name: "token past its lifetime", issued: now.Add(-time.Hour), ttl: time.Minute, wantErr: extauth.ErrTokenExpired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			token := gw.SupervisorToken(testSandbox, tt.issued, tt.ttl)

			caller, err := verifier.Verify(t.Context(), token)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Verify() error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr == nil && (caller.Kind != extauth.CallerSupervisor || caller.SandboxID != testSandbox) {
				t.Fatalf("caller = %+v, want the supervisor of %s", caller, testSandbox)
			}
			claims := tokenClaims(t, token)
			if claims["iat"] != float64(tt.issued.Unix()) || claims["exp"] != float64(tt.issued.Add(tt.ttl).Unix()) {
				t.Fatalf("iat, exp = %v, %v, want %d and %d", claims["iat"], claims["exp"], tt.issued.Unix(), tt.issued.Add(tt.ttl).Unix())
			}
			if want := "spiffe://openshell/sandbox/" + testSandbox; claims["sub"] != want {
				t.Fatalf("sub = %v, want %s", claims["sub"], want)
			}
			if again := tokenClaims(t, gw.SupervisorToken(testSandbox, tt.issued, tt.ttl)); again["jti"] == claims["jti"] {
				t.Fatalf("two tokens share jti %v", claims["jti"])
			}
		})
	}
}

func tokenClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d segments, want 3", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("claims segment: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("claims: %v", err)
	}
	return claims
}

func TestNewGatewayWithoutEntropy(t *testing.T) {
	t.Parallel()
	if _, err := newGateway(iotest.ErrReader(errors.New("entropy exhausted")), testIssuer, testAudience); err == nil {
		t.Fatal("newGateway succeeded without entropy")
	}
}

func TestMustJSONPanicsOnError(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatal("mustJSON did not panic on an unencodable value")
		}
	}()
	mustJSON(make(chan int))
}

func TestPreflight(t *testing.T) {
	t.Parallel()
	both := []middlewarev1.HttpBodyMode{wholeBodyMode, duplexMode}
	tests := []struct {
		name        string
		limit       uint64
		bodyBytes   int
		chunked     bool
		headers     []*middlewarev1.HttpHeader
		permitted   []middlewarev1.HttpBodyMode
		unavailable []string
		maxWhole    uint64
		maxChunk    uint64
		idle        time.Duration
	}{
		{name: "request without a body", limit: testLimit,
			permitted: both, maxWhole: testLimit, maxChunk: 64 << 10, idle: 30 * time.Second},
		{name: "body within the limit", limit: testLimit, bodyBytes: 512,
			permitted: both, maxWhole: testLimit, maxChunk: 64 << 10, idle: 30 * time.Second},
		{name: "body at the limit", limit: 512, bodyBytes: 512,
			permitted: both, maxWhole: 512, maxChunk: 512, idle: 30 * time.Second},
		{name: "body one byte over the limit", limit: 512, bodyBytes: 513,
			permitted:   []middlewarev1.HttpBodyMode{duplexMode},
			unavailable: []string{"WHOLE_BODY OVER_LIMIT"}, maxChunk: 512, idle: 30 * time.Second},
		{name: "one byte limit", limit: 1,
			permitted: both, maxWhole: 1, maxChunk: 1, idle: 30 * time.Second},
		{name: "chunked body", limit: testLimit, bodyBytes: 512, chunked: true,
			permitted: both, maxWhole: testLimit, maxChunk: 64 << 10, idle: 30 * time.Second},
		{name: "chunked body larger than the limit", limit: 512, bodyBytes: 513, chunked: true,
			permitted: both, maxWhole: 512, maxChunk: 512, idle: 30 * time.Second},
		{name: "binding without a limit", bodyBytes: 512},
		{name: "binding without a limit and an encoded body", bodyBytes: 512, headers: head("content-encoding: gzip")},
		{name: "encoded body over the limit", limit: 512, bodyBytes: 513, headers: head("content-encoding: gzip"),
			unavailable: []string{"WHOLE_BODY ENCODED", "DUPLEX ENCODED"}},
		{name: "encoded body", limit: testLimit, bodyBytes: 512, headers: head("content-encoding: gzip"),
			unavailable: []string{"WHOLE_BODY ENCODED", "DUPLEX ENCODED"}},
		{name: "identity then another coding", limit: testLimit, headers: head("Content-Encoding: Identity, GZIP"),
			unavailable: []string{"WHOLE_BODY ENCODED", "DUPLEX ENCODED"}},
		{name: "identity coding", limit: testLimit, headers: head("content-encoding:  identity "),
			permitted: both, maxWhole: testLimit, maxChunk: 64 << 10, idle: 30 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := baseRequest()
			r.Limit, r.Body, r.Chunked, r.Headers = tt.limit, make([]byte, tt.bodyBytes), tt.chunked, tt.headers

			p := Preflight(r).GetPreflight()

			if !slices.Equal(p.GetPermittedBodyModes(), tt.permitted) {
				t.Errorf("permitted = %v, want %v", p.GetPermittedBodyModes(), tt.permitted)
			}
			unavailable := make([]string, 0, len(p.GetUnavailableBodyModes()))
			for _, u := range p.GetUnavailableBodyModes() {
				unavailable = append(unavailable, strings.TrimPrefix(u.GetMode().String(), "HTTP_BODY_MODE_")+" "+
					strings.TrimPrefix(u.GetReason().String(), "HTTP_BODY_UNAVAILABLE_REASON_"))
			}
			if !slices.Equal(unavailable, tt.unavailable) {
				t.Errorf("unavailable = %v, want %v", unavailable, tt.unavailable)
			}
			limits := p.GetLimits()
			if limits == nil || limits.GetMaxWholeBodyBytes() != tt.maxWhole || limits.GetMaxChunkBytes() != tt.maxChunk ||
				limits.GetIdleTimeout().AsDuration() != tt.idle || limits.MaxOutputBodyBytes != nil {
				t.Errorf("limits = %v, want whole %d, chunk %d, idle %s and no output cap", limits, tt.maxWhole, tt.maxChunk, tt.idle)
			}
			switch {
			case tt.chunked:
				if p.DeclaredBodyBytes != nil {
					t.Errorf("declared_body_bytes = %d, want none for a chunked body", p.GetDeclaredBodyBytes())
				}
			case p.DeclaredBodyBytes == nil || p.GetDeclaredBodyBytes() != uint64(tt.bodyBytes):
				t.Errorf("declared_body_bytes = %v, want %d", p.DeclaredBodyBytes, tt.bodyBytes)
			}
			if p.GetPhase() != middlewarev1.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS {
				t.Errorf("phase = %s, want PRE_CREDENTIALS", p.GetPhase())
			}
			if p.GetContext() != r.Context || p.GetConfig() != r.Config || p.GetRequest().GetTarget() != r.Target ||
				!slices.Equal(p.GetRequest().GetHeaders(), r.Headers) || p.GetMiddlewareName() == "" {
				t.Errorf("preflight = %v, want the request's context, config, target and headers under a middleware name", p)
			}
		})
	}
}

func TestEvaluate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		token         string
		script        []*middlewarev1.HttpRequestHookResult
		denied        bool
		code          string
		events        []string
		forwarded     []string
		mutations     int
		trailers      int
		findings      []string
		authorization []string
		sent          []string
		kept          []string
	}{
		{
			name:      "stage continues without the body and the trailers pass",
			script:    []*middlewarev1.HttpRequestHookResult{continueResult(nil)},
			events:    []string{"preflight", "session_end STAGE_SKIPPED"},
			forwarded: []string{"content-type: application/json", "dpop: from-the-workload"},
			sent:      []string{"dpop: forged", "x-checksum: 1"},
			kept:      []string{"dpop: forged", "x-checksum: 1"},
		},
		{
			name: "stage removes a trailer the workload sent",
			script: []*middlewarev1.HttpRequestHookResult{
				inspectResult(testLimit, nil),
				unchangedResult(nil),
			},
			events: []string{
				"preflight",
				"begin content-type: application/json, dpop: from-the-workload",
				`whole_body {"n":1} | DPoP: forged, x-checksum: 1`,
				"session_end NORMAL",
			},
			forwarded: []string{"content-type: application/json", "dpop: from-the-workload"},
			trailers:  1,
			sent:      []string{"DPoP: forged", "x-checksum: 1"},
			kept:      []string{"x-checksum: 1"},
		},
		{
			name: "stage denies a body that came with trailers",
			script: []*middlewarev1.HttpRequestHookResult{
				inspectResult(testLimit, nil),
				denyResult("ans_sign_failed"),
			},
			denied: true, code: "ans_sign_failed",
			events: []string{
				"preflight",
				"begin content-type: application/json, dpop: from-the-workload",
				`whole_body {"n":1} | x-checksum: 1`,
				"session_end MIDDLEWARE_DENIAL",
			},
			sent: []string{"x-checksum: 1"},
		},
		{
			name:      "stage continues without the body",
			script:    []*middlewarev1.HttpRequestHookResult{continueResult(diagnostics("", "stripped"), remove("DPoP"))},
			events:    []string{"preflight", "session_end STAGE_SKIPPED"},
			forwarded: []string{"content-type: application/json"},
			mutations: 1,
			findings:  []string{"stripped"},
		},
		{
			name:   "stage denies the head",
			script: []*middlewarev1.HttpRequestHookResult{denyResult("ans_policy_invalid", "destination")},
			denied: true, code: "ans_policy_invalid",
			events:   []string{"preflight", "session_end MIDDLEWARE_DENIAL"},
			findings: []string{"destination"},
		},
		{
			name:  "stage inspects and keeps the body",
			token: testToken,
			script: []*middlewarev1.HttpRequestHookResult{
				inspectResult(testLimit, diagnostics("", "destination")),
				unchangedResult(diagnostics("", "attached"), write("DPoP", "proof", overwrite)),
			},
			events: []string{
				"preflight",
				"begin content-type: application/json, dpop: from-the-workload",
				`whole_body {"n":1}`,
				"session_end NORMAL",
			},
			forwarded:     []string{"content-type: application/json", "dpop: proof"},
			mutations:     1,
			trailers:      1,
			findings:      []string{"destination", "attached"},
			authorization: []string{"Bearer " + testToken},
		},
		{
			name: "preflight mutations reach begin and the forwarded head",
			script: []*middlewarev1.HttpRequestHookResult{
				inspectResult(testLimit, nil, remove("dpop")),
				unchangedResult(nil, write("x-stage", "1", appendValue)),
			},
			events: []string{
				"preflight",
				"begin content-type: application/json",
				`whole_body {"n":1}`,
				"session_end NORMAL",
			},
			forwarded: []string{"content-type: application/json", "x-stage: 1"},
			mutations: 2,
			trailers:  1,
		},
		{
			name: "stage caps the body at its exact length",
			script: []*middlewarev1.HttpRequestHookResult{
				inspectResult(uint64(len(baseRequest().Body)), nil),
				unchangedResult(nil),
			},
			events: []string{
				"preflight",
				"begin content-type: application/json, dpop: from-the-workload",
				`whole_body {"n":1}`,
				"session_end NORMAL",
			},
			forwarded: []string{"content-type: application/json", "dpop: from-the-workload"},
			trailers:  1,
		},
		{
			name: "stage denies the body",
			script: []*middlewarev1.HttpRequestHookResult{
				inspectResult(testLimit, diagnostics("", "destination"), remove("dpop")),
				denyResult("ans_sign_failed"),
			},
			denied: true, code: "ans_sign_failed",
			events: []string{
				"preflight",
				"begin content-type: application/json",
				`whole_body {"n":1}`,
				"session_end MIDDLEWARE_DENIAL",
			},
			findings: []string{"destination"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			stream := &scriptedStream{results: replay(tt.script...)}
			client := &scriptedClient{stream: stream}
			r := baseRequest()
			r.Token, r.Trailers = tt.token, head(tt.sent...)

			v, err := Evaluate(t.Context(), client, r)

			if err != nil {
				t.Fatalf("Evaluate() error = %v", err)
			}
			if got := lines(v.Trailers); !slices.Equal(got, tt.kept) {
				t.Errorf("forwarded trailers = %q, want %q", got, tt.kept)
			}
			if got := lines(r.Trailers); !slices.Equal(got, tt.sent) {
				t.Errorf("request trailers = %q after Evaluate, want them untouched", got)
			}
			if v.Denied != tt.denied || v.ReasonCode() != tt.code {
				t.Errorf("denied, reason code = %t, %q, want %t, %q", v.Denied, v.ReasonCode(), tt.denied, tt.code)
			}
			if got := stream.events(); !slices.Equal(got, tt.events) {
				t.Errorf("events = %q, want %q", got, tt.events)
			}
			if got := lines(v.Headers); !slices.Equal(got, tt.forwarded) {
				t.Errorf("forwarded head = %q, want %q", got, tt.forwarded)
			}
			if len(v.HeaderMutations) != tt.mutations || len(v.TrailerMutations) != tt.trailers {
				t.Errorf("mutations = %d head and %d trailer, want %d and %d",
					len(v.HeaderMutations), len(v.TrailerMutations), tt.mutations, tt.trailers)
			}
			if got := v.FindingTypes(); !slices.Equal(got, tt.findings) {
				t.Errorf("findings = %q, want %q", got, tt.findings)
			}
			if len(v.Results) != len(tt.script) {
				t.Errorf("results = %d, want the %d the stage sent", len(v.Results), len(tt.script))
			}
			md, _ := metadata.FromOutgoingContext(client.ctx)
			if got := md.Get("authorization"); !slices.Equal(got, tt.authorization) {
				t.Errorf("authorization = %q, want %q", got, tt.authorization)
			}
			if client.ctx.Err() == nil {
				t.Error("the exchange's context is still live after Evaluate returned")
			}
			if got := lines(r.Headers); !slices.Equal(got, lines(baseRequest().Headers)) {
				t.Errorf("request headers = %q after Evaluate, want them untouched", got)
			}
		})
	}
}

func TestEvaluateErrors(t *testing.T) {
	t.Parallel()
	errBroken := errors.New("transport is closing")
	failed := func(code codes.Code) recvStep { return recvStep{err: status.Error(code, "refused")} }
	longReason := &middlewarev1.MiddlewareDiagnostics{Reason: strings.Repeat("r", 4097)}
	removeOne := []*middlewarev1.HeaderMutation{remove("a")}
	tests := []struct {
		name     string
		request  func(*Request)
		script   []recvStep
		sendErrs map[int]error
		closeErr error
		openErr  error
		code     codes.Code
		want     string
	}{
		{name: "stream does not open", openErr: status.Error(codes.Unavailable, "down"),
			code: codes.Unavailable, want: "open the hook stream"},
		{name: "preflight is not sent", sendErrs: map[int]error{0: errBroken},
			code: codes.Unknown, want: "send"},
		{name: "service fails before a result", script: []recvStep{failed(codes.Unauthenticated)},
			code: codes.Unauthenticated, want: "receive a result"},
		{name: "service ends the stream before a result",
			code: codes.Unknown, want: "ended the stream before its result"},
		{name: "ended stream reported by send", sendErrs: map[int]error{0: io.EOF}, script: []recvStep{failed(codes.PermissionDenied)},
			code: codes.PermissionDenied, want: "receive a result"},
		{name: "first result is out of order", script: replay(unchangedResult(nil)),
			code: codes.Unknown, want: "first result is"},
		{name: "first result is empty", script: replay(&middlewarev1.HttpRequestHookResult{}),
			code: codes.Unknown, want: "first result is"},
		{name: "preflight_result without a decision", script: replay(preflightResult(&middlewarev1.HttpPreflightResult{})),
			code: codes.Unknown, want: "no decision"},
		{name: "preflight mutation without an operation", script: replay(continueResult(nil, &middlewarev1.HeaderMutation{})),
			code: codes.Unknown, want: "preflight_result: header mutation has no operation"},
		{name: "preflight write without on_existing", script: replay(continueResult(nil, write("DPoP", "proof", unspecified))),
			code: codes.Unknown, want: "on_existing"},
		{name: "inspect without a mode",
			script: replay(preflightResult(&middlewarev1.HttpPreflightResult{
				Decision: &middlewarev1.HttpPreflightResult_Inspect{Inspect: &middlewarev1.HttpInspect{}}})),
			code: codes.Unknown, want: "WHOLE_BODY only"},
		{name: "inspect selects DUPLEX",
			script: replay(preflightResult(&middlewarev1.HttpPreflightResult{
				Decision: &middlewarev1.HttpPreflightResult_Inspect{Inspect: &middlewarev1.HttpInspect{
					Mode: &middlewarev1.HttpInspect_Duplex{Duplex: &middlewarev1.HttpDuplexMode{}}}}})),
			code: codes.Unknown, want: "WHOLE_BODY only"},
		{name: "inspect selects a mode that was not offered",
			request: func(r *Request) { r.Headers = head("content-encoding: gzip") },
			script:  replay(inspectResult(testLimit, nil)),
			code:    codes.Unknown, want: "was not offered"},
		{name: "inspect with a zero cap", script: replay(inspectResult(0, nil)),
			code: codes.Unknown, want: "outside 1.."},
		{name: "inspect with a cap over the limit", script: replay(inspectResult(testLimit+1, nil)),
			code: codes.Unknown, want: "outside 1.."},
		{name: "inspect with a cap under the body", script: replay(inspectResult(3, nil)),
			code: codes.Unknown, want: "is over the selected max_body_bytes 3"},
		{name: "begin is not sent", script: replay(inspectResult(testLimit, nil)), sendErrs: map[int]error{1: errBroken},
			code: codes.Unknown, want: "send"},
		{name: "whole_body is not sent", script: replay(inspectResult(testLimit, nil)), sendErrs: map[int]error{2: errBroken},
			code: codes.Unknown, want: "send"},
		{name: "service fails after the body",
			script: []recvStep{{res: inspectResult(testLimit, nil)}, failed(codes.InvalidArgument)},
			code:   codes.InvalidArgument, want: "receive a result"},
		{name: "service ends the stream after inspect", script: replay(inspectResult(testLimit, nil)),
			code: codes.Unknown, want: "ended the stream before its result"},
		{name: "body result is out of order", script: replay(inspectResult(testLimit, nil), continueResult(nil)),
			code: codes.Unknown, want: "body result is"},
		{name: "whole_body_result without a body",
			script: replay(inspectResult(testLimit, nil), wholeBodyResult(&middlewarev1.HttpWholeBodyResult{})),
			code:   codes.Unknown, want: "unchanged body only"},
		{name: "whole_body_result replaces the body",
			script: replay(inspectResult(testLimit, nil), wholeBodyResult(&middlewarev1.HttpWholeBodyResult{
				Body: &middlewarev1.HttpWholeBodyResult_Replacement{Replacement: []byte("other")}})),
			code: codes.Unknown, want: "unchanged body only"},
		{name: "body-time write without on_existing",
			script: replay(inspectResult(testLimit, nil), unchangedResult(nil, write("DPoP", "proof", unspecified))),
			code:   codes.Unknown, want: "whole_body_result: write of \"DPoP\" has no on_existing action"},
		{name: "preflight diagnostics over the limit", script: replay(continueResult(longReason)),
			code: codes.Unknown, want: "preflight_result: diagnostics reason of 4097 bytes is over 4096"},
		{name: "inspect diagnostics over the limit", script: replay(inspectResult(testLimit, longReason)),
			code: codes.Unknown, want: "preflight_result: diagnostics reason"},
		{name: "body diagnostics over the limit", script: replay(inspectResult(testLimit, nil), unchangedResult(longReason)),
			code: codes.Unknown, want: "whole_body_result: diagnostics reason"},
		{name: "head denial with diagnostics over the limit",
			script: replay(&middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_Deny{
				Deny: &middlewarev1.HttpDenial{Diagnostics: longReason}}}),
			code: codes.Unknown, want: "deny: diagnostics reason"},
		{name: "body denial with an unstable reason code", script: replay(inspectResult(testLimit, nil), denyResult("ANS-Sign-Failed")),
			code: codes.Unknown, want: `deny: diagnostics reason code "ANS-Sign-Failed"`},
		{name: "preflight with too many mutations", script: replay(continueResult(nil, slices.Repeat(removeOne, 65)...)),
			code: codes.Unknown, want: "preflight_result: 65 header mutations are over 64"},
		{name: "write of a trailer the request did not send",
			script: replay(inspectResult(testLimit, nil), wholeBodyResult(&middlewarev1.HttpWholeBodyResult{
				Body:             &middlewarev1.HttpWholeBodyResult_Unchanged{Unchanged: &middlewarev1.HttpUnchanged{}},
				TrailerMutations: []*middlewarev1.HeaderMutation{write("x-checksum", "1", overwrite)}})),
			code: codes.Unknown, want: `whole_body_result trailers: write of trailer "x-checksum", which the request did not send`},
		{name: "session_end is not sent", script: replay(continueResult(nil)), sendErrs: map[int]error{1: errBroken},
			code: codes.Unknown, want: "send"},
		{name: "event stream does not close", script: replay(continueResult(nil)), closeErr: errBroken,
			code: codes.Unknown, want: "close the event stream"},
		{name: "result after the last one", script: replay(continueResult(nil), continueResult(nil)),
			code: codes.Unknown, want: "after the stage's last result"},
		{name: "service fails after its last result",
			script: []recvStep{{res: continueResult(nil)}, failed(codes.InvalidArgument)},
			code:   codes.InvalidArgument, want: "stream ended"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client := &scriptedClient{
				stream:  &scriptedStream{results: tt.script, sendErrs: tt.sendErrs, closeErr: tt.closeErr},
				openErr: tt.openErr,
			}
			r := baseRequest()
			if tt.request != nil {
				tt.request(&r)
			}

			v, err := Evaluate(t.Context(), client, r)

			if err == nil || status.Code(err) != tt.code || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Evaluate() error = %v, want code %s and text %q", err, tt.code, tt.want)
			}
			if v.Denied || v.Results != nil || v.Headers != nil || v.Trailers != nil || v.Diagnostics != nil {
				t.Errorf("verdict = %+v, want none with an error", v)
			}
			if client.ctx.Err() == nil {
				t.Error("the exchange's context is still live after Evaluate returned")
			}
		})
	}
}

type hookStream = grpc.BidiStreamingServer[middlewarev1.HttpRequestHookEvent, middlewarev1.HttpRequestHookResult]

// hookService serves request hooks with handle.
type hookService struct {
	middlewarev1.UnimplementedHttpHooksServer
	handle func(hookStream) error
}

//nolint:revive,staticcheck // the generated gRPC interface fixes the name
func (s hookService) EvaluateHttpRequestHook(stream hookStream) error { return s.handle(stream) }

func dial(t *testing.T, handle func(hookStream) error) middlewarev1.HttpHooksClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	middlewarev1.RegisterHttpHooksServer(server, hookService{handle: handle})
	go func() { _ = server.Serve(lis) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return middlewarev1.NewHttpHooksClient(conn)
}

// observed is what a hook service saw of one exchange.
type observed struct {
	authorization []string
	body          string
	end           middlewarev1.MiddlewareSessionEndReason
}

func TestEvaluateOverGRPC(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		handle func(hookStream, *observed) error
		code   codes.Code
		want   observed
	}{
		{
			name: "service returns after its result",
			handle: func(s hookStream, _ *observed) error {
				if _, err := s.Recv(); err != nil {
					return err
				}
				return s.Send(continueResult(nil))
			},
		},
		{
			name: "service reads to the end of the session",
			handle: func(s hookStream, saw *observed) error {
				md, _ := metadata.FromIncomingContext(s.Context())
				saw.authorization = md.Get("authorization")
				if _, err := s.Recv(); err != nil {
					return err
				}
				if err := s.Send(inspectResult(testLimit, nil)); err != nil {
					return err
				}
				if _, err := s.Recv(); err != nil {
					return err
				}
				body, err := s.Recv()
				if err != nil {
					return err
				}
				saw.body = string(body.GetWholeBody().GetData())
				if err := s.Send(unchangedResult(nil)); err != nil {
					return err
				}
				end, err := s.Recv()
				if err != nil {
					return err
				}
				saw.end = end.GetSessionEnd().GetReason()
				_, err = s.Recv()
				if !errors.Is(err, io.EOF) {
					return status.Errorf(codes.Internal, "after session_end: %v", err)
				}
				return nil
			},
			want: observed{
				authorization: []string{"Bearer " + testToken},
				body:          `{"n":1}`,
				end:           middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_NORMAL,
			},
		},
		{
			name:   "service rejects the exchange",
			handle: func(hookStream, *observed) error { return status.Error(codes.InvalidArgument, "preflight expected") },
			code:   codes.InvalidArgument,
		},
		{
			name: "service fails after its result",
			handle: func(s hookStream, _ *observed) error {
				if _, err := s.Recv(); err != nil {
					return err
				}
				if err := s.Send(continueResult(nil)); err != nil {
					return err
				}
				return status.Error(codes.FailedPrecondition, "late failure")
			},
			code: codes.FailedPrecondition,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			seen := make(chan observed, 1)
			client := dial(t, func(s hookStream) error {
				var saw observed
				defer func() { seen <- saw }()
				return tt.handle(s, &saw)
			})
			r := baseRequest()
			r.Token = testToken

			_, err := Evaluate(t.Context(), client, r)

			if status.Code(err) != tt.code {
				t.Fatalf("Evaluate() error = %v, want code %s", err, tt.code)
			}
			if got := <-seen; !slices.Equal(got.authorization, tt.want.authorization) || got.body != tt.want.body || got.end != tt.want.end {
				t.Errorf("service saw %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestApplyMutations(t *testing.T) {
	t.Parallel()
	unknownAction := middlewarev1.ExistingHeaderAction(99)
	tests := []struct {
		name      string
		head      []string
		mutations []*middlewarev1.HeaderMutation
		want      []string
		wantErr   string
	}{
		{name: "no mutation", head: []string{"a: 1"}, want: []string{"a: 1"}},
		{name: "overwrite of an absent name adds it", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("b", "2", overwrite)}, want: []string{"a: 1", "b: 2"}},
		{name: "overwrite replaces every value", head: []string{"dpop: 1", "a: 1", "DPoP: 2"},
			mutations: []*middlewarev1.HeaderMutation{write("DPoP", "3", overwrite)}, want: []string{"a: 1", "dpop: 3"}},
		{name: "append keeps the values present", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("A", "2", appendValue)}, want: []string{"a: 1", "a: 2"}},
		{name: "skip leaves a name that is present", head: []string{"A: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("a", "2", skip)}, want: []string{"A: 1"}},
		{name: "skip writes an absent name", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("b", "2", skip)}, want: []string{"a: 1", "b: 2"}},
		{name: "remove deletes every value", head: []string{"dpop: 1", "a: 1", "DPoP: 2"},
			mutations: []*middlewarev1.HeaderMutation{remove("Dpop")}, want: []string{"a: 1"}},
		{name: "remove of an absent name does nothing", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{remove("b")}, want: []string{"a: 1"}},
		{name: "mutations apply in order", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("a", "2", appendValue), remove("a"), write("a", "3", skip)},
			want:      []string{"a: 3"}},
		{name: "mutation without an operation", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{{}}, wantErr: "no operation"},
		{name: "write without on_existing", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("b", "2", unspecified)}, wantErr: `write of "b" has no on_existing action`},
		{name: "write with an unknown on_existing", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("b", "2", unknownAction)}, wantErr: "unknown on_existing action 99"},
		{name: "as many mutations as OpenShell accepts", head: []string{"a: 1"},
			mutations: slices.Repeat([]*middlewarev1.HeaderMutation{remove("b")}, 64), want: []string{"a: 1"}},
		{name: "one mutation more than OpenShell accepts", head: []string{"a: 1"},
			mutations: slices.Repeat([]*middlewarev1.HeaderMutation{remove("b")}, 65), wantErr: "65 header mutations are over 64"},
		{name: "as many write bytes as OpenShell accepts", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("b", strings.Repeat("v", 32<<10-1), overwrite)},
			want:      []string{"a: 1", "b: " + strings.Repeat("v", 32<<10-1)}},
		{name: "one write byte more than OpenShell accepts", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("b", strings.Repeat("v", 32<<10), overwrite)},
			wantErr:   "32769 name and value bytes are over 32768"},
		{name: "remove names count toward the byte limit", head: []string{"a: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("b", strings.Repeat("v", 32<<10-2), overwrite), remove("cc")},
			wantErr:   "32769 name and value bytes are over 32768"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := head(tt.head...)

			got, err := applyMutations(in, tt.mutations)

			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || got != nil {
					t.Fatalf("applyMutations() = %q, %v, want an error with %q", lines(got), err, tt.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(lines(got), tt.want) {
				t.Fatalf("applyMutations() = %q, %v, want %q", lines(got), err, tt.want)
			}
			if !slices.Equal(lines(in), tt.head) {
				t.Fatalf("input head = %q after applyMutations, want %q", lines(in), tt.head)
			}
		})
	}
}

func TestApplyTrailerMutations(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		trailers  []string
		mutations []*middlewarev1.HeaderMutation
		want      []string
		wantErr   string
	}{
		{name: "no trailers and no mutation"},
		{name: "remove of a trailer that was sent", trailers: []string{"DPoP: forged", "x-checksum: 1"},
			mutations: []*middlewarev1.HeaderMutation{remove("dpop")}, want: []string{"x-checksum: 1"}},
		{name: "remove of a trailer that was not sent", trailers: []string{"x-checksum: 1"},
			mutations: []*middlewarev1.HeaderMutation{remove("dpop")}, want: []string{"x-checksum: 1"}},
		{name: "write of a trailer that was sent", trailers: []string{"X-Checksum: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("x-checksum", "2", overwrite)}, want: []string{"x-checksum: 2"}},
		{name: "write of a trailer that was not sent", trailers: []string{"x-checksum: 1"},
			mutations: []*middlewarev1.HeaderMutation{write("dpop", "proof", overwrite)},
			wantErr:   `write of trailer "dpop", which the request did not send`},
		{name: "write of a trailer an earlier mutation removed", trailers: []string{"x-checksum: 1"},
			mutations: []*middlewarev1.HeaderMutation{remove("x-checksum"), write("x-checksum", "2", skip)},
			want:      []string{"x-checksum: 2"}},
		{name: "mutation without an operation", trailers: []string{"x-checksum: 1"},
			mutations: []*middlewarev1.HeaderMutation{{}}, wantErr: "no operation"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := applyTrailerMutations(head(tt.trailers...), tt.mutations)

			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || got != nil {
					t.Fatalf("applyTrailerMutations() = %q, %v, want an error with %q", lines(got), err, tt.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(lines(got), tt.want) {
				t.Fatalf("applyTrailerMutations() = %q, %v, want %q", lines(got), err, tt.want)
			}
		})
	}
}

func TestCheckDiagnostics(t *testing.T) {
	t.Parallel()
	findings := func(n int, label string) []*middlewarev1.Finding {
		return slices.Repeat([]*middlewarev1.Finding{{Type: "t", Label: label}}, n)
	}
	metadata := func(n int, value string) map[string]string {
		m := make(map[string]string, n)
		for i := range n {
			m[fmt.Sprintf("k%03d", i)] = value
		}
		return m
	}
	tests := []struct {
		name    string
		d       *middlewarev1.MiddlewareDiagnostics
		wantErr string
	}{
		{name: "no diagnostics"},
		{name: "empty diagnostics", d: &middlewarev1.MiddlewareDiagnostics{}},
		{name: "reason at the limit", d: &middlewarev1.MiddlewareDiagnostics{Reason: strings.Repeat("r", 4096)}},
		{name: "reason over the limit", d: &middlewarev1.MiddlewareDiagnostics{Reason: strings.Repeat("r", 4097)},
			wantErr: "reason of 4097 bytes is over 4096"},
		{name: "reason code at the limit", d: &middlewarev1.MiddlewareDiagnostics{ReasonCode: "a" + strings.Repeat("9", 63)}},
		{name: "reason code over the limit", d: &middlewarev1.MiddlewareDiagnostics{ReasonCode: strings.Repeat("a", 65)},
			wantErr: "is not a lowercase code of at most 64 bytes"},
		{name: "reason code with digits and underscores", d: &middlewarev1.MiddlewareDiagnostics{ReasonCode: "ans_body_2_big"}},
		{name: "reason code of one letter", d: &middlewarev1.MiddlewareDiagnostics{ReasonCode: "z"}},
		{name: "reason code that starts with a digit", d: &middlewarev1.MiddlewareDiagnostics{ReasonCode: "1ans"},
			wantErr: `reason code "1ans"`},
		{name: "reason code that starts with an underscore", d: &middlewarev1.MiddlewareDiagnostics{ReasonCode: "_ans"},
			wantErr: `reason code "_ans"`},
		{name: "reason code with an uppercase letter", d: &middlewarev1.MiddlewareDiagnostics{ReasonCode: "ans_Body"},
			wantErr: `reason code "ans_Body"`},
		{name: "reason code with a hyphen", d: &middlewarev1.MiddlewareDiagnostics{ReasonCode: "ans-body"},
			wantErr: `reason code "ans-body"`},
		{name: "reason code with a byte past z", d: &middlewarev1.MiddlewareDiagnostics{ReasonCode: "ans{"},
			wantErr: `reason code "ans{"`},
		{name: "reason code with a byte between 9 and a", d: &middlewarev1.MiddlewareDiagnostics{ReasonCode: "ans:"},
			wantErr: `reason code "ans:"`},
		{name: "as many findings as OpenShell accepts", d: &middlewarev1.MiddlewareDiagnostics{Findings: findings(32, "")}},
		{name: "one finding more than OpenShell accepts", d: &middlewarev1.MiddlewareDiagnostics{Findings: findings(33, "")},
			wantErr: "carry 33 findings, over 32"},
		// A finding of type "t" and an n-byte label encodes to n+6 bytes.
		{name: "finding at the size limit", d: &middlewarev1.MiddlewareDiagnostics{Findings: findings(1, strings.Repeat("d", 4090))}},
		{name: "finding over the size limit", d: &middlewarev1.MiddlewareDiagnostics{Findings: findings(1, strings.Repeat("d", 4091))},
			wantErr: `finding "t" of 4097 bytes is over 4096`},
		{name: "as many metadata entries as OpenShell accepts", d: &middlewarev1.MiddlewareDiagnostics{Metadata: metadata(64, "v")}},
		{name: "one metadata entry more than OpenShell accepts", d: &middlewarev1.MiddlewareDiagnostics{Metadata: metadata(65, "v")},
			wantErr: "carry 65 metadata entries, over 64"},
		// Each entry is a 4-byte key and a 508-byte value: 64 of them are 32 KiB.
		{name: "metadata at the size limit", d: &middlewarev1.MiddlewareDiagnostics{Metadata: metadata(64, strings.Repeat("v", 508))}},
		{name: "metadata over the size limit", d: &middlewarev1.MiddlewareDiagnostics{Metadata: metadata(64, strings.Repeat("v", 509))},
			wantErr: "metadata of 32832 bytes is over 32768"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := checkDiagnostics(tt.d)

			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("checkDiagnostics() error = %v, want none", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("checkDiagnostics() error = %v, want one with %q", err, tt.wantErr)
			}
		})
	}
}

func TestStableCode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		code string
		want bool
	}{
		{code: "", want: false},
		{code: "a", want: true},
		{code: "ans_body_2_big", want: true},
		{code: "9ans", want: false},
		{code: "Ans", want: false},
		{code: "a" + strings.Repeat("b", 63), want: true},
		{code: "a" + strings.Repeat("b", 64), want: false},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			t.Parallel()
			if got := stableCode(tt.code); got != tt.want {
				t.Fatalf("stableCode(%q) = %t, want %t", tt.code, got, tt.want)
			}
		})
	}
}

func TestVerdict(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		verdict  Verdict
		code     string
		findings []string
		header   map[string][]string
	}{
		{name: "no exchange"},
		{
			name: "forwarded request",
			verdict: Verdict{
				Results:     []*middlewarev1.HttpRequestHookResult{continueResult(diagnostics("", "stripped"))},
				Headers:     head("dpop: proof", "accept: a", "accept: b"),
				Diagnostics: []*middlewarev1.MiddlewareDiagnostics{diagnostics("", "stripped")},
			},
			findings: []string{"stripped"},
			header:   map[string][]string{"Dpop": {"proof"}, "Accept": {"a", "b"}},
		},
		{
			name: "denied request",
			verdict: Verdict{
				Results: []*middlewarev1.HttpRequestHookResult{inspectResult(1, nil), denyResult("ans_sign_failed")},
				Denied:  true,
				Diagnostics: []*middlewarev1.MiddlewareDiagnostics{
					diagnostics("", "destination"), diagnostics("ans_sign_failed", "first", "second"),
				},
			},
			code:     "ans_sign_failed",
			findings: []string{"destination", "first", "second"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.verdict.ReasonCode(); got != tt.code {
				t.Errorf("ReasonCode() = %q, want %q", got, tt.code)
			}
			if got := tt.verdict.FindingTypes(); !slices.Equal(got, tt.findings) {
				t.Errorf("FindingTypes() = %q, want %q", got, tt.findings)
			}
			got := tt.verdict.Header()
			if len(got) != len(tt.header) {
				t.Fatalf("Header() = %v, want %v", got, tt.header)
			}
			for name, values := range tt.header {
				if !slices.Equal(got[name], values) {
					t.Errorf("Header()[%q] = %q, want %q", name, got[name], values)
				}
			}
		})
	}
}
