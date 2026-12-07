package middleware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/agentnameservice/ans-openshell/gen/openshell/extensionv1"
	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/extauth"
	"github.com/agentnameservice/ans-openshell/internal/identity"
	"github.com/agentnameservice/ans-openshell/internal/vetting"
)

const (
	testIdentity = "payments-agent"
	testAgentID  = "7a4b2e91-83f6-4c12-9d58-bf1e6a3c9d07"
	testAnsName  = "ans://v1.0.0.payments.example.com"
	testSandbox  = "sb-1"
	receiptB64   = "cmVjZWlwdA=="
	tokenB64     = "dG9rZW4="
)

const (
	preCredentials = middlewarev1.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS
	preReturn      = middlewarev1.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_RETURN
)

type signCall struct {
	method, url string
	digest      [sha256.Size]byte
}

// fakeSigner records calls and returns a numbered proof or a fixed error.
type fakeSigner struct {
	mu    sync.Mutex
	err   error
	calls []signCall
}

func (f *fakeSigner) Sign(_ context.Context, method, rawURL string, digest [sha256.Size]byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, signCall{method: method, url: rawURL, digest: digest})
	if f.err != nil {
		return "", f.err
	}
	return "proof-" + strconv.Itoa(len(f.calls)), nil
}

// fakeVerifier answers every lookup with one verdict and records the arguments.
type fakeVerifier struct {
	mu      sync.Mutex
	verdict vetting.Verdict
	hosts   []string
	waits   []time.Duration
}

func (f *fakeVerifier) Lookup(_ context.Context, host string, wait time.Duration) vetting.Verdict {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hosts = append(f.hosts, host)
	f.waits = append(f.waits, wait)
	v := f.verdict
	v.Host = host
	return v
}

type sandboxAuthorizer string

func (a sandboxAuthorizer) Allows(sandboxID, _ string) bool {
	return sandboxID == string(a)
}

type lookup map[string]*identity.Identity

func (l lookup) Identity(name string) (*identity.Identity, bool) {
	id, ok := l[name]
	return id, ok
}

func newIdentity(t *testing.T, name string, signer identity.Signer, arts identity.Artifacts) *identity.Identity {
	t.Helper()
	id, err := identity.NewIdentity(name, testAnsName, testAgentID, signer, identity.NewStaticSource(arts))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func fullArtifacts() identity.Artifacts {
	return identity.Artifacts{ReceiptBase64: receiptB64, StatusTokenBase64: tokenB64}
}

func signPolicy() map[string]any { return map[string]any{"identity": testIdentity} }

func TestNewServiceRequiresLookup(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Fatal("NewService(nil lookup) did not panic")
		}
	}()
	NewService(nil, sandboxAuthorizer(testSandbox), nil, Config{}, nil)
}

func TestConfigDefaults(t *testing.T) {
	t.Parallel()
	s := NewService(lookup{}, sandboxAuthorizer(testSandbox), nil, Config{}, nil)
	if s.cfg.MaxPayloadBytes != DefaultMaxPayloadBytes || s.cfg.VettingBudget != DefaultVettingBudget {
		t.Fatalf("defaults not applied: %+v", s.cfg)
	}
	custom := Config{MaxPayloadBytes: 1024, VettingBudget: time.Second, RequestTimeout: time.Second}
	if got := NewService(lookup{}, sandboxAuthorizer(testSandbox), nil, custom, nil).cfg; got != custom {
		t.Fatalf("explicit config changed: %+v", got)
	}
}

// peer is the metadata an OpenShell gateway or supervisor sends with Describe.
func peer(major, minor uint32, supported, required []string) *extensionv1.PeerMetadata {
	return &extensionv1.PeerMetadata{
		ProtocolVersion:       &extensionv1.ProtocolVersion{Major: major, Minor: minor},
		ImplementationName:    "openshell/gateway",
		ImplementationVersion: "0.1.11",
		SupportedCapabilities: supported,
		RequiredCapabilities:  required,
	}
}

func TestDescribe(t *testing.T) {
	t.Parallel()
	contract := []string{CapabilityContract}
	hooks := []string{CapabilityContract, CapabilityHTTPHooks}
	tests := []struct {
		name    string
		gateway *extensionv1.PeerMetadata
		// wantErr is part of the FailedPrecondition message. Empty expects the
		// manifest.
		wantErr string
	}{
		{name: "OpenShell with HTTP hooks", gateway: peer(1, 0, hooks, contract)},
		{name: "later minor protocol version", gateway: peer(1, 3, hooks, contract)},
		{name: "gateway that requires HTTP hooks", gateway: peer(1, 0, hooks, hooks)},
		{name: "gateway with a capability this service does not know",
			gateway: peer(1, 0, []string{CapabilityContract, CapabilityHTTPHooks, "openshell.supervisor-middleware.later"}, contract)},
		{name: "no gateway metadata", wantErr: "gateway protocol version 0.0 is not supported (want 1.x)"},
		{name: "protocol 2.0", gateway: peer(2, 0, hooks, contract), wantErr: "gateway protocol version 2.0 is not supported (want 1.x)"},
		{name: "gateway requires an unknown capability", gateway: peer(1, 0, hooks, []string{CapabilityContract, "openshell.websocket"}),
			wantErr: `gateway requires capability "openshell.websocket", which this middleware does not support`},
		{name: "gateway without HTTP hooks", gateway: peer(1, 0, contract, contract),
			wantErr: `gateway does not support capability "openshell.supervisor-middleware.http-hooks"; this middleware needs OpenShell v0.1.9 or later`},
		{name: "gateway without the contract capability", gateway: peer(1, 0, []string{CapabilityHTTPHooks}, nil),
			wantErr: `gateway does not support capability "openshell.supervisor-middleware.contract", which this middleware requires`},
		{name: "gateway that lists no capability", gateway: peer(1, 0, nil, nil),
			wantErr: `gateway does not support capability "openshell.supervisor-middleware.contract", which this middleware requires`},
	}
	cfg := Config{Audience: "urn:openshell:extension:middleware:ans", ImplementationVersion: "v0.1.0", RequestTimeout: 250 * time.Millisecond}
	s := NewService(lookup{}, sandboxAuthorizer(testSandbox), nil, cfg, nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m, err := s.Describe(t.Context(), &middlewarev1.MiddlewareDescribeRequest{Gateway: tt.gateway})
			if tt.wantErr != "" {
				if status.Code(err) != codes.FailedPrecondition || status.Convert(err).Message() != tt.wantErr {
					t.Fatalf("Describe() error = %v, want FailedPrecondition %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Describe() error = %v", err)
			}
			if m.GetName() != ManifestName || m.GetServiceVersion() != "v0.1.0" || m.GetExpectedAudience() != cfg.Audience {
				t.Fatalf("manifest = %v", m)
			}
			ext := m.GetExtension()
			if ext.GetProtocolVersion().GetMajor() != 1 || ext.GetProtocolVersion().GetMinor() != 0 ||
				ext.GetImplementationName() != ImplementationName || ext.GetImplementationVersion() != "v0.1.0" {
				t.Fatalf("extension metadata = %v", ext)
			}
			if !slices.Equal(ext.GetSupportedCapabilities(), hooks) || !slices.Equal(ext.GetRequiredCapabilities(), hooks) {
				t.Fatalf("capabilities = supported %v required %v, want %v for both: OpenShell selects HTTP hooks only for a service that requires them",
					ext.GetSupportedCapabilities(), ext.GetRequiredCapabilities(), hooks)
			}
			if len(m.GetBindings()) != 1 {
				t.Fatalf("bindings = %v", m.GetBindings())
			}
			b := m.GetBindings()[0]
			if b.GetOperation() != middlewarev1.SupervisorMiddlewareOperation_SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST ||
				b.GetPhase() != preCredentials || b.GetMaxPayloadBytes() != DefaultMaxPayloadBytes ||
				b.GetRequestTimeout().AsDuration() != cfg.RequestTimeout {
				t.Fatalf("binding = %v", b)
			}
		})
	}
	t.Run("no request timeout when unset", func(t *testing.T) {
		t.Parallel()
		m, err := NewService(lookup{}, sandboxAuthorizer(testSandbox), nil, Config{}, nil).Describe(t.Context(),
			&middlewarev1.MiddlewareDescribeRequest{Gateway: peer(1, 0, hooks, contract)})
		if err != nil {
			t.Fatal(err)
		}
		if m.GetBindings()[0].GetRequestTimeout() != nil {
			t.Fatalf("request_timeout = %v, want unset", m.GetBindings()[0].GetRequestTimeout())
		}
	})
}

// TestDescribeLogsCaller checks that a Describe log line names who asked, so
// an operator can tell a gateway's validation from a sandbox's supervisor.
func TestDescribeLogsCaller(t *testing.T) {
	t.Parallel()
	current := peer(1, 0, []string{CapabilityContract, CapabilityHTTPHooks}, []string{CapabilityContract})
	old := peer(1, 0, []string{CapabilityContract}, []string{CapabilityContract})
	supervisor := &extauth.Caller{Kind: extauth.CallerSupervisor, SandboxID: testSandbox}
	tests := []struct {
		name      string
		caller    *extauth.Caller
		gateway   *extensionv1.PeerMetadata
		wantLevel string
		wantMsg   string
		wantAttrs map[string]any
		absent    []string
	}{
		{name: "supervisor", caller: supervisor, gateway: current, wantLevel: "INFO", wantMsg: "describe",
			wantAttrs: map[string]any{"caller_kind": "supervisor", "sandbox_id": testSandbox}, absent: []string{"reason"}},
		{name: "gateway", caller: &extauth.Caller{Kind: extauth.CallerGateway}, gateway: current, wantLevel: "INFO", wantMsg: "describe",
			wantAttrs: map[string]any{"caller_kind": "gateway", "sandbox_id": ""}, absent: []string{"reason"}},
		{name: "unauthenticated", gateway: current, wantLevel: "INFO", wantMsg: "describe",
			absent: []string{"caller_kind", "sandbox_id", "reason"}},
		{name: "rejected supervisor", caller: supervisor, gateway: old, wantLevel: "WARN", wantMsg: "describe rejected",
			wantAttrs: map[string]any{"caller_kind": "supervisor", "sandbox_id": testSandbox,
				"reason": `gateway does not support capability "openshell.supervisor-middleware.http-hooks"; this middleware needs OpenShell v0.1.9 or later`}},
		{name: "rejected without authentication", gateway: old, wantLevel: "WARN", wantMsg: "describe rejected",
			absent: []string{"caller_kind", "sandbox_id"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			s := NewService(lookup{}, sandboxAuthorizer(testSandbox), nil, Config{}, slog.New(slog.NewJSONHandler(&logs, nil)))
			ctx := t.Context()
			if tt.caller != nil {
				ctx = extauth.ContextWithCaller(ctx, *tt.caller)
			}

			_, _ = s.Describe(ctx, &middlewarev1.MiddlewareDescribeRequest{Gateway: tt.gateway})

			records := decodeLog(t, logs.String())
			if len(records) != 1 {
				t.Fatalf("logged %d lines, want 1:\n%s", len(records), logs.String())
			}
			rec := records[0]
			if rec["level"] != tt.wantLevel || rec["msg"] != tt.wantMsg ||
				rec["gateway"] != "openshell/gateway" || rec["gateway_version"] != "0.1.11" {
				t.Errorf("log line = %v, want %s %q naming the gateway and its version", rec, tt.wantLevel, tt.wantMsg)
			}
			for key, value := range tt.wantAttrs {
				if rec[key] != value {
					t.Errorf("log line has %s = %v, want %v", key, rec[key], value)
				}
			}
			for _, key := range tt.absent {
				if _, ok := rec[key]; ok {
					t.Errorf("log line carries %s = %v, want it absent", key, rec[key])
				}
			}
		})
	}
}

func TestValidateConfig(t *testing.T) {
	t.Parallel()
	ids := lookup{testIdentity: newIdentity(t, testIdentity, &fakeSigner{}, fullArtifacts())}
	withVet := NewService(ids, sandboxAuthorizer(testSandbox), &fakeVerifier{}, Config{}, nil)
	noVet := NewService(ids, sandboxAuthorizer(testSandbox), nil, Config{}, nil)
	tests := []struct {
		name    string
		svc     *Service
		policy  map[string]any
		wantErr string
	}{
		{name: "sign known identity", svc: noVet, policy: signPolicy()},
		{name: "strip", svc: noVet, policy: map[string]any{"mode": "strip"}},
		{name: "observe with vetting", svc: withVet, policy: map[string]any{"identity": testIdentity, "destination_policy": "observe"}},
		{name: "require with vetting", svc: withVet, policy: map[string]any{"mode": "strip", "destination_policy": "require_registered"}},
		{name: "sign unknown identity", svc: noVet, policy: map[string]any{"identity": "ghost"}, wantErr: `unknown identity "ghost"`},
		{name: "sign without identity", svc: noVet, policy: map[string]any{}, wantErr: "identity is required"},
		{name: "strip with identity", svc: noVet, policy: map[string]any{"mode": "strip", "identity": testIdentity},
			wantErr: "must not be set in strip mode"},
		{name: "unknown key", svc: noVet, policy: map[string]any{"identity": testIdentity, "order": "100"}, wantErr: `unknown field "order"`},
		{name: "bad mode", svc: noVet, policy: map[string]any{"mode": "verify"}, wantErr: "unknown mode"},
		{name: "bad destination policy", svc: withVet, policy: map[string]any{"identity": testIdentity, "destination_policy": "block"},
			wantErr: "unknown destination_policy"},
		{name: "destination policy without vetting", svc: noVet,
			policy: map[string]any{"identity": testIdentity, "destination_policy": "observe"}, wantErr: "not configured"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			resp, err := tt.svc.ValidateConfig(t.Context(), &middlewarev1.ValidateConfigRequest{
				Config: structOf(t, tt.policy), MiddlewareName: "ans"})
			if err != nil {
				t.Fatalf("ValidateConfig() error = %v", err)
			}
			if tt.wantErr == "" {
				if !resp.GetValid() || resp.GetReason() != "" {
					t.Fatalf("ValidateConfig() = %v, want valid", resp)
				}
				return
			}
			if resp.GetValid() || !strings.Contains(resp.GetReason(), tt.wantErr) {
				t.Fatalf("ValidateConfig() = %v, want invalid with %q", resp, tt.wantErr)
			}
		})
	}
	t.Run("absent config struct is a gRPC error", func(t *testing.T) {
		t.Parallel()
		_, err := noVet.ValidateConfig(t.Context(), &middlewarev1.ValidateConfigRequest{})
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("ValidateConfig(nil config) error = %v, want InvalidArgument", err)
		}
	})
}

// declaredStrings parses the Go file at path and returns the value of every
// string constant whose name starts with one of prefixes.
func declaredStrings(t *testing.T, path string, prefixes ...string) map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	found := make(map[string]string)
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range spec.Names {
			if i >= len(spec.Values) || !slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(name.Name, p) }) {
				continue
			}
			lit, ok := spec.Values[i].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			value, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Fatalf("%s: constant %s: %v", path, name.Name, err)
			}
			found[name.Name] = value
		}
		return true
	})
	return found
}

// TestReasonCodeGrammar holds every reason code this service can send to
// OpenShell's grammar. A code outside it turns a denial into a stage failure.
// The codes are read from the source, so one added later is checked too.
func TestReasonCodeGrammar(t *testing.T) {
	t.Parallel()
	grammar := regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	sources := []struct {
		path     string
		prefixes []string
		// has are constants the parse must have found, the first and last
		// reason codes of the file among them.
		has []string
		min int
	}{
		{path: "reasons.go", prefixes: []string{"Reason", "Finding"}, min: 18,
			has: []string{"ReasonUnsupportedPhase", "ReasonBodyUnavailable", "FindingIdentityAttached", "FindingDestinationPrefix"}},
		{path: "../vetting/verdict.go", prefixes: []string{"Reason"}, min: 5, has: []string{"ReasonUnregistered", "ReasonUnverified"}},
	}
	for _, src := range sources {
		t.Run(src.path, func(t *testing.T) {
			t.Parallel()
			found := declaredStrings(t, src.path, src.prefixes...)
			if len(found) < src.min {
				t.Fatalf("found %d constants in %s, want at least %d: %v", len(found), src.path, src.min, found)
			}
			for _, name := range src.has {
				if _, ok := found[name]; !ok {
					t.Errorf("constant %s was not found in %s", name, src.path)
				}
			}
			for name, value := range found {
				if name == "FindingDestinationPrefix" {
					continue
				}
				if !grammar.MatchString(value) {
					t.Errorf("%s = %q does not match the reason_code grammar", name, value)
				}
			}
		})
	}
	for _, st := range []vetting.Status{vetting.StatusUnknown, vetting.StatusRegistered, vetting.StatusUnregistered, vetting.StatusRevoked,
		vetting.StatusUntrustedTL, vetting.StatusBelowThreshold, vetting.StatusError, vetting.StatusExempt} {
		if code := FindingDestinationPrefix + st.String(); !grammar.MatchString(code) {
			t.Errorf("%q does not match the reason_code grammar", code)
		}
	}
}
