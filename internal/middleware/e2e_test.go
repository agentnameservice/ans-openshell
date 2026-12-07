package middleware

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/agentnameservice/ans-sdk-go/pop"
	"github.com/agentnameservice/ans-sdk-go/verify/scitt"

	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/hooktest"
	"github.com/agentnameservice/ans-openshell/internal/identity"
	"github.com/agentnameservice/ans-openshell/internal/testfixtures"
	"github.com/agentnameservice/ans-openshell/internal/vetting"
)

// callee is an HTTP service authenticating callers with the SDK's
// pop.Middleware, the way an ANS-6 Method B callee does.
type callee struct {
	srv  *httptest.Server
	host string
	port uint32
}

func newCallee(t *testing.T, tl *testfixtures.TL) *callee {
	t.Helper()
	replay := pop.NewMemoryReplayCache(t.Context(), 0)
	t.Cleanup(replay.Close)
	echo := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := pop.CallerFromContext(r.Context())
		if !ok {
			http.Error(w, "no caller", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, id.AnsName)
	})
	srv := httptest.NewUnstartedServer(nil)
	authority := srv.Listener.Addr().String()
	srv.Config.Handler = pop.Middleware(tl.KeyStore(), replay,
		pop.WithTrustedHosts(authority), pop.WithMiddlewareLogger(slog.New(slog.DiscardHandler)))(echo)
	srv.Start()
	t.Cleanup(srv.Close)
	addr, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %T is not TCP", srv.Listener.Addr())
	}
	return &callee{srv: srv, host: addr.IP.String(), port: uint32(addr.Port)}
}

// request describes a request to the callee the way OpenShell shows it to a
// stage. The workload has set a DPoP header of its own.
func (c *callee) request(t *testing.T, policy map[string]any, method, path string, body []byte) hooktest.Request {
	t.Helper()
	return hooktest.Request{
		Context: &middlewarev1.RequestContext{RequestId: "req-e2e", SandboxId: testSandbox},
		Config:  structOf(t, policy),
		Target:  &middlewarev1.HttpRequestTarget{Scheme: "http", Host: c.host, Port: c.port, Method: method, Path: path},
		Headers: []*middlewarev1.HttpHeader{{Name: "dpop", Value: smuggledProof}},
		Body:    body,
		Limit:   testLimit,
	}
}

// send makes the request OpenShell forwards, with the head v leaves it, and
// returns the callee's response.
func (c *callee) send(t *testing.T, v hooktest.Verdict, method, path string, body []byte) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, c.srv.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = v.Header()
	resp, err := c.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func newRegistry(t *testing.T, tl *testfixtures.TL, fixture *testfixtures.Identity) *identity.Registry {
	t.Helper()
	signer, _, err := identity.NewPEMSigner(fixture.KeyPEM, fixture.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	receipt, token := testfixtures.StaticArtifacts(tl, fixture)
	id, err := identity.NewIdentity(testIdentity, fixture.AnsName, fixture.AgentID, signer,
		identity.NewStaticSource(identity.Artifacts{ReceiptBase64: receipt, StatusTokenBase64: token}))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := identity.NewRegistryFromIdentities(id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reg.Close)
	return reg
}

// e2e wires a fixture transparency log and identity into a Registry, the
// Service behind a gRPC server with authentication on, and a verifying callee.
type e2e struct {
	callee *callee
	wire   *wire
}

func newE2E(t *testing.T, vet vetting.Verifier) *e2e {
	t.Helper()
	tl := testfixtures.MustNewTL()
	fixture := testfixtures.MustNewIdentity(testAgentID, testAnsName)
	reg := newRegistry(t, tl, fixture)
	return &e2e{callee: newCallee(t, tl), wire: newWireFor(t, reg, vet, false)}
}

// evaluate runs req's exchange as the supervisor of sandboxID.
func (e *e2e) evaluate(t *testing.T, sandboxID string, req hooktest.Request) hooktest.Verdict {
	t.Helper()
	req.Token = e.wire.token(sandboxID)
	v, err := hooktest.Evaluate(t.Context(), e.wire.hooks, req)
	if err != nil {
		t.Fatalf("Evaluate() error = %v", err)
	}
	return v
}

const e2ePath = "/v1/do"

func TestEndToEndSigning(t *testing.T) {
	t.Parallel()
	env := newE2E(t, nil)
	c := env.callee
	body := []byte(`{"amount":42}`)
	tests := []struct {
		name           string
		method, path   string
		body           []byte
		sendPath       string
		sendBody       []byte
		wantCode       int
		wantReplayCode int
	}{
		{name: "signed request authenticates and its proof is single use", method: http.MethodPost, path: e2ePath, body: body,
			sendPath: e2ePath, sendBody: body, wantCode: http.StatusOK, wantReplayCode: http.StatusUnauthorized},
		{name: "bodyless GET authenticates", method: http.MethodGet, path: "/v1/items", sendPath: "/v1/items", wantCode: http.StatusOK},
		{name: "tampered body is rejected", method: http.MethodPost, path: e2ePath, body: body,
			sendPath: e2ePath, sendBody: []byte(`{"amount":4200}`), wantCode: http.StatusUnauthorized},
		{name: "redirected path is rejected", method: http.MethodPost, path: e2ePath, body: body,
			sendPath: "/v1/other", sendBody: body, wantCode: http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := env.evaluate(t, testSandbox, c.request(t, signPolicy(), tt.method, tt.path, tt.body))
			if v.Denied {
				t.Fatalf("verdict = denied %q, want signed", v.ReasonCode())
			}
			if got := v.Header().Values(pop.DPoPHeader); len(got) != 1 || got[0] == smuggledProof {
				t.Fatalf("forwarded DPoP = %v, want the service's proof alone", got)
			}

			code, got := c.send(t, v, tt.method, tt.sendPath, tt.sendBody)
			if code != tt.wantCode || (code == http.StatusOK && got != testAnsName) {
				t.Fatalf("callee = %d %q, want %d", code, got, tt.wantCode)
			}
			if tt.wantReplayCode != 0 {
				if code, _ := c.send(t, v, tt.method, tt.sendPath, tt.sendBody); code != tt.wantReplayCode {
					t.Fatalf("replayed proof = %d, want %d", code, tt.wantReplayCode)
				}
			}
		})
	}
}

func TestEndToEndPolicy(t *testing.T) {
	t.Parallel()
	body := []byte(`{"amount":42}`)
	unregistered := FindingDestinationPrefix + "unregistered"
	tests := []struct {
		name         string
		policy       map[string]any
		sandbox      string
		vet          *vetting.Verdict
		wantDenied   string
		wantFindings []string
		// wantCode is the callee's answer to the forwarded request. Zero for a
		// request OpenShell blocks.
		wantCode int
	}{
		{name: "strip mode leaves the request unauthenticated", policy: map[string]any{"mode": "strip"}, sandbox: testSandbox,
			wantFindings: []string{FindingIdentityStripped}, wantCode: http.StatusUnauthorized},
		{name: "supervisor for another sandbox is denied", policy: signPolicy(), sandbox: "sb-other",
			wantDenied: ReasonCallerSandboxMismatch},
		{name: "unregistered destination under require_registered is denied", policy: requirePolicy(), sandbox: testSandbox,
			vet: &vetting.Verdict{Status: vetting.StatusUnregistered}, wantDenied: vetting.ReasonUnregistered,
			wantFindings: []string{unregistered}},
		{name: "unregistered destination under observe is signed", sandbox: testSandbox,
			policy:       map[string]any{"identity": testIdentity, "destination_policy": "observe"},
			vet:          &vetting.Verdict{Status: vetting.StatusUnregistered},
			wantFindings: []string{unregistered, FindingIdentityAttached}, wantCode: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var vet vetting.Verifier
			if tt.vet != nil {
				vet = &fakeVerifier{verdict: *tt.vet}
			}
			env := newE2E(t, vet)
			c := env.callee

			v := env.evaluate(t, tt.sandbox, c.request(t, tt.policy, http.MethodPost, e2ePath, body))
			if v.Denied != (tt.wantDenied != "") || v.ReasonCode() != tt.wantDenied {
				t.Fatalf("verdict denied = %v with %q, want %q", v.Denied, v.ReasonCode(), tt.wantDenied)
			}
			if got := v.FindingTypes(); !slices.Equal(got, tt.wantFindings) {
				t.Fatalf("findings = %v, want %v, each once and in the order of the checks", got, tt.wantFindings)
			}
			if tt.wantCode == 0 {
				if v.Headers != nil {
					t.Fatalf("a denied request has a forwarded head: %v", v.Headers)
				}
				return
			}
			if v.Header().Get(pop.DPoPHeader) == smuggledProof {
				t.Fatal("the workload's own DPoP header was forwarded")
			}
			if code, got := c.send(t, v, http.MethodPost, e2ePath, body); code != tt.wantCode || (code == http.StatusOK && got != testAnsName) {
				t.Fatalf("callee = %d %q, want %d", code, got, tt.wantCode)
			}
		})
	}
}

// TestEndToEndExpiredTokenDenies runs the identity through the SDK's
// HeaderSupplier: once the status token has expired the supplier withholds it
// and the middleware fails closed.
func TestEndToEndExpiredTokenDenies(t *testing.T) {
	t.Parallel()
	tl := testfixtures.MustNewTL()
	fixture := testfixtures.MustNewIdentity(testAgentID, testAnsName)
	now := time.Now().Unix()
	expired := tl.StatusToken(fixture.AgentID, fixture.AnsName, scitt.StatusActive, now-3600, now-10, fixture.Fingerprint)
	client := scitt.NewMockClient().
		WithReceipt(fixture.AgentID, tl.Receipt(fixture.AgentID, fixture.AnsName)).
		WithStatusToken(fixture.AgentID, expired)
	supplier := scitt.NewHeaderSupplier(fixture.AgentID, client, scitt.NewRefreshableKeyStore(tl.KeyStore(), nil),
		scitt.WithSupplierClockSkew(time.Minute))
	src, err := identity.NewSupplierSource(t.Context(), supplier)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	signer, _, err := identity.NewPEMSigner(fixture.KeyPEM, fixture.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewIdentity(testIdentity, fixture.AnsName, fixture.AgentID, signer, src)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := identity.NewRegistryFromIdentities(id)
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	env := &e2e{callee: newCallee(t, tl), wire: newWireFor(t, reg, nil, false)}

	v := env.evaluate(t, testSandbox, env.callee.request(t, signPolicy(), http.MethodPost, e2ePath, nil))
	if !v.Denied || v.ReasonCode() != ReasonStatusTokenUnavailable {
		t.Fatalf("verdict denied = %v with %q, want %s", v.Denied, v.ReasonCode(), ReasonStatusTokenUnavailable)
	}
}
