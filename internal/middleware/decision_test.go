package middleware

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/agentnameservice/ans-sdk-go/pop"
	"github.com/agentnameservice/ans-sdk-go/verify/scitt"

	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/extauth"
	"github.com/agentnameservice/ans-openshell/internal/identity"
	"github.com/agentnameservice/ans-openshell/internal/vetting"
)

const (
	headMethod      = "POST"
	headHost        = "tools.example.com"
	headURL         = "https://tools.example.com/v1/do"
	placeholderPath = "/bot/openshell:resolve:env:KEY"
)

// postHead is the head of a PRE_CREDENTIALS POST from testSandbox under policy.
func postHead(t *testing.T, policy map[string]any) headInput {
	t.Helper()
	return headInput{
		phase:  preCredentials,
		reqCtx: &middlewarev1.RequestContext{RequestId: "req-1", SandboxId: testSandbox},
		config: structOf(t, policy),
		target: &middlewarev1.HttpRequestTarget{
			Scheme: "https", Host: headHost, Port: 443, Method: headMethod, Path: "/v1/do", Query: "x=1",
		},
	}
}

func requirePolicy() map[string]any {
	return map[string]any{"identity": testIdentity, "destination_policy": "require_registered"}
}

// wantHeadDenied fails unless decideHead returned no plan and a denial with
// code and a reason.
func wantHeadDenied(t *testing.T, plan signPlan, d *denial, code string) {
	t.Helper()
	if d == nil || d.code != code || d.reason == "" {
		t.Fatalf("denial = %+v, want %s with a reason", d, code)
	}
	if plan != (signPlan{}) {
		t.Fatalf("plan = %+v, want none on a denial", plan)
	}
}

func TestDecideHeadSign(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		query string
	}{
		{name: "ordinary request", query: "x=1"},
		{name: "no query"},
		{name: "query is not proof bound", query: "token=openshell:resolve:env:KEY"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			signer := &fakeSigner{}
			id := newIdentity(t, testIdentity, signer, fullArtifacts())
			s := NewService(lookup{testIdentity: id}, sandboxAuthorizer(testSandbox), nil, Config{}, nil)
			in := postHead(t, signPolicy())
			in.target.Query = tt.query
			out := &outcome{}

			plan, d := s.decideHead(t.Context(), in, out)
			if d != nil {
				t.Fatalf("decideHead() denial = %+v", d)
			}
			if want := (signPlan{id: id, method: headMethod, url: headURL}); plan != want {
				t.Fatalf("plan = %+v, want %+v", plan, want)
			}
			if len(out.findings) != 0 || len(out.metadata) != 0 || len(out.mutations) != 0 {
				t.Fatalf("outcome = %+v, want empty before the body is signed", out)
			}
			if len(signer.calls) != 0 {
				t.Fatalf("decideHead signed: %+v", signer.calls)
			}
		})
	}
}

func TestDecideHeadStrip(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		sandbox string
		path    string
	}{
		{name: "approved sandbox", sandbox: testSandbox, path: "/v1/do"},
		{name: "sandbox with no approved identity", sandbox: "unapproved", path: "/v1/do"},
		{name: "path placeholder is not signed over", sandbox: testSandbox, path: placeholderPath},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			signer := &fakeSigner{}
			ids := lookup{testIdentity: newIdentity(t, testIdentity, signer, fullArtifacts())}
			s := NewService(ids, sandboxAuthorizer(testSandbox), nil, Config{}, nil)
			in := postHead(t, map[string]any{"mode": "strip"})
			in.reqCtx.SandboxId = tt.sandbox
			in.target.Path = tt.path
			out := &outcome{}

			plan, d := s.decideHead(t.Context(), in, out)
			if d != nil || plan.signs() || plan != (signPlan{}) {
				t.Fatalf("decideHead() = %+v, %+v, want a plan that signs nothing", plan, d)
			}
			want := []string{pop.DPoPHeader, scitt.HeaderReceipt, scitt.HeaderStatusToken}
			if len(out.mutations) != len(want) {
				t.Fatalf("mutations = %v", out.mutations)
			}
			for i, m := range out.mutations {
				if m.GetRemove().GetName() != want[i] || m.GetWrite() != nil {
					t.Fatalf("mutation %d = %v, want remove %s", i, m, want[i])
				}
			}
			if len(out.findings) != 1 || out.findings[0].GetType() != FindingIdentityStripped || len(out.metadata) != 0 {
				t.Fatalf("findings = %v metadata = %v", out.findings, out.metadata)
			}
			if len(signer.calls) != 0 {
				t.Fatal("strip mode signed")
			}
		})
	}
}

func TestDecideHeadDenies(t *testing.T) {
	t.Parallel()
	supervisorOther := extauth.ContextWithCaller(t.Context(), extauth.Caller{Kind: extauth.CallerSupervisor, SandboxID: "sb-other"})
	tests := []struct {
		name     string
		ctx      context.Context
		vet      vetting.Verifier
		policy   map[string]any
		mutate   func(in *headInput)
		wantCode string
	}{
		{name: "pre-return phase", mutate: func(in *headInput) { in.phase = preReturn }, wantCode: ReasonUnsupportedPhase},
		{name: "unspecified phase", mutate: func(in *headInput) { in.phase = 0 }, wantCode: ReasonUnsupportedPhase},
		{name: "supervisor for another sandbox", ctx: supervisorOther, wantCode: ReasonCallerSandboxMismatch},
		{name: "absent config", mutate: func(in *headInput) { in.config = nil }, wantCode: ReasonPolicyInvalid},
		{name: "unknown policy key", policy: map[string]any{"identity": testIdentity, "extra": "x"}, wantCode: ReasonPolicyInvalid},
		{name: "destination policy without vetting", policy: map[string]any{"identity": testIdentity, "destination_policy": "observe"},
			wantCode: ReasonPolicyInvalid},
		{name: "absent target", mutate: func(in *headInput) { in.target = nil }, wantCode: ReasonTargetInvalid},
		{name: "empty method", mutate: func(in *headInput) { in.target.Method = "" }, wantCode: ReasonTargetInvalid},
		{name: "unsupported scheme", mutate: func(in *headInput) { in.target.Scheme = "ftp" }, wantCode: ReasonTargetInvalid},
		{name: "empty host", mutate: func(in *headInput) { in.target.Host = "" }, wantCode: ReasonTargetInvalid},
		{name: "unregistered destination under require", vet: &fakeVerifier{verdict: vetting.Verdict{Status: vetting.StatusUnregistered}},
			policy: requirePolicy(), wantCode: vetting.ReasonUnregistered},
		{name: "revoked destination under require", vet: &fakeVerifier{verdict: vetting.Verdict{Status: vetting.StatusRevoked}},
			policy: map[string]any{"mode": "strip", "destination_policy": "require_registered"}, wantCode: vetting.ReasonRevoked},
		{name: "unknown destination under require", vet: &fakeVerifier{verdict: vetting.Verdict{Status: vetting.StatusUnknown}},
			policy: requirePolicy(), wantCode: vetting.ReasonUnverified},
		{name: "unknown identity", policy: map[string]any{"identity": "ghost"}, wantCode: ReasonIdentityUnknown},
		{name: "unapproved sandbox", mutate: func(in *headInput) { in.reqCtx.SandboxId = "unapproved" }, wantCode: ReasonIdentityUnauthorized},
		{name: "absent request context", mutate: func(in *headInput) { in.reqCtx = nil }, wantCode: ReasonIdentityUnauthorized},
		{name: "path placeholder", mutate: func(in *headInput) { in.target.Path = placeholderPath }, wantCode: ReasonRequestRewriteUnsupported},
		{name: "encoded path placeholder", mutate: func(in *headInput) { in.target.Path = "/bot/%6fpenshell%3aresolve%3aenv%3aKEY" },
			wantCode: ReasonRequestRewriteUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := tt.ctx
			if ctx == nil {
				ctx = t.Context()
			}
			policy := tt.policy
			if policy == nil {
				policy = signPolicy()
			}
			signer := &fakeSigner{}
			ids := lookup{testIdentity: newIdentity(t, testIdentity, signer, fullArtifacts())}
			s := NewService(ids, sandboxAuthorizer(testSandbox), tt.vet, Config{}, nil)
			in := postHead(t, policy)
			if tt.mutate != nil {
				tt.mutate(&in)
			}
			out := &outcome{}

			plan, d := s.decideHead(ctx, in, out)
			wantHeadDenied(t, plan, d, tt.wantCode)
			if len(out.mutations) != 0 {
				t.Fatalf("denial carries mutations: %v", out.mutations)
			}
			wantRecorded := 0
			if tt.vet != nil {
				wantRecorded = 1
			}
			if len(out.findings) != wantRecorded || len(out.metadata) != wantRecorded {
				t.Fatalf("findings = %v metadata = %v, want %d of each: only a vetted destination is recorded on a denial",
					out.findings, out.metadata, wantRecorded)
			}
			if len(signer.calls) != 0 {
				t.Fatalf("denied head signed: %+v", signer.calls)
			}
		})
	}
}

// TestDecideHeadOrder gives each request two faults and expects the earlier
// check to answer.
func TestDecideHeadOrder(t *testing.T) {
	t.Parallel()
	supervisorOther := extauth.ContextWithCaller(t.Context(), extauth.Caller{Kind: extauth.CallerSupervisor, SandboxID: "sb-other"})
	tests := []struct {
		name        string
		ctx         context.Context
		policy      map[string]any
		mutate      func(in *headInput)
		wantCode    string
		wantLookups int
	}{
		{name: "phase before caller", ctx: supervisorOther, mutate: func(in *headInput) { in.phase = preReturn },
			wantCode: ReasonUnsupportedPhase},
		{name: "caller before policy", ctx: supervisorOther, mutate: func(in *headInput) { in.config = nil },
			wantCode: ReasonCallerSandboxMismatch},
		{name: "policy before target", mutate: func(in *headInput) { in.config, in.target = nil, nil }, wantCode: ReasonPolicyInvalid},
		{name: "target before destination", policy: requirePolicy(), mutate: func(in *headInput) { in.target.Host = "" },
			wantCode: ReasonTargetInvalid},
		{name: "destination before identity", policy: map[string]any{"identity": "ghost", "destination_policy": "require_registered"},
			wantCode: vetting.ReasonUnregistered, wantLookups: 1},
		{name: "identity before authorization", policy: map[string]any{"identity": "ghost"},
			mutate: func(in *headInput) { in.reqCtx.SandboxId = "unapproved" }, wantCode: ReasonIdentityUnknown},
		{name: "authorization before path placeholder",
			mutate:   func(in *headInput) { in.reqCtx.SandboxId, in.target.Path = "unapproved", placeholderPath },
			wantCode: ReasonIdentityUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := tt.ctx
			if ctx == nil {
				ctx = t.Context()
			}
			policy := tt.policy
			if policy == nil {
				policy = signPolicy()
			}
			vet := &fakeVerifier{verdict: vetting.Verdict{Status: vetting.StatusUnregistered}}
			ids := lookup{testIdentity: newIdentity(t, testIdentity, &fakeSigner{}, fullArtifacts())}
			s := NewService(ids, sandboxAuthorizer(testSandbox), vet, Config{}, nil)
			in := postHead(t, policy)
			if tt.mutate != nil {
				tt.mutate(&in)
			}

			plan, d := s.decideHead(ctx, in, &outcome{})
			wantHeadDenied(t, plan, d, tt.wantCode)
			if len(vet.hosts) != tt.wantLookups {
				t.Fatalf("destination lookups = %v, want %d", vet.hosts, tt.wantLookups)
			}
		})
	}
}

func TestDecideHeadCallerBinding(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		caller   *extauth.Caller
		require  bool
		wantCode string
	}{
		{name: "unauthenticated in insecure mode"},
		{name: "unauthenticated when authentication is required", require: true, wantCode: ReasonCallerUnauthenticated},
		{name: "supervisor for this sandbox", caller: &extauth.Caller{Kind: extauth.CallerSupervisor, SandboxID: testSandbox}, require: true},
		{name: "supervisor for another sandbox", caller: &extauth.Caller{Kind: extauth.CallerSupervisor, SandboxID: "sb-other"},
			wantCode: ReasonCallerSandboxMismatch},
		{name: "gateway", caller: &extauth.Caller{Kind: extauth.CallerGateway}, wantCode: ReasonCallerNotSupervisor},
		{name: "unknown kind", caller: &extauth.Caller{Kind: "operator", SandboxID: testSandbox}, wantCode: ReasonCallerNotSupervisor},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			if tt.caller != nil {
				ctx = extauth.ContextWithCaller(ctx, *tt.caller)
			}
			id := newIdentity(t, testIdentity, &fakeSigner{}, fullArtifacts())
			s := NewService(lookup{testIdentity: id}, sandboxAuthorizer(testSandbox), nil, Config{RequireAuthenticatedCaller: tt.require}, nil)

			plan, d := s.decideHead(ctx, postHead(t, signPolicy()), &outcome{})
			if tt.wantCode != "" {
				wantHeadDenied(t, plan, d, tt.wantCode)
				return
			}
			if d != nil || plan.id != id {
				t.Fatalf("decideHead() = %+v, %+v, want a plan for %s", plan, d, testIdentity)
			}
		})
	}
}

func TestDecideHeadIdentityAuthorization(t *testing.T) {
	t.Parallel()
	const otherIdentity = "other-agent"
	tests := []struct {
		name     string
		sandbox  string
		identity string
		bindings map[string]string
		wantCode string
	}{
		{name: "approved", sandbox: testSandbox, identity: testIdentity,
			bindings: map[string]string{testSandbox: testIdentity}},
		{name: "known but unapproved identity", sandbox: testSandbox, identity: otherIdentity,
			bindings: map[string]string{testSandbox: testIdentity}, wantCode: ReasonIdentityUnauthorized},
		{name: "unapproved sandbox", sandbox: "unapproved", identity: testIdentity,
			bindings: map[string]string{testSandbox: testIdentity}, wantCode: ReasonIdentityUnauthorized},
		{name: "no approvals", sandbox: testSandbox, identity: testIdentity, wantCode: ReasonIdentityUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			signer := &fakeSigner{}
			ids := lookup{
				testIdentity:  newIdentity(t, testIdentity, signer, fullArtifacts()),
				otherIdentity: newIdentity(t, otherIdentity, signer, fullArtifacts()),
			}
			authz, err := NewSandboxIdentities(tt.bindings, ids)
			if err != nil {
				t.Fatal(err)
			}
			s := NewService(ids, authz, nil, Config{RequireAuthenticatedCaller: true}, nil)
			in := postHead(t, map[string]any{"identity": tt.identity})
			in.reqCtx.SandboxId = tt.sandbox
			in.reqCtx.Sandbox = testSandbox
			in.reqCtx.Workspace = testSandbox
			validated, err := s.ValidateConfig(t.Context(), &middlewarev1.ValidateConfigRequest{Config: in.config})
			if err != nil || !validated.GetValid() {
				t.Fatalf("ValidateConfig() = %v, %v", validated, err)
			}
			ctx := extauth.ContextWithCaller(t.Context(), extauth.Caller{Kind: extauth.CallerSupervisor, SandboxID: tt.sandbox})

			plan, d := s.decideHead(ctx, in, &outcome{})
			if len(signer.calls) != 0 {
				t.Fatalf("decideHead signed: %+v", signer.calls)
			}
			if tt.wantCode != "" {
				wantHeadDenied(t, plan, d, tt.wantCode)
				return
			}
			if d != nil || plan.id != ids[tt.identity] {
				t.Fatalf("decideHead() = %+v, %+v, want a plan for %s", plan, d, tt.identity)
			}
		})
	}
}

func TestDecideHeadDestinationVetting(t *testing.T) {
	t.Parallel()
	budget := 75 * time.Millisecond
	tests := []struct {
		name       string
		status     vetting.Status
		policy     string
		wantWait   time.Duration
		wantDeny   bool
		confidence string
		severity   string
	}{
		{name: "registered under require", status: vetting.StatusRegistered, policy: "require_registered", wantWait: budget,
			confidence: confidenceHigh, severity: severityInfo},
		{name: "exempt under require", status: vetting.StatusExempt, policy: "require_registered", wantWait: budget,
			confidence: confidenceHigh, severity: severityInfo},
		{name: "unregistered under observe", status: vetting.StatusUnregistered, policy: "observe", wantWait: 0,
			confidence: confidenceHigh, severity: severityMedium},
		{name: "untrusted tl under observe", status: vetting.StatusUntrustedTL, policy: "observe", wantWait: 0,
			confidence: confidenceHigh, severity: severityMedium},
		{name: "below threshold under observe", status: vetting.StatusBelowThreshold, policy: "observe", wantWait: 0,
			confidence: confidenceHigh, severity: severityMedium},
		{name: "error under observe", status: vetting.StatusError, policy: "observe", wantWait: 0,
			confidence: confidenceLow, severity: severityLow},
		{name: "unknown under observe", status: vetting.StatusUnknown, policy: "observe", wantWait: 0,
			confidence: confidenceLow, severity: severityLow},
		{name: "unregistered under require", status: vetting.StatusUnregistered, policy: "require_registered", wantWait: budget,
			wantDeny: true, confidence: confidenceHigh, severity: severityMedium},
		{name: "unmapped status", status: vetting.Status(99), policy: "observe", wantWait: 0,
			confidence: confidenceHigh, severity: severityMedium},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			vet := &fakeVerifier{verdict: vetting.Verdict{Status: tt.status, Detail: "test"}}
			id := newIdentity(t, testIdentity, &fakeSigner{}, fullArtifacts())
			s := NewService(lookup{testIdentity: id}, sandboxAuthorizer(testSandbox), vet, Config{VettingBudget: budget}, nil)
			out := &outcome{}

			plan, d := s.decideHead(t.Context(), postHead(t, map[string]any{"identity": testIdentity, "destination_policy": tt.policy}), out)
			if len(vet.hosts) != 1 || vet.hosts[0] != headHost || vet.waits[0] != tt.wantWait {
				t.Fatalf("lookup args = %v %v, want host %s wait %v", vet.hosts, vet.waits, headHost, tt.wantWait)
			}
			wantType := FindingDestinationPrefix + tt.status.String()
			if len(out.findings) != 1 || out.findings[0].GetType() != wantType ||
				out.findings[0].GetConfidence() != tt.confidence || out.findings[0].GetSeverity() != tt.severity {
				t.Fatalf("findings = %v, want one %s %s/%s", out.findings, wantType, tt.confidence, tt.severity)
			}
			if len(out.metadata) != 1 || out.metadata[MetadataDestinationStatus] != tt.status.String() {
				t.Fatalf("metadata = %v", out.metadata)
			}
			if tt.wantDeny {
				wantHeadDenied(t, plan, d, vetting.ReasonUnregistered)
				return
			}
			if d != nil || plan.id != id {
				t.Fatalf("decideHead() = %+v, %+v, want a plan for %s", plan, d, testIdentity)
			}
			if d = s.signBody(t.Context(), plan, nil, out); d != nil {
				t.Fatalf("signBody() denial = %+v", d)
			}
			if len(out.findings) != 2 || out.findings[0].GetType() != wantType || out.findings[1].GetType() != FindingIdentityAttached {
				t.Fatalf("findings = %v, want the destination finding then the identity finding", out.findings)
			}
			if len(out.metadata) != 4 || out.metadata[MetadataIdentity] != testIdentity {
				t.Fatalf("metadata = %v, want the destination status and three identity entries", out.metadata)
			}
		})
	}
}

func TestDecideBody(t *testing.T) {
	t.Parallel()
	const (
		duplex    = middlewarev1.HttpBodyMode_HTTP_BODY_MODE_DUPLEX
		encoded   = middlewarev1.HttpBodyUnavailableReason_HTTP_BODY_UNAVAILABLE_REASON_ENCODED
		overLimit = middlewarev1.HttpBodyUnavailableReason_HTTP_BODY_UNAVAILABLE_REASON_OVER_LIMIT
		openEnded = middlewarev1.HttpBodyUnavailableReason_HTTP_BODY_UNAVAILABLE_REASON_OPEN_ENDED
		hostLimit = 1 << 20
	)
	both := []middlewarev1.HttpBodyMode{wholeBody, duplex}
	withheld := func(mode middlewarev1.HttpBodyMode, reason middlewarev1.HttpBodyUnavailableReason) *middlewarev1.HttpBodyModeUnavailable {
		return &middlewarev1.HttpBodyModeUnavailable{Mode: mode, Reason: reason}
	}
	limits := func(whole uint64) *middlewarev1.HttpBodyLimits {
		return &middlewarev1.HttpBodyLimits{MaxWholeBodyBytes: whole, MaxChunkBytes: 64 << 10}
	}
	length := func(n uint64) *uint64 { return &n }
	tests := []struct {
		name string
		// serviceLimit is the service's max_payload_bytes. Zero selects the
		// 4 MiB default.
		serviceLimit uint64
		offer        bodyOffer
		wantMax      uint64
		wantCode     string
		wantReason   string
	}{
		{name: "body within both limits", offer: bodyOffer{permitted: both, limits: limits(hostLimit), declared: length(512)},
			wantMax: hostLimit},
		{name: "request without a body", offer: bodyOffer{permitted: both, limits: limits(hostLimit), declared: length(0)},
			wantMax: hostLimit},
		{name: "body of unknown length", offer: bodyOffer{permitted: both, limits: limits(hostLimit)}, wantMax: hostLimit},
		{name: "whole body offered alone", offer: bodyOffer{permitted: []middlewarev1.HttpBodyMode{wholeBody}, limits: limits(hostLimit)},
			wantMax: hostLimit},
		{name: "service limit below the host's", serviceLimit: 1024, offer: bodyOffer{permitted: both, limits: limits(hostLimit)},
			wantMax: 1024},
		{name: "host limit below the service's", serviceLimit: 8 << 20, offer: bodyOffer{permitted: both, limits: limits(hostLimit)},
			wantMax: hostLimit},
		{name: "host limit above the service default", offer: bodyOffer{permitted: both, limits: limits(64 << 20)},
			wantMax: DefaultMaxPayloadBytes},
		{name: "declared length at the limit", serviceLimit: 1024,
			offer: bodyOffer{permitted: both, limits: limits(hostLimit), declared: length(1024)}, wantMax: 1024},

		{name: "declared length one byte over the service limit", serviceLimit: 1024,
			offer:    bodyOffer{permitted: both, limits: limits(hostLimit), declared: length(1025)},
			wantCode: ReasonBodyOverLimit,
			wantReason: "declared request body is over the limit: withheld [], declared length 1025, " +
				"OpenShell whole body limit 1048576, service limit 1024"},
		{name: "declared length between the two limits", serviceLimit: 1024,
			offer:    bodyOffer{permitted: both, limits: limits(hostLimit), declared: length(hostLimit)},
			wantCode: ReasonBodyOverLimit,
			wantReason: "declared request body is over the limit: withheld [], declared length 1048576, " +
				"OpenShell whole body limit 1048576, service limit 1024"},
		{name: "host withholds a body over its limit", serviceLimit: 8 << 20,
			offer: bodyOffer{permitted: []middlewarev1.HttpBodyMode{duplex}, unavailable: []*middlewarev1.HttpBodyModeUnavailable{
				withheld(wholeBody, overLimit)}, limits: limits(0), declared: length(hostLimit + 1)},
			wantCode: ReasonBodyOverLimit,
			wantReason: "no whole request body to sign: withheld [whole_body=over_limit], declared length 1048577, " +
				"OpenShell whole body limit 0, service limit 8388608"},
		{name: "host withholds an encoded body",
			offer: bodyOffer{unavailable: []*middlewarev1.HttpBodyModeUnavailable{withheld(wholeBody, encoded), withheld(duplex, encoded)},
				limits: limits(0), declared: length(512)},
			wantCode: ReasonBodyEncoded,
			wantReason: "no whole request body to sign: withheld [whole_body=encoded duplex=encoded], declared length 512, " +
				"OpenShell whole body limit 0, service limit 4194304"},
		{name: "the whole body's reason answers, whatever DUPLEX is withheld for",
			offer: bodyOffer{unavailable: []*middlewarev1.HttpBodyModeUnavailable{withheld(duplex, encoded), withheld(wholeBody, overLimit)},
				limits: limits(0)},
			wantCode: ReasonBodyOverLimit,
			wantReason: "no whole request body to sign: withheld [duplex=encoded whole_body=over_limit], declared length unknown, " +
				"OpenShell whole body limit 0, service limit 4194304"},
		{name: "host withholds the whole body for another reason",
			offer: bodyOffer{permitted: []middlewarev1.HttpBodyMode{duplex},
				unavailable: []*middlewarev1.HttpBodyModeUnavailable{withheld(wholeBody, openEnded)}, limits: limits(0)},
			wantCode: ReasonBodyUnavailable,
			wantReason: "no whole request body to sign: withheld [whole_body=open_ended], declared length unknown, " +
				"OpenShell whole body limit 0, service limit 4194304"},
		{name: "only DUPLEX is withheld and the whole body is not offered",
			offer:    bodyOffer{unavailable: []*middlewarev1.HttpBodyModeUnavailable{withheld(duplex, encoded)}, limits: limits(0)},
			wantCode: ReasonBodyUnavailable,
			wantReason: "no whole request body to sign: withheld [duplex=encoded], declared length unknown, " +
				"OpenShell whole body limit 0, service limit 4194304"},
		{name: "registration without a body limit offers no mode", offer: bodyOffer{limits: limits(0), declared: length(512)},
			wantCode: ReasonBodyUnavailable,
			wantReason: "no whole request body to sign: withheld [], declared length 512, " +
				"OpenShell whole body limit 0, service limit 4194304"},
		{name: "whole body offered with a zero limit", offer: bodyOffer{permitted: both, limits: limits(0), declared: length(0)},
			wantCode: ReasonBodyUnavailable,
			wantReason: "no whole request body to sign: withheld [], declared length 0, " +
				"OpenShell whole body limit 0, service limit 4194304"},
		{name: "whole body offered without limits", offer: bodyOffer{permitted: both},
			wantCode: ReasonBodyUnavailable,
			wantReason: "no whole request body to sign: withheld [], declared length unknown, " +
				"OpenShell whole body limit 0, service limit 4194304"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := NewService(lookup{}, sandboxAuthorizer(testSandbox), nil, Config{MaxPayloadBytes: tt.serviceLimit}, nil)

			maxBody, d := s.decideBody(tt.offer)
			if tt.wantCode == "" {
				if d != nil || maxBody != tt.wantMax {
					t.Fatalf("decideBody() = %d, %+v, want %d and no denial", maxBody, d, tt.wantMax)
				}
				return
			}
			if d == nil || d.code != tt.wantCode || d.reason != tt.wantReason || maxBody != 0 {
				t.Fatalf("decideBody() = %d, %+v, want no body and %s with reason %q", maxBody, d, tt.wantCode, tt.wantReason)
			}
		})
	}
}

func TestSignBody(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		body       []byte
		wantDigest [sha256.Size]byte
	}{
		{name: "json body", body: []byte(`{"amount":1}`), wantDigest: sha256.Sum256([]byte(`{"amount":1}`))},
		{name: "absent body binds the empty digest", wantDigest: sha256.Sum256(nil)},
		{name: "empty body binds the empty digest", body: []byte{}, wantDigest: sha256.Sum256(nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			signer := &fakeSigner{}
			id := newIdentity(t, testIdentity, signer, fullArtifacts())
			s := NewService(lookup{testIdentity: id}, sandboxAuthorizer(testSandbox), nil, Config{}, nil)
			out := &outcome{}

			if d := s.signBody(t.Context(), signPlan{id: id, method: headMethod, url: headURL}, tt.body, out); d != nil {
				t.Fatalf("signBody() denial = %+v", d)
			}
			wantWrites := map[string]string{pop.DPoPHeader: "proof-1", scitt.HeaderReceipt: receiptB64, scitt.HeaderStatusToken: tokenB64}
			if len(out.mutations) != len(wantWrites) {
				t.Fatalf("mutations = %v", out.mutations)
			}
			for i, name := range []string{pop.DPoPHeader, scitt.HeaderReceipt, scitt.HeaderStatusToken} {
				w := out.mutations[i].GetWrite()
				if w.GetName() != name || w.GetValue() != wantWrites[name] ||
					w.GetOnExisting() != middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_OVERWRITE {
					t.Fatalf("mutation %d = %v, want OVERWRITE %s", i, out.mutations[i], name)
				}
			}
			if len(out.findings) != 1 || out.findings[0].GetType() != FindingIdentityAttached || out.findings[0].GetCount() != 1 ||
				out.findings[0].GetConfidence() != confidenceHigh || out.findings[0].GetSeverity() != severityInfo {
				t.Fatalf("findings = %v", out.findings)
			}
			wantMeta := map[string]string{MetadataIdentity: testIdentity, MetadataAnsName: testAnsName, MetadataAgentID: testAgentID}
			if len(out.metadata) != len(wantMeta) {
				t.Fatalf("metadata = %v", out.metadata)
			}
			for k, v := range wantMeta {
				if out.metadata[k] != v {
					t.Errorf("metadata[%s] = %q, want %q", k, out.metadata[k], v)
				}
			}
			want := signCall{method: headMethod, url: headURL, digest: tt.wantDigest}
			if len(signer.calls) != 1 || signer.calls[0] != want {
				t.Fatalf("signer calls = %+v, want %+v", signer.calls, want)
			}
		})
	}
}

func TestSignBodyDenies(t *testing.T) {
	t.Parallel()
	noToken := identity.Artifacts{ReceiptBase64: receiptB64}
	tests := []struct {
		name      string
		arts      *identity.Artifacts
		signErr   error
		body      string
		wantCode  string
		wantCalls int
	}{
		{name: "raw body placeholder", body: `{"token":"openshell:resolve:env:KEY"}`, wantCode: ReasonRequestRewriteUnsupported},
		{name: "form encoded placeholder", body: "token=openshell%3aresolve%3aenv%3aKEY", wantCode: ReasonRequestRewriteUnsupported},
		{name: "provider placeholder", body: "OPENSHELL-RESOLVE-ENV-KEY", wantCode: ReasonRequestRewriteUnsupported},
		{name: "placeholder before artifacts", arts: &noToken, body: "OPENSHELL-RESOLVE-ENV-KEY", wantCode: ReasonRequestRewriteUnsupported},
		{name: "status token unavailable", arts: &noToken, body: "body", wantCode: ReasonStatusTokenUnavailable},
		{name: "receipt unavailable", arts: &identity.Artifacts{StatusTokenBase64: tokenB64}, body: "body", wantCode: ReasonReceiptUnavailable},
		{name: "no artifacts reports the status token", arts: &identity.Artifacts{}, body: "body", wantCode: ReasonStatusTokenUnavailable},
		{name: "signer failure", signErr: errors.New("hsm offline"), body: "body", wantCode: ReasonSignFailed, wantCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			arts := fullArtifacts()
			if tt.arts != nil {
				arts = *tt.arts
			}
			signer := &fakeSigner{err: tt.signErr}
			id := newIdentity(t, testIdentity, signer, arts)
			s := NewService(lookup{testIdentity: id}, sandboxAuthorizer(testSandbox), nil, Config{}, nil)
			out := &outcome{}

			d := s.signBody(t.Context(), signPlan{id: id, method: headMethod, url: headURL}, []byte(tt.body), out)
			if d == nil || d.code != tt.wantCode || d.reason == "" {
				t.Fatalf("denial = %+v, want %s with a reason", d, tt.wantCode)
			}
			if len(out.mutations) != 0 || len(out.findings) != 0 || len(out.metadata) != 0 {
				t.Fatalf("denied body changed the outcome: %+v", out)
			}
			if len(signer.calls) != tt.wantCalls {
				t.Fatalf("signer calls = %+v, want %d", signer.calls, tt.wantCalls)
			}
		})
	}
}
