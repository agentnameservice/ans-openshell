package middleware

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentnameservice/ans-sdk-go/pop"
	"github.com/agentnameservice/ans-sdk-go/verify/scitt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/extauth"
	"github.com/agentnameservice/ans-openshell/internal/hooktest"
	"github.com/agentnameservice/ans-openshell/internal/identity"
	"github.com/agentnameservice/ans-openshell/internal/vetting"
)

const (
	// testLimit is the max_payload_bytes OpenShell applies to the registration.
	testLimit uint64 = 1 << 20
	// smuggledProof is the DPoP value the workload set itself.
	smuggledProof = "smuggled-by-workload"
	// firstProof is the proof fakeSigner returns for its first call.
	firstProof = "proof-1"

	endNormal     = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_NORMAL
	endSkipped    = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_STAGE_SKIPPED
	endDenial     = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_MIDDLEWARE_DENIAL
	endFailure    = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_MIDDLEWARE_FAILURE
	endProtocol   = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_PROTOCOL_ERROR
	endCancelled  = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_CANCELLATION
	endDisconnect = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_DOWNSTREAM_DISCONNECT
	endReload     = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_POLICY_RELOAD
	endUpstream   = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_UPSTREAM_FAILURE
)

// hookRequest is a POST from testSandbox under policy, as OpenShell describes
// it to a stage.
func hookRequest(t *testing.T, policy map[string]any, body []byte) hooktest.Request {
	t.Helper()
	return hooktest.Request{
		Context: &middlewarev1.RequestContext{RequestId: "req-1", SandboxId: testSandbox},
		Config:  structOf(t, policy),
		Target: &middlewarev1.HttpRequestTarget{
			Scheme: "https", Host: headHost, Port: 443, Method: headMethod, Path: "/v1/do", Query: "x=1",
		},
		Headers: []*middlewarev1.HttpHeader{{Name: "dpop", Value: smuggledProof}},
		Body:    body,
		Limit:   testLimit,
	}
}

func beginEvent() *middlewarev1.HttpRequestHookEvent {
	return &middlewarev1.HttpRequestHookEvent{Event: &middlewarev1.HttpRequestHookEvent_Begin{Begin: &middlewarev1.HttpBegin{}}}
}

func wholeBodyEvent(data []byte) *middlewarev1.HttpRequestHookEvent {
	return &middlewarev1.HttpRequestHookEvent{Event: &middlewarev1.HttpRequestHookEvent_WholeBody{
		WholeBody: &middlewarev1.HttpWholeBody{Data: data},
	}}
}

func chunkEvent() *middlewarev1.HttpRequestHookEvent {
	return &middlewarev1.HttpRequestHookEvent{Event: &middlewarev1.HttpRequestHookEvent_InputChunk{
		InputChunk: &middlewarev1.HttpInputChunk{},
	}}
}

func sessionEnd(reason middlewarev1.MiddlewareSessionEndReason) *middlewarev1.HttpRequestHookEvent {
	return &middlewarev1.HttpRequestHookEvent{Event: &middlewarev1.HttpRequestHookEvent_SessionEnd{
		SessionEnd: &middlewarev1.MiddlewareSessionEnd{Reason: reason},
	}}
}

// recvStep is one Recv of a scripted stream: an event or an error, delivered
// after the clock has moved on by late.
type recvStep struct {
	ev   *middlewarev1.HttpRequestHookEvent
	err  error
	late time.Duration
}

func deliver(events ...*middlewarev1.HttpRequestHookEvent) []recvStep {
	steps := make([]recvStep, 0, len(events))
	for _, ev := range events {
		steps = append(steps, recvStep{ev: ev})
	}
	return steps
}

// bodyEvents is what OpenShell sends after an inspect result: the head, the
// whole body and the end of the session.
func bodyEvents(body []byte, end middlewarev1.MiddlewareSessionEndReason) []recvStep {
	return deliver(beginEvent(), wholeBodyEvent(body), sessionEnd(end))
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// scriptedStream plays OpenShell's half of a request hook stream from a
// script and records what the service sends. Past the script's end it reports
// the end of the stream.
type scriptedStream struct {
	grpc.ServerStream
	ctx      context.Context
	clock    *testClock
	script   []recvStep
	sendErrs map[int]error
	sends    int
	sent     []*middlewarev1.HttpRequestHookResult
}

func (s *scriptedStream) Context() context.Context { return s.ctx }

func (s *scriptedStream) Recv() (*middlewarev1.HttpRequestHookEvent, error) {
	if len(s.script) == 0 {
		return nil, io.EOF
	}
	step := s.script[0]
	s.script = s.script[1:]
	s.clock.Advance(step.late)
	return step.ev, step.err
}

func (s *scriptedStream) Send(res *middlewarev1.HttpRequestHookResult) error {
	s.sends++
	if err := s.sendErrs[s.sends-1]; err != nil {
		return err
	}
	s.sent = append(s.sent, res)
	return nil
}

// hookHarness runs the request hook over scripted streams against a service
// with one identity, a settable clock and a captured log.
type hookHarness struct {
	signer *fakeSigner
	clock  *testClock
	logs   *bytes.Buffer
	svc    *Service
}

func newHookHarness(t *testing.T, vet vetting.Verifier, cfg Config, arts identity.Artifacts) *hookHarness {
	t.Helper()
	h := &hookHarness{signer: &fakeSigner{}, clock: &testClock{now: time.Unix(1_800_000_000, 0)}, logs: &bytes.Buffer{}}
	ids := lookup{testIdentity: newIdentity(t, testIdentity, h.signer, arts)}
	logger := slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h.svc = NewService(ids, sandboxAuthorizer(testSandbox), vet, cfg, logger, WithClock(h.clock.Now))
	return h
}

// run plays script and returns the stream and the handler's error.
func (h *hookHarness) run(ctx context.Context, script []recvStep, sendErrs map[int]error) (*scriptedStream, error) {
	stream := &scriptedStream{ctx: ctx, clock: h.clock, script: script, sendErrs: sendErrs}
	return stream, h.svc.EvaluateHttpRequestHook(stream)
}

// decodeLog decodes a JSON log, one record per line.
func decodeLog(t *testing.T, logs string) []map[string]any {
	t.Helper()
	records := make([]map[string]any, 0, strings.Count(logs, "\n"))
	for line := range strings.Lines(logs) {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		records = append(records, rec)
	}
	return records
}

func (h *hookHarness) records(t *testing.T) []map[string]any {
	t.Helper()
	return decodeLog(t, h.logs.String())
}

// wantLog is one expected log line: its level, message and step, and the
// further attributes it must carry with these values.
type wantLog struct {
	level, msg, step string
	attrs            map[string]any
}

// assertLogs compares the captured log with want, line for line. Every line
// must also carry the fields that place it: the request, the sandbox, the
// target and how long the exchange has run.
func (h *hookHarness) assertLogs(t *testing.T, want []wantLog) {
	t.Helper()
	got := h.records(t)
	if len(got) != len(want) {
		t.Fatalf("logged %d lines, want %d:\n%s", len(got), len(want), h.logs.String())
	}
	for i, w := range want {
		rec := got[i]
		if rec["level"] != w.level || rec["msg"] != w.msg || rec["step"] != w.step {
			t.Errorf("log line %d = %v %q step %v, want %s %q step %s", i, rec["level"], rec["msg"], rec["step"], w.level, w.msg, w.step)
		}
		for _, key := range []string{"request_id", "sandbox_id", "method", "host", "duration_ms"} {
			if _, ok := rec[key]; !ok {
				t.Errorf("log line %d %q lacks %s: %v", i, w.msg, key, rec)
			}
		}
		for key, value := range w.attrs {
			if rec[key] != value {
				t.Errorf("log line %d %q has %s = %v, want %v", i, w.msg, key, rec[key], value)
			}
		}
	}
}

func identityFinding() *middlewarev1.Finding {
	return &middlewarev1.Finding{Type: FindingIdentityAttached, Label: "ANS identity attached", Count: 1, Confidence: "high", Severity: "info"}
}

func strippedFinding() *middlewarev1.Finding {
	return &middlewarev1.Finding{Type: FindingIdentityStripped, Label: "ANS identity headers stripped", Count: 1, Confidence: "high", Severity: "info"}
}

func destinationFinding(statusLabel, severity string) *middlewarev1.Finding {
	return &middlewarev1.Finding{
		Type: FindingDestinationPrefix + statusLabel, Label: "ANS destination " + statusLabel, Count: 1, Confidence: "high", Severity: severity,
	}
}

func identityMetadata() map[string]string {
	return map[string]string{MetadataIdentity: testIdentity, MetadataAnsName: testAnsName, MetadataAgentID: testAgentID}
}

func destinationMetadata(statusLabel string) map[string]string {
	return map[string]string{MetadataDestinationStatus: statusLabel}
}

func identityRemovals() []*middlewarev1.HeaderMutation {
	names := []string{pop.DPoPHeader, scitt.HeaderReceipt, scitt.HeaderStatusToken}
	removals := make([]*middlewarev1.HeaderMutation, 0, len(names))
	for _, name := range names {
		removals = append(removals, &middlewarev1.HeaderMutation{
			Operation: &middlewarev1.HeaderMutation_Remove{Remove: &middlewarev1.RemoveHeader{Name: name}},
		})
	}
	return removals
}

func wantInspect(maxBody uint64, d *middlewarev1.MiddlewareDiagnostics) *middlewarev1.HttpRequestHookResult {
	return &middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_PreflightResult{
		PreflightResult: &middlewarev1.HttpPreflightResult{
			Decision: &middlewarev1.HttpPreflightResult_Inspect{Inspect: &middlewarev1.HttpInspect{
				Mode: &middlewarev1.HttpInspect_WholeBody{WholeBody: &middlewarev1.HttpWholeBodyMode{MaxBodyBytes: maxBody}},
			}},
			Diagnostics: d,
		},
	}}
}

func wantContinue(d *middlewarev1.MiddlewareDiagnostics) *middlewarev1.HttpRequestHookResult {
	return &middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_PreflightResult{
		PreflightResult: &middlewarev1.HttpPreflightResult{
			Decision:        &middlewarev1.HttpPreflightResult_ContinueWithoutBody{ContinueWithoutBody: &middlewarev1.HttpContinue{}},
			HeaderMutations: identityRemovals(),
			Diagnostics:     d,
		},
	}}
}

// wantSigned is the result for the first request a harness signs: the body
// unchanged, the three identity headers overwritten and the same names removed
// from the trailers.
func wantSigned() *middlewarev1.HttpRequestHookResult {
	writes := make([]*middlewarev1.HeaderMutation, 0, 3)
	for _, w := range [][2]string{{pop.DPoPHeader, firstProof}, {scitt.HeaderReceipt, receiptB64}, {scitt.HeaderStatusToken, tokenB64}} {
		writes = append(writes, &middlewarev1.HeaderMutation{Operation: &middlewarev1.HeaderMutation_Write{Write: &middlewarev1.WriteHeader{
			Name: w[0], Value: w[1], OnExisting: middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_OVERWRITE,
		}}})
	}
	return &middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_WholeBodyResult{
		WholeBodyResult: &middlewarev1.HttpWholeBodyResult{
			Body:             &middlewarev1.HttpWholeBodyResult_Unchanged{Unchanged: &middlewarev1.HttpUnchanged{}},
			HeaderMutations:  writes,
			TrailerMutations: identityRemovals(),
			Diagnostics:      &middlewarev1.MiddlewareDiagnostics{Findings: []*middlewarev1.Finding{identityFinding()}, Metadata: identityMetadata()},
		},
	}}
}

// wantDeny is a denial with code and what the step recorded before it. It
// carries no reason text: OpenShell discards it.
func wantDeny(code string, findings []*middlewarev1.Finding, metadata map[string]string) *middlewarev1.HttpRequestHookResult {
	return &middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_Deny{
		Deny: &middlewarev1.HttpDenial{Diagnostics: &middlewarev1.MiddlewareDiagnostics{ReasonCode: code, Findings: findings, Metadata: metadata}},
	}}
}

// assertResults compares the results the service sent with want.
func assertResults(t *testing.T, got, want []*middlewarev1.HttpRequestHookResult) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("sent %d results, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if !proto.Equal(got[i], want[i]) {
			t.Errorf("result %d =\n%s\nwant\n%s", i, prototext.Format(got[i]), prototext.Format(want[i]))
		}
	}
}

// TestHookExchange runs complete exchanges: every decision the service makes
// and the results, signer calls and log line that go with it.
func TestHookExchange(t *testing.T) {
	t.Parallel()
	body := []byte(`{"amount":1}`)
	unregistered := &middlewarev1.MiddlewareDiagnostics{
		Findings: []*middlewarev1.Finding{destinationFinding("unregistered", "medium")}, Metadata: destinationMetadata("unregistered"),
	}
	signed := wantLog{level: "INFO", msg: "request signed", step: stepBody,
		attrs: map[string]any{"identity": testIdentity, "ans_name": testAnsName, "agent_id": testAgentID}}
	denied := func(level, step, code string) wantLog {
		return wantLog{level: level, msg: "request denied", step: step, attrs: map[string]any{"reason_code": code}}
	}
	tests := []struct {
		name       string
		policy     map[string]any
		body       []byte
		mutate     func(r *hooktest.Request)
		vet        *vetting.Verdict
		cfg        Config
		arts       *identity.Artifacts
		after      []recvStep
		want       []*middlewarev1.HttpRequestHookResult
		wantLog    wantLog
		wantDigest *[sha256.Size]byte
	}{
		{name: "sign", policy: signPolicy(), body: body, after: bodyEvents(body, endNormal),
			want:    []*middlewarev1.HttpRequestHookResult{wantInspect(testLimit, nil), wantSigned()},
			wantLog: signed, wantDigest: digestOf(body)},
		{name: "sign a request without a body", policy: signPolicy(), after: bodyEvents(nil, endNormal),
			want:    []*middlewarev1.HttpRequestHookResult{wantInspect(testLimit, nil), wantSigned()},
			wantLog: signed, wantDigest: digestOf(nil)},
		{name: "sign a body of unknown length", policy: signPolicy(), body: body, after: bodyEvents(body, endNormal),
			mutate:  func(r *hooktest.Request) { r.Chunked = true },
			want:    []*middlewarev1.HttpRequestHookResult{wantInspect(testLimit, nil), wantSigned()},
			wantLog: signed, wantDigest: digestOf(body)},
		{name: "sign under a service limit below the registration's", policy: signPolicy(), body: body, cfg: Config{MaxPayloadBytes: 1024},
			after:   bodyEvents(body, endNormal),
			want:    []*middlewarev1.HttpRequestHookResult{wantInspect(1024, nil), wantSigned()},
			wantLog: signed, wantDigest: digestOf(body)},
		{name: "sign with an observed destination reports each finding once",
			policy: map[string]any{"identity": testIdentity, "destination_policy": "observe"}, body: body,
			vet: &vetting.Verdict{Status: vetting.StatusUnregistered}, after: bodyEvents(body, endNormal),
			want:    []*middlewarev1.HttpRequestHookResult{wantInspect(testLimit, unregistered), wantSigned()},
			wantLog: signed, wantDigest: digestOf(body)},
		{name: "strip", policy: map[string]any{"mode": "strip"}, body: body, after: deliver(sessionEnd(endSkipped)),
			want: []*middlewarev1.HttpRequestHookResult{
				wantContinue(&middlewarev1.MiddlewareDiagnostics{Findings: []*middlewarev1.Finding{strippedFinding()}})},
			wantLog: wantLog{level: "INFO", msg: "identity headers stripped", step: stepPreflight}},
		{name: "strip with an observed destination", policy: map[string]any{"mode": "strip", "destination_policy": "observe"},
			vet: &vetting.Verdict{Status: vetting.StatusRegistered}, after: deliver(sessionEnd(endSkipped)),
			want: []*middlewarev1.HttpRequestHookResult{wantContinue(&middlewarev1.MiddlewareDiagnostics{
				Findings: []*middlewarev1.Finding{destinationFinding("registered", "info"), strippedFinding()},
				Metadata: destinationMetadata("registered"),
			})},
			wantLog: wantLog{level: "INFO", msg: "identity headers stripped", step: stepPreflight}},
		{name: "deny from the head", policy: map[string]any{"identity": "ghost"}, body: body, after: deliver(sessionEnd(endDenial)),
			want:    []*middlewarev1.HttpRequestHookResult{wantDeny(ReasonIdentityUnknown, nil, nil)},
			wantLog: denied("WARN", stepPreflight, ReasonIdentityUnknown)},
		{name: "deny from the head keeps the destination finding", policy: requirePolicy(), body: body,
			vet: &vetting.Verdict{Status: vetting.StatusUnregistered}, after: deliver(sessionEnd(endDenial)),
			want: []*middlewarev1.HttpRequestHookResult{
				wantDeny(vetting.ReasonUnregistered, unregistered.GetFindings(), unregistered.GetMetadata())},
			wantLog: denied("INFO", stepPreflight, vetting.ReasonUnregistered)},
		{name: "deny a body with a content coding", policy: signPolicy(), body: body, after: deliver(sessionEnd(endDenial)),
			mutate: func(r *hooktest.Request) {
				r.Headers = append(r.Headers, &middlewarev1.HttpHeader{Name: "content-encoding", Value: "gzip"})
			},
			want:    []*middlewarev1.HttpRequestHookResult{wantDeny(ReasonBodyEncoded, nil, nil)},
			wantLog: denied("INFO", stepPreflight, ReasonBodyEncoded)},
		{name: "deny a body with a content coding keeps the destination finding",
			policy: map[string]any{"identity": testIdentity, "destination_policy": "observe"}, body: body,
			vet: &vetting.Verdict{Status: vetting.StatusUnregistered}, after: deliver(sessionEnd(endDenial)),
			mutate: func(r *hooktest.Request) {
				r.Headers = append(r.Headers, &middlewarev1.HttpHeader{Name: "content-encoding", Value: "gzip"})
			},
			want: []*middlewarev1.HttpRequestHookResult{
				wantDeny(ReasonBodyEncoded, unregistered.GetFindings(), unregistered.GetMetadata())},
			wantLog: denied("INFO", stepPreflight, ReasonBodyEncoded)},
		{name: "deny a declared body over the service limit", policy: signPolicy(), body: body, cfg: Config{MaxPayloadBytes: 4},
			after:   deliver(sessionEnd(endDenial)),
			want:    []*middlewarev1.HttpRequestHookResult{wantDeny(ReasonBodyOverLimit, nil, nil)},
			wantLog: denied("INFO", stepPreflight, ReasonBodyOverLimit)},
		{name: "deny a declared body over the registration limit", policy: signPolicy(), body: body,
			mutate: func(r *hooktest.Request) { r.Limit = 4 }, after: deliver(sessionEnd(endDenial)),
			want:    []*middlewarev1.HttpRequestHookResult{wantDeny(ReasonBodyOverLimit, nil, nil)},
			wantLog: denied("INFO", stepPreflight, ReasonBodyOverLimit)},
		{name: "deny when the registration offers no body mode", policy: signPolicy(), body: body,
			mutate: func(r *hooktest.Request) { r.Limit = 0 }, after: deliver(sessionEnd(endDenial)),
			want:    []*middlewarev1.HttpRequestHookResult{wantDeny(ReasonBodyUnavailable, nil, nil)},
			wantLog: denied("WARN", stepPreflight, ReasonBodyUnavailable)},
		{name: "deny from the body", policy: signPolicy(), body: []byte("openshell:resolve:env:KEY"),
			after:   bodyEvents([]byte("openshell:resolve:env:KEY"), endDenial),
			want:    []*middlewarev1.HttpRequestHookResult{wantInspect(testLimit, nil), wantDeny(ReasonRequestRewriteUnsupported, nil, nil)},
			wantLog: denied("INFO", stepBody, ReasonRequestRewriteUnsupported)},
		{name: "deny from the body does not repeat the destination finding",
			policy: map[string]any{"identity": testIdentity, "destination_policy": "observe"}, body: body,
			vet: &vetting.Verdict{Status: vetting.StatusUnregistered}, arts: &identity.Artifacts{ReceiptBase64: receiptB64},
			after:   bodyEvents(body, endDenial),
			want:    []*middlewarev1.HttpRequestHookResult{wantInspect(testLimit, unregistered), wantDeny(ReasonStatusTokenUnavailable, nil, nil)},
			wantLog: denied("WARN", stepBody, ReasonStatusTokenUnavailable)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var vet vetting.Verifier
			if tt.vet != nil {
				vet = &fakeVerifier{verdict: *tt.vet}
			}
			arts := fullArtifacts()
			if tt.arts != nil {
				arts = *tt.arts
			}
			h := newHookHarness(t, vet, tt.cfg, arts)
			req := hookRequest(t, tt.policy, tt.body)
			if tt.mutate != nil {
				tt.mutate(&req)
			}

			stream, err := h.run(t.Context(), append(deliver(hooktest.Preflight(req)), tt.after...), nil)
			if err != nil {
				t.Fatalf("EvaluateHttpRequestHook() error = %v", err)
			}
			assertResults(t, stream.sent, tt.want)
			if len(stream.script) != 0 {
				t.Errorf("the handler returned with %d events unread", len(stream.script))
			}
			tt.wantLog.attrs = withRequest(tt.wantLog.attrs)
			h.assertLogs(t, []wantLog{tt.wantLog})
			if reason, _ := h.records(t)[0]["reason"].(string); (reason != "") != (tt.wantLog.msg == "request denied") {
				t.Errorf("logged reason = %q, want one for a denial only", reason)
			}
			if out := h.logs.String(); strings.Contains(out, firstProof) || strings.Contains(out, receiptB64) ||
				strings.Contains(out, tokenB64) || strings.Contains(out, smuggledProof) || strings.Contains(out, "amount") {
				t.Errorf("log leaks a header value or body content: %s", out)
			}
			if tt.wantDigest == nil {
				if len(h.signer.calls) != 0 {
					t.Fatalf("signer calls = %+v, want none", h.signer.calls)
				}
				return
			}
			want := signCall{method: headMethod, url: headURL, digest: *tt.wantDigest}
			if len(h.signer.calls) != 1 || h.signer.calls[0] != want {
				t.Fatalf("signer calls = %+v, want %+v", h.signer.calls, want)
			}
		})
	}
}

func digestOf(body []byte) *[sha256.Size]byte {
	digest := sha256.Sum256(body)
	return &digest
}

// withRequest adds the fields that name hookRequest's request to attrs.
func withRequest(attrs map[string]any) map[string]any {
	out := map[string]any{"request_id": "req-1", "sandbox_id": testSandbox, "method": headMethod, "host": headHost}
	for key, value := range attrs {
		out[key] = value
	}
	return out
}

// TestHookExchangeEnds covers how an exchange stops: OpenShell's reasons, a
// stream that closes or breaks, and a result that cannot be sent, before and
// after the decision.
func TestHookExchangeEnds(t *testing.T) {
	t.Parallel()
	body := []byte(`{"amount":1}`)
	var (
		cancelled   = status.Error(codes.Canceled, "context canceled")
		unavailable = status.Error(codes.Unavailable, "transport is closing")
		expired     = status.Error(codes.DeadlineExceeded, "deadline exceeded")
	)
	signed := wantLog{level: "INFO", msg: "request signed", step: stepBody}
	stripped := wantLog{level: "INFO", msg: "identity headers stripped", step: stepPreflight}
	denied := wantLog{level: "WARN", msg: "request denied", step: stepPreflight}
	afterDecision := func(level, step, reason string) wantLog {
		return wantLog{level: level, msg: "exchange failed after the decision", step: step, attrs: map[string]any{"end_reason": reason}}
	}
	// awaited is an exchange that ended while the service waited for the
	// event named awaiting.
	awaited := func(level, step, reason, awaiting string) wantLog {
		return wantLog{level: level, msg: "exchange ended before a decision was delivered", step: step,
			attrs: map[string]any{"end_reason": reason, "awaiting": awaiting}}
	}
	// unsent is an exchange that ended because result could not be sent.
	unsent := func(level, step, reason, result string) wantLog {
		return wantLog{level: level, msg: "exchange ended before a decision was delivered", step: step,
			attrs: map[string]any{"end_reason": reason, "undelivered": result}}
	}
	// denying is w for a denial with code that could not be sent.
	denying := func(w wantLog, code string) wantLog {
		w.attrs["reason_code"] = code
		return w
	}
	rejected := func(step, msg string) wantLog {
		return wantLog{level: "WARN", msg: "exchange rejected", step: step, attrs: map[string]any{"error": msg}}
	}
	// broke is w for a stream that ended in err, which the line reports.
	broke := func(w wantLog, err error) wantLog {
		w.attrs["error"] = err.Error()
		return w
	}
	tests := []struct {
		name string
		// policy selects the preflight that opens the script. Nil opens the
		// script with after alone.
		policy   map[string]any
		after    []recvStep
		sendErrs map[int]error
		wantErr  error
		wantCode codes.Code
		wantSent int
		wantLogs []wantLog
		// wantCalls is how often the signer ran.
		wantCalls int
	}{
		{name: "signed, then a normal end", policy: signPolicy(), after: bodyEvents(body, endNormal),
			wantSent: 2, wantLogs: []wantLog{signed}, wantCalls: 1},
		{name: "signed, then the stream closes", policy: signPolicy(), after: deliver(beginEvent(), wholeBodyEvent(body)),
			wantSent: 2, wantLogs: []wantLog{signed}, wantCalls: 1},
		{name: "signed, then an upstream failure", policy: signPolicy(), after: bodyEvents(body, endUpstream),
			wantSent: 2, wantLogs: []wantLog{signed}, wantCalls: 1},
		{name: "signed, then the host reports a stage failure", policy: signPolicy(), after: bodyEvents(body, endFailure),
			wantSent: 2, wantLogs: []wantLog{signed, afterDecision("WARN", stepBody, "middleware_failure")}, wantCalls: 1},
		{name: "signed, then the host reports a protocol error", policy: signPolicy(), after: bodyEvents(body, endProtocol),
			wantSent: 2, wantLogs: []wantLog{signed, afterDecision("WARN", stepBody, "protocol_error")}, wantCalls: 1},
		{name: "signed, then the call is cancelled", policy: signPolicy(),
			after:    append(deliver(beginEvent(), wholeBodyEvent(body)), recvStep{err: cancelled}),
			wantSent: 2, wantLogs: []wantLog{signed, broke(afterDecision("INFO", stepBody, "Canceled"), cancelled)}, wantCalls: 1},
		{name: "signed, then the stream breaks", policy: signPolicy(),
			after:    append(deliver(beginEvent(), wholeBodyEvent(body)), recvStep{err: unavailable}),
			wantSent: 2, wantLogs: []wantLog{signed, broke(afterDecision("WARN", stepBody, "Unavailable"), unavailable)}, wantCalls: 1},
		{name: "signed, then another event", policy: signPolicy(), after: append(bodyEvents(body, endNormal)[:2], deliver(chunkEvent())...),
			wantCode: codes.InvalidArgument, wantSent: 2,
			wantLogs:  []wantLog{signed, rejected(stepBody, "unexpected event after the decision: got input_chunk")},
			wantCalls: 1},
		{name: "stripped, then the stage is skipped", policy: map[string]any{"mode": "strip"}, after: deliver(sessionEnd(endSkipped)),
			wantSent: 1, wantLogs: []wantLog{stripped}},
		{name: "stripped, then the host reports a stage failure", policy: map[string]any{"mode": "strip"}, after: deliver(sessionEnd(endFailure)),
			wantSent: 1, wantLogs: []wantLog{stripped, afterDecision("WARN", stepPreflight, "middleware_failure")}},
		{name: "stripped, then a body event", policy: map[string]any{"mode": "strip"}, after: deliver(beginEvent()),
			wantCode: codes.InvalidArgument, wantSent: 1,
			wantLogs: []wantLog{stripped, rejected(stepPreflight, "unexpected event after the decision: got begin")}},
		{name: "denied, then the denial ends the session", policy: map[string]any{"identity": "ghost"}, after: deliver(sessionEnd(endDenial)),
			wantSent: 1, wantLogs: []wantLog{denied}},
		{name: "denied, then the host reports a stage failure", policy: map[string]any{"identity": "ghost"}, after: deliver(sessionEnd(endFailure)),
			wantSent: 1, wantLogs: []wantLog{denied, afterDecision("WARN", stepPreflight, "middleware_failure")}},

		{name: "the stream closes before a preflight", wantLogs: []wantLog{awaited("INFO", stepOpen, "eof", eventPreflight)}},
		{name: "the host cancels before a preflight", after: deliver(sessionEnd(endCancelled)),
			wantLogs: []wantLog{awaited("INFO", stepOpen, "cancellation", eventPreflight)}},
		{name: "the host reports a failure before a preflight", after: deliver(sessionEnd(endFailure)),
			wantLogs: []wantLog{awaited("WARN", stepOpen, "middleware_failure", eventPreflight)}},
		{name: "the call is cancelled before a preflight", after: []recvStep{{err: cancelled}}, wantErr: cancelled,
			wantLogs: []wantLog{broke(awaited("INFO", stepOpen, "Canceled", eventPreflight), cancelled)}},
		{name: "the stream breaks before a preflight", after: []recvStep{{err: unavailable}}, wantErr: unavailable,
			wantLogs: []wantLog{broke(awaited("WARN", stepOpen, "Unavailable", eventPreflight), unavailable)}},
		{name: "the workload disconnects before the body", policy: signPolicy(), after: deliver(sessionEnd(endDisconnect)),
			wantSent: 1, wantLogs: []wantLog{awaited("INFO", stepBody, "downstream_disconnect", eventBegin)}},
		{name: "the stream closes before the body", policy: signPolicy(), wantSent: 1,
			wantLogs: []wantLog{awaited("INFO", stepBody, "eof", eventBegin)}},
		{name: "the policy reloads between the head and the body", policy: signPolicy(), after: deliver(beginEvent(), sessionEnd(endReload)),
			wantSent: 1, wantLogs: []wantLog{awaited("INFO", stepBody, "policy_reload", eventWholeBody)}},
		{name: "the host refuses the inspect result", policy: signPolicy(), after: deliver(sessionEnd(endFailure)),
			wantSent: 1, wantLogs: []wantLog{awaited("WARN", stepBody, "middleware_failure", eventBegin)}},
		{name: "the host reports a protocol error before the body", policy: signPolicy(), after: deliver(sessionEnd(endProtocol)),
			wantSent: 1, wantLogs: []wantLog{awaited("WARN", stepBody, "protocol_error", eventBegin)}},
		{name: "the host fails the stage while the body is awaited", policy: signPolicy(),
			after:    deliver(beginEvent(), sessionEnd(endFailure)),
			wantSent: 1, wantLogs: []wantLog{awaited("INFO", stepBody, "middleware_failure", eventWholeBody)}},
		{name: "the host reports a protocol error while the body is awaited", policy: signPolicy(),
			after:    deliver(beginEvent(), sessionEnd(endProtocol)),
			wantSent: 1, wantLogs: []wantLog{awaited("WARN", stepBody, "protocol_error", eventWholeBody)}},
		{name: "the body times out", policy: signPolicy(), after: append(deliver(beginEvent()), recvStep{err: expired}), wantErr: expired,
			wantSent: 1, wantLogs: []wantLog{broke(awaited("WARN", stepBody, "DeadlineExceeded", eventWholeBody), expired)}},

		{name: "the inspect result cannot be sent", policy: signPolicy(), sendErrs: map[int]error{0: unavailable}, wantErr: unavailable,
			wantLogs: []wantLog{broke(unsent("WARN", stepPreflight, "Unavailable", "preflight_result"), unavailable)}},
		{name: "the strip result cannot be sent", policy: map[string]any{"mode": "strip"}, sendErrs: map[int]error{0: cancelled},
			wantErr: cancelled, wantLogs: []wantLog{broke(unsent("INFO", stepPreflight, "Canceled", "preflight_result"), cancelled)}},
		{name: "a denial from the head cannot be sent", policy: map[string]any{"identity": "ghost"}, sendErrs: map[int]error{0: unavailable},
			wantErr:  unavailable,
			wantLogs: []wantLog{denying(broke(unsent("WARN", stepPreflight, "Unavailable", "deny"), unavailable), ReasonIdentityUnknown)}},
		{name: "the signed result cannot be sent", policy: signPolicy(), after: bodyEvents(body, endNormal),
			sendErrs: map[int]error{1: unavailable}, wantErr: unavailable, wantSent: 1,
			wantLogs: []wantLog{broke(unsent("WARN", stepBody, "Unavailable", "whole_body_result"), unavailable)}, wantCalls: 1},
		{name: "a denial from the body cannot be sent", policy: signPolicy(),
			after:    bodyEvents([]byte("openshell:resolve:env:KEY"), endDenial),
			sendErrs: map[int]error{1: cancelled}, wantErr: cancelled, wantSent: 1,
			wantLogs: []wantLog{denying(broke(unsent("INFO", stepBody, "Canceled", "deny"), cancelled), ReasonRequestRewriteUnsupported)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHookHarness(t, nil, Config{}, fullArtifacts())
			script := tt.after
			if tt.policy != nil {
				script = append(deliver(hooktest.Preflight(hookRequest(t, tt.policy, body))), tt.after...)
			}
			// The caller's credential names the sandbox before any preflight does.
			ctx := extauth.ContextWithCaller(t.Context(), extauth.Caller{Kind: extauth.CallerSupervisor, SandboxID: testSandbox})

			stream, err := h.run(ctx, script, tt.sendErrs)
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("EvaluateHttpRequestHook() error = %v, want the stream's error %v", err, tt.wantErr)
				}
			case status.Code(err) != tt.wantCode:
				t.Fatalf("EvaluateHttpRequestHook() error = %v, want code %v", err, tt.wantCode)
			}
			if len(stream.sent) != tt.wantSent {
				t.Fatalf("sent %d results, want %d: %v", len(stream.sent), tt.wantSent, stream.sent)
			}
			for i := range tt.wantLogs {
				if tt.wantLogs[i].attrs == nil {
					tt.wantLogs[i].attrs = map[string]any{}
				}
				tt.wantLogs[i].attrs["sandbox_id"] = testSandbox
			}
			h.assertLogs(t, tt.wantLogs)
			for i, rec := range h.records(t) {
				for _, key := range []string{"error", "awaiting", "undelivered"} {
					if _, logged := rec[key]; logged && tt.wantLogs[i].attrs[key] == nil {
						t.Errorf("log line %d %q carries %s = %v, want none", i, rec["msg"], key, rec[key])
					}
				}
				if _, denies := rec["reason_code"]; denies && rec["reason"] == "" {
					t.Errorf("log line %d %q names a reason code without the reason", i, rec["msg"])
				}
			}
			if len(h.signer.calls) != tt.wantCalls {
				t.Fatalf("signer calls = %+v, want %d", h.signer.calls, tt.wantCalls)
			}
		})
	}
}

// TestHookExchangeRejects covers what the service refuses to go on with: a
// host that breaks the event order or its own body limit, and an exchange too
// old to sign.
func TestHookExchangeRejects(t *testing.T) {
	t.Parallel()
	const serviceLimit = 4
	atLimit := []byte("1234")
	overLimit := []byte("12345")
	empty := &middlewarev1.HttpRequestHookEvent{}
	tests := []struct {
		name string
		// open replaces the preflight that opens the script.
		open []recvStep
		// arrives is how long after the exchange opened its preflight arrives.
		arrives time.Duration
		after   []recvStep
		// wantCode is the code the handler ends with. OK means the request is
		// signed.
		wantCode  codes.Code
		wantStep  string
		wantError string
		wantAge   float64
	}{
		{name: "a body at the selected limit is signed", after: bodyEvents(atLimit, endNormal)},
		{name: "an exchange just short of the age limit is signed",
			after: []recvStep{{ev: beginEvent()}, {ev: wholeBodyEvent(atLimit), late: maxExchangeAge - time.Millisecond}}},

		{name: "the first event is a begin", open: deliver(beginEvent()), wantCode: codes.InvalidArgument, wantStep: stepOpen,
			wantError: "unexpected event: got begin, want preflight"},
		{name: "the first event is a whole body", open: deliver(wholeBodyEvent(atLimit)), wantCode: codes.InvalidArgument, wantStep: stepOpen,
			wantError: "unexpected event: got whole_body, want preflight"},
		{name: "the first event is empty", open: deliver(empty), wantCode: codes.InvalidArgument, wantStep: stepOpen,
			wantError: "unexpected event: got none, want preflight"},
		{name: "a whole body without a begin", after: deliver(wholeBodyEvent(atLimit)), wantCode: codes.InvalidArgument, wantStep: stepBody,
			wantError: "unexpected event: got whole_body, want begin"},
		{name: "a second preflight", after: deliver(hooktest.Preflight(hooktest.Request{})), wantCode: codes.InvalidArgument,
			wantStep: stepBody, wantError: "unexpected event: got preflight, want begin"},
		{name: "a second begin", after: deliver(beginEvent(), beginEvent()), wantCode: codes.InvalidArgument, wantStep: stepBody,
			wantError: "unexpected event: got begin, want whole_body"},
		{name: "a body chunk in whole body mode", after: deliver(beginEvent(), chunkEvent()), wantCode: codes.InvalidArgument,
			wantStep: stepBody, wantError: "unexpected event: got input_chunk, want whole_body"},
		{name: "an empty event after the begin", after: deliver(beginEvent(), empty), wantCode: codes.InvalidArgument, wantStep: stepBody,
			wantError: "unexpected event: got none, want whole_body"},
		{name: "a body over the selected limit", after: deliver(beginEvent(), wholeBodyEvent(overLimit)), wantCode: codes.InvalidArgument,
			wantStep: stepBody, wantError: "whole_body of 5 bytes is over the selected max_body_bytes 4"},
		{name: "a body that arrives at the age limit",
			after:    []recvStep{{ev: beginEvent()}, {ev: wholeBodyEvent(atLimit), late: maxExchangeAge}},
			wantCode: codes.DeadlineExceeded, wantStep: stepBody,
			wantError: "the exchange is older than 3m0s, the longest a request waits to be signed", wantAge: 180_000},
		{name: "a preflight that arrives at the age limit", arrives: maxExchangeAge, after: deliver(beginEvent(), wholeBodyEvent(atLimit)),
			wantCode: codes.DeadlineExceeded, wantStep: stepBody,
			wantError: "the exchange is older than 3m0s, the longest a request waits to be signed", wantAge: 180_000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHookHarness(t, nil, Config{MaxPayloadBytes: serviceLimit}, fullArtifacts())
			script := tt.open
			if script == nil {
				script = []recvStep{{ev: hooktest.Preflight(hookRequest(t, signPolicy(), atLimit)), late: tt.arrives}}
			}

			stream, err := h.run(t.Context(), append(script, tt.after...), nil)
			if status.Code(err) != tt.wantCode {
				t.Fatalf("EvaluateHttpRequestHook() error = %v, want code %v", err, tt.wantCode)
			}
			if tt.wantCode == codes.OK {
				assertResults(t, stream.sent, []*middlewarev1.HttpRequestHookResult{wantInspect(serviceLimit, nil), wantSigned()})
				return
			}
			if got := status.Convert(err).Message(); got != tt.wantError {
				t.Errorf("error message = %q, want %q", got, tt.wantError)
			}
			if stream.sent != nil && (len(stream.sent) != 1 || stream.sent[0].GetPreflightResult().GetInspect() == nil) {
				t.Errorf("sent = %v, want nothing after the inspect result", stream.sent)
			}
			if len(h.signer.calls) != 0 {
				t.Errorf("signer calls = %+v, want none for a rejected exchange", h.signer.calls)
			}
			want := wantLog{level: "WARN", msg: "exchange rejected", step: tt.wantStep, attrs: map[string]any{"error": tt.wantError}}
			if tt.wantAge != 0 {
				want.attrs["age_ms"] = tt.wantAge
			}
			h.assertLogs(t, []wantLog{want})
		})
	}
}

// TestHookExchangeDuration checks that a log line reports how long the
// exchange had run when the line was written.
func TestHookExchangeDuration(t *testing.T) {
	t.Parallel()
	body := []byte(`{"amount":1}`)
	h := newHookHarness(t, nil, Config{}, fullArtifacts())
	script := []recvStep{
		{ev: hooktest.Preflight(hookRequest(t, signPolicy(), body)), late: 40 * time.Millisecond},
		{ev: beginEvent()},
		{ev: wholeBodyEvent(body), late: 1500 * time.Millisecond},
		{ev: sessionEnd(endFailure), late: 2 * time.Second},
	}

	if _, err := h.run(t.Context(), script, nil); err != nil {
		t.Fatalf("EvaluateHttpRequestHook() error = %v", err)
	}
	h.assertLogs(t, []wantLog{
		{level: "INFO", msg: "request signed", step: stepBody, attrs: map[string]any{"duration_ms": float64(1540)}},
		{level: "WARN", msg: "exchange failed after the decision", step: stepBody, attrs: map[string]any{"duration_ms": float64(3540)}},
	})
}

// TestHookExchangeSandboxID checks whose sandbox a log line names: the one the
// caller's credential names, and the request's own claim only when the call
// carries none.
func TestHookExchangeSandboxID(t *testing.T) {
	t.Parallel()
	body := []byte(`{"amount":1}`)
	tests := []struct {
		name string
		// caller is the sandbox the supervisor's credential names. Empty
		// sends no credential.
		caller      string
		after       []recvStep
		wantMsg     string
		wantSandbox string
	}{
		{name: "a call without a credential is logged under the request's sandbox", after: bodyEvents(body, endNormal),
			wantMsg: "request signed", wantSandbox: testSandbox},
		{name: "the sandbox's own supervisor", caller: testSandbox, after: bodyEvents(body, endNormal),
			wantMsg: "request signed", wantSandbox: testSandbox},
		{name: "another sandbox's supervisor is logged under its own credential", caller: "sb-other", after: deliver(sessionEnd(endDenial)),
			wantMsg: "request denied", wantSandbox: "sb-other"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h := newHookHarness(t, nil, Config{}, fullArtifacts())
			ctx := t.Context()
			if tt.caller != "" {
				ctx = extauth.ContextWithCaller(ctx, extauth.Caller{Kind: extauth.CallerSupervisor, SandboxID: tt.caller})
			}
			script := append(deliver(hooktest.Preflight(hookRequest(t, signPolicy(), body))), tt.after...)

			if _, err := h.run(ctx, script, nil); err != nil {
				t.Fatalf("EvaluateHttpRequestHook() error = %v", err)
			}
			records := h.records(t)
			if len(records) != 1 || records[0]["msg"] != tt.wantMsg || records[0]["sandbox_id"] != tt.wantSandbox {
				t.Fatalf("log = %v, want one %q line for sandbox %s", records, tt.wantMsg, tt.wantSandbox)
			}
		})
	}
}
