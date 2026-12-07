package middleware

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/extauth"
)

const (
	// maxExchangeAge bounds how long after an exchange opened its request is
	// still signed. The caller's credential is checked once, when the stream
	// opens, so without the bound a peer could hold a stream open and have a
	// request signed long after that credential lapsed. It covers OpenShell's
	// 30 second limit on the preflight, its two minutes for a whole body, and
	// a 30 second margin.
	maxExchangeAge = 3 * time.Minute
	// endOfStream is the end reason of a stream the host closed without a
	// session_end.
	endOfStream = "eof"
)

// The steps of an exchange, as its log lines name them.
const (
	stepOpen      = "open"
	stepPreflight = "preflight"
	stepBody      = "body"
)

// The events this service reads, by their names in the event oneof.
const (
	eventPreflight = "preflight"
	eventBegin     = "begin"
	eventWholeBody = "whole_body"
	eventNone      = "none"
)

// errHostEnded reports that OpenShell ended an exchange before this service
// decided it. The handler has nothing to answer and returns no error for it.
var errHostEnded = errors.New("the host ended the exchange")

// hookStream is the service's side of one request hook stream.
type hookStream = grpc.BidiStreamingServer[middlewarev1.HttpRequestHookEvent, middlewarev1.HttpRequestHookResult]

// EvaluateHttpRequestHook decides one outbound request over its hook stream:
// from the head alone for a strip policy and for every denial, and from the
// whole body for a request it signs. A denial is a deny result with a stable
// reason code. A host that breaks the protocol, and an exchange too old to
// sign, end in a gRPC error, which OpenShell answers by blocking the request.
// Header values and bodies are never logged.
func (s *Service) EvaluateHttpRequestHook(stream hookStream) error { //nolint:revive,staticcheck // the generated gRPC interface fixes the name
	ctx := stream.Context()
	x := &exchange{svc: s, stream: stream, started: s.now(), step: stepOpen}
	if c, ok := extauth.CallerFromContext(ctx); ok {
		x.sandboxID = c.SandboxID
	}
	if err := x.run(ctx); !errors.Is(err, errHostEnded) {
		return err
	}
	return nil
}

// exchange is one request's hook stream: the events OpenShell sends and the
// results this service answers with.
type exchange struct {
	svc     *Service
	stream  hookStream
	started time.Time
	step    string
	// What every log line names. sandboxID is the one the caller's credential
	// names, and the request's own claim when the credential names none. The
	// rest is known once the preflight is read.
	requestID, sandboxID, method, host string
}

func (x *exchange) run(ctx context.Context) error {
	ev, err := x.expect(ctx, eventPreflight)
	if err != nil {
		return err
	}
	plan, maxBody, err := x.preflight(ctx, ev.GetPreflight())
	if err != nil {
		return err
	}
	if plan.signs() {
		if err := x.body(ctx, plan, maxBody); err != nil {
			return err
		}
	}
	return x.drain(ctx)
}

// preflight decides the request from its head. A denial and a strip policy are
// the decision, and return the zero plan. A sign policy asks OpenShell for the
// whole body and returns its plan with the largest body it accepts.
func (x *exchange) preflight(ctx context.Context, pre *middlewarev1.HttpRequestHookPreflight) (signPlan, uint64, error) {
	target := pre.GetRequest().GetTarget()
	x.step = stepPreflight
	x.requestID = pre.GetContext().GetRequestId()
	if x.sandboxID == "" {
		x.sandboxID = pre.GetContext().GetSandboxId()
	}
	x.method = target.GetMethod()
	x.host = target.GetHost()

	out := &outcome{}
	plan, d := x.svc.decideHead(ctx, headInput{
		phase: pre.GetPhase(), reqCtx: pre.GetContext(), config: pre.GetConfig(), target: target,
	}, out)
	if d != nil {
		return signPlan{}, 0, x.deny(ctx, d, out)
	}
	if !plan.signs() {
		if err := x.send(ctx, continueResult(out)); err != nil {
			return signPlan{}, 0, err
		}
		x.log(ctx, slog.LevelInfo, "identity headers stripped")
		return signPlan{}, 0, nil
	}
	maxBody, d := x.svc.decideBody(bodyOffer{
		permitted:   pre.GetPermittedBodyModes(),
		unavailable: pre.GetUnavailableBodyModes(),
		limits:      pre.GetLimits(),
		declared:    pre.DeclaredBodyBytes,
	})
	if d != nil {
		return signPlan{}, 0, x.deny(ctx, d, out)
	}
	return plan, maxBody, x.send(ctx, inspectResult(maxBody, out))
}

// body reads the whole body OpenShell hands over after an inspect result,
// signs the request over it and sends the decision.
func (x *exchange) body(ctx context.Context, plan signPlan, maxBody uint64) error {
	x.step = stepBody
	if _, err := x.expect(ctx, eventBegin); err != nil {
		return err
	}
	ev, err := x.expect(ctx, eventWholeBody)
	if err != nil {
		return err
	}
	data := ev.GetWholeBody().GetData()
	if size := uint64(len(data)); size > maxBody {
		return x.reject(ctx, codes.InvalidArgument, "whole_body of "+strconv.FormatUint(size, 10)+
			" bytes is over the selected max_body_bytes "+strconv.FormatUint(maxBody, 10))
	}
	if age := x.svc.now().Sub(x.started); age >= maxExchangeAge {
		return x.reject(ctx, codes.DeadlineExceeded,
			"the exchange is older than "+maxExchangeAge.String()+", the longest a request waits to be signed",
			slog.Int64("age_ms", age.Milliseconds()))
	}
	out := &outcome{}
	if d := x.svc.signBody(ctx, plan, data, out); d != nil {
		return x.deny(ctx, d, out)
	}
	if err := x.send(ctx, signedResult(out)); err != nil {
		return err
	}
	x.log(ctx, slog.LevelInfo, "request signed", slog.String("identity", plan.id.Name()),
		slog.String("ans_name", plan.id.AnsName()), slog.String("agent_id", plan.id.AgentID()))
	return nil
}

// drain reads until OpenShell ends the stream, as its reference hook service
// does, so the stream is never closed under a host that still writes to it.
// The decision is already delivered and logged, so a failure the host reports
// here is logged and not returned.
func (x *exchange) drain(ctx context.Context) error {
	ev, end := x.next()
	switch {
	case end == nil:
		return x.reject(ctx, codes.InvalidArgument, "unexpected event after the decision: got "+eventName(ev))
	case end.failure:
		x.log(ctx, slog.LevelWarn, "exchange failed after the decision", end.attrs()...)
	case end.err != nil:
		x.log(ctx, slog.LevelInfo, "exchange failed after the decision", end.attrs()...)
	}
	return nil
}

// deny sends d as the decision, with what the step recorded before it.
func (x *exchange) deny(ctx context.Context, d *denial, out *outcome) error {
	why := []slog.Attr{slog.String("reason_code", d.code), slog.String("reason", d.reason)}
	if err := x.send(ctx, denyResult(d, out), why...); err != nil {
		return err
	}
	x.log(ctx, denialLevel(d.code), "request denied", why...)
	return nil
}

// send delivers res to OpenShell. A result that cannot be delivered ends the
// exchange undecided. Its log line names the result and carries about, so a
// denial that never arrived still leaves its reason on record.
func (x *exchange) send(ctx context.Context, res *middlewarev1.HttpRequestHookResult, about ...slog.Attr) error {
	if err := x.stream.Send(res); err != nil {
		return x.undecided(ctx, brokenStream(err), append(about, slog.String("undelivered", resultName(res)))...)
	}
	return nil
}

// expect reads the next event, which must be the want member of the event
// oneof.
func (x *exchange) expect(ctx context.Context, want string) (*middlewarev1.HttpRequestHookEvent, error) {
	ev, end := x.next()
	if end != nil {
		// Once begin has arrived OpenShell has accepted the inspect result, so
		// a stage failure it reports while the body is awaited is not this
		// service's: the body ran over the limit or past OpenShell's deadline,
		// or another stage of the chain failed.
		if want == eventWholeBody && end.stageFailure {
			end.failure = false
		}
		return nil, x.undecided(ctx, end, slog.String("awaiting", want))
	}
	if got := eventName(ev); got != want {
		return nil, x.reject(ctx, codes.InvalidArgument, "unexpected event: got "+got+", want "+want)
	}
	return ev, nil
}

// next reads the next event. It returns how the stream ended in place of an
// event that ends it: a session_end, the host closing the stream, or an error.
func (x *exchange) next() (*middlewarev1.HttpRequestHookEvent, *streamEnd) {
	ev, err := x.stream.Recv()
	switch {
	case errors.Is(err, io.EOF):
		return nil, &streamEnd{reason: endOfStream}
	case err != nil:
		return nil, brokenStream(err)
	}
	if end, ok := ev.GetEvent().(*middlewarev1.HttpRequestHookEvent_SessionEnd); ok {
		return nil, hostEnd(end.SessionEnd.GetReason())
	}
	return ev, nil
}

// undecided logs that the exchange stopped before a decision reached
// OpenShell, with attrs, and returns what the handler ends with: the stream's
// error unchanged, or errHostEnded when the host ended the exchange itself.
func (x *exchange) undecided(ctx context.Context, end *streamEnd, attrs ...slog.Attr) error {
	level := slog.LevelInfo
	if end.failure {
		level = slog.LevelWarn
	}
	x.log(ctx, level, "exchange ended before a decision was delivered", append(end.attrs(), attrs...)...)
	if end.err != nil {
		return end.err
	}
	return errHostEnded
}

// reject logs why the exchange cannot go on and returns the gRPC error that
// ends it.
func (x *exchange) reject(ctx context.Context, code codes.Code, msg string, attrs ...slog.Attr) error {
	x.log(ctx, slog.LevelWarn, "exchange rejected", append(attrs, slog.String("error", msg))...)
	return status.Error(code, msg)
}

func (x *exchange) log(ctx context.Context, level slog.Level, msg string, attrs ...slog.Attr) {
	x.svc.log.LogAttrs(ctx, level, msg, append([]slog.Attr{
		slog.String("request_id", x.requestID),
		slog.String("sandbox_id", x.sandboxID),
		slog.String("method", x.method),
		slog.String("host", x.host),
		slog.String("step", x.step),
		slog.Int64("duration_ms", x.svc.now().Sub(x.started).Milliseconds()),
	}, attrs...)...)
}

// streamEnd is how OpenShell's half of an exchange stopped.
type streamEnd struct {
	// reason is the session_end reason, endOfStream, or the gRPC code of a
	// stream error.
	reason string
	// failure reports that the exchange did not run to its end: the host said
	// so, or the stream broke for a reason other than cancellation.
	failure bool
	// stageFailure reports that the host ended the exchange for a failed
	// stage, this one or another of the chain.
	stageFailure bool
	// err is the stream error. Nil when the host ended the exchange itself.
	err error
}

func (e *streamEnd) attrs() []slog.Attr {
	attrs := []slog.Attr{slog.String("end_reason", e.reason)}
	if e.err != nil {
		attrs = append(attrs, slog.String("error", e.err.Error()))
	}
	return attrs
}

// hostEnd is the end OpenShell reports in a session_end. A stage failure and a
// protocol error mean the host did not accept the exchange; every other reason
// is the host's own business.
func hostEnd(reason middlewarev1.MiddlewareSessionEndReason) *streamEnd {
	stage := reason == middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_MIDDLEWARE_FAILURE
	return &streamEnd{
		reason:       enumName(reason, "MIDDLEWARE_SESSION_END_REASON_"),
		stageFailure: stage,
		failure:      stage || reason == middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_PROTOCOL_ERROR,
	}
}

func brokenStream(err error) *streamEnd {
	code := status.Code(err)
	return &streamEnd{reason: code.String(), failure: code != codes.Canceled, err: err}
}

// eventName is the name of the member set in ev's event oneof.
func eventName(ev *middlewarev1.HttpRequestHookEvent) string {
	return memberName(ev.ProtoReflect(), "event")
}

// resultName is the name of the member set in res's result oneof.
func resultName(res *middlewarev1.HttpRequestHookResult) string {
	return memberName(res.ProtoReflect(), "result")
}

// memberName is the name of the member set in m's oneof, and eventNone when
// none is.
func memberName(m protoreflect.Message, oneof protoreflect.Name) string {
	if field := m.WhichOneof(m.Descriptor().Oneofs().ByName(oneof)); field != nil {
		return string(field.Name())
	}
	return eventNone
}

// continueResult lets the request go on without its body, with the step's
// header mutations. A preflight result cannot change trailers, so a chunked
// request's trailers pass as the workload sent them.
func continueResult(out *outcome) *middlewarev1.HttpRequestHookResult {
	return preflightResult(&middlewarev1.HttpPreflightResult{
		Decision:        &middlewarev1.HttpPreflightResult_ContinueWithoutBody{ContinueWithoutBody: &middlewarev1.HttpContinue{}},
		HeaderMutations: out.mutations,
		Diagnostics:     out.diagnostics(),
	})
}

// inspectResult asks for the request's whole body, up to maxBody bytes.
func inspectResult(maxBody uint64, out *outcome) *middlewarev1.HttpRequestHookResult {
	return preflightResult(&middlewarev1.HttpPreflightResult{
		Decision: &middlewarev1.HttpPreflightResult_Inspect{Inspect: &middlewarev1.HttpInspect{
			Mode: &middlewarev1.HttpInspect_WholeBody{WholeBody: &middlewarev1.HttpWholeBodyMode{MaxBodyBytes: maxBody}},
		}},
		Diagnostics: out.diagnostics(),
	})
}

func preflightResult(pre *middlewarev1.HttpPreflightResult) *middlewarev1.HttpRequestHookResult {
	return &middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_PreflightResult{PreflightResult: pre}}
}

// signedResult forwards the body unchanged with the identity headers written,
// and removes the same names from the trailers so nothing the workload sent
// under them reaches the callee.
func signedResult(out *outcome) *middlewarev1.HttpRequestHookResult {
	return &middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_WholeBodyResult{
		WholeBodyResult: &middlewarev1.HttpWholeBodyResult{
			Body:             &middlewarev1.HttpWholeBodyResult_Unchanged{Unchanged: &middlewarev1.HttpUnchanged{}},
			HeaderMutations:  out.mutations,
			TrailerMutations: identityHeaderRemovals(),
			Diagnostics:      out.diagnostics(),
		},
	}}
}

// denyResult blocks the request. OpenShell reads a denial's code, findings and
// metadata and discards its reason text, so the reason stays in this
// service's log.
func denyResult(d *denial, out *outcome) *middlewarev1.HttpRequestHookResult {
	return &middlewarev1.HttpRequestHookResult{Result: &middlewarev1.HttpRequestHookResult_Deny{
		Deny: &middlewarev1.HttpDenial{Diagnostics: &middlewarev1.MiddlewareDiagnostics{
			ReasonCode: d.code,
			Findings:   out.findings,
			Metadata:   out.metadata,
		}},
	}}
}
