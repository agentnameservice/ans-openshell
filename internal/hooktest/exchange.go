// Package hooktest plays OpenShell's side of the supervisor-middleware HTTP
// hooks contract for this repository's tests and demo: a gateway that mints
// supervisor credentials, and the request exchange a sandbox supervisor runs
// against a hook service. It follows the OpenShell release the vendored protos
// are pinned to.
//
// The exchange models one stage that takes WHOLE_BODY and keeps the body: the
// body modes OpenShell offers, the order of events and results, its limits on
// diagnostics and on header and trailer mutations, and how mutations apply. It
// does not model the headers OpenShell protects or withholds, its rewriting of
// findings, its deadlines, or the other stages of a chain. The smoke test in
// examples/openshell-smoke runs the service against that release itself.
package hooktest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
)

const (
	middlewareName = "ans"
	// maxChunkBytes and idleTimeout are the stream unit and the DUPLEX stall
	// timeout OpenShell advertises.
	maxChunkBytes uint64 = 64 << 10
	idleTimeout          = 30 * time.Second

	// The most OpenShell accepts in one result: of diagnostics, and of header
	// or trailer mutations.
	maxReasonBytes     = 4 << 10
	maxReasonCodeBytes = 64
	maxFindings        = 32
	maxFindingBytes    = 4 << 10
	maxMetadataEntries = 64
	maxMetadataBytes   = 32 << 10
	maxMutations       = 64
	maxMutationBytes   = 32 << 10

	wholeBody = middlewarev1.HttpBodyMode_HTTP_BODY_MODE_WHOLE_BODY
	duplex    = middlewarev1.HttpBodyMode_HTTP_BODY_MODE_DUPLEX

	endNone    = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_UNSPECIFIED
	endNormal  = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_NORMAL
	endSkipped = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_STAGE_SKIPPED
	endDenial  = middlewarev1.MiddlewareSessionEndReason_MIDDLEWARE_SESSION_END_REASON_MIDDLEWARE_DENIAL
)

// Request is one outbound HTTP request a sandbox supervisor evaluates.
type Request struct {
	Context *middlewarev1.RequestContext
	Config  *structpb.Struct
	Target  *middlewarev1.HttpRequestTarget
	// Headers is the head a stage is shown: lowercased names, without the
	// credential, routing and framing headers OpenShell withholds.
	Headers []*middlewarev1.HttpHeader
	Body    []byte
	// Chunked sends Body without a declared length, as a chunked request
	// does.
	Chunked bool
	// Trailers are the trailers of a chunked request, in wire order.
	Trailers []*middlewarev1.HttpHeader
	// Limit is the max_payload_bytes OpenShell applies to the service's
	// binding. Zero offers no body mode.
	Limit uint64
	// Token is the supervisor's bearer credential. Empty sends none.
	Token string
}

// Verdict is what OpenShell does with a request after the stage: it blocks a
// denied one and forwards any other with Headers.
type Verdict struct {
	// Results are the stage's results in the order received.
	Results []*middlewarev1.HttpRequestHookResult
	Denied  bool
	// Headers is the head OpenShell forwards: the request's after the stage's
	// mutations. Nil for a denied request.
	Headers []*middlewarev1.HttpHeader
	// HeaderMutations are the head mutations OpenShell applied, preflight
	// first. Nil for a denied request.
	HeaderMutations  []*middlewarev1.HeaderMutation
	TrailerMutations []*middlewarev1.HeaderMutation
	// Trailers are the trailers OpenShell forwards: the request's after the
	// stage's trailer mutations. Nil for a denied request.
	Trailers []*middlewarev1.HttpHeader
	// Diagnostics holds the diagnostics of every result that carried any.
	Diagnostics []*middlewarev1.MiddlewareDiagnostics
}

// ReasonCode returns the reason code of a denial, and "" for a request that
// was not denied.
func (v Verdict) ReasonCode() string {
	if len(v.Results) == 0 {
		return ""
	}
	return v.Results[len(v.Results)-1].GetDeny().GetDiagnostics().GetReasonCode()
}

// FindingTypes returns the type of every finding the stage reported, in order.
func (v Verdict) FindingTypes() []string {
	var types []string
	for _, d := range v.Diagnostics {
		for _, f := range d.GetFindings() {
			types = append(types, f.GetType())
		}
	}
	return types
}

// Header returns the forwarded head as an http.Header.
func (v Verdict) Header() http.Header {
	h := make(http.Header, len(v.Headers))
	for _, header := range v.Headers {
		h.Add(header.GetName(), header.GetValue())
	}
	return h
}

// Preflight returns the first event of an exchange for r: its head, and the
// body modes and limits OpenShell offers for it.
func Preflight(r Request) *middlewarev1.HttpRequestHookEvent {
	permitted, unavailable := bodyModes(r)
	return &middlewarev1.HttpRequestHookEvent{Event: &middlewarev1.HttpRequestHookEvent_Preflight{
		Preflight: &middlewarev1.HttpRequestHookPreflight{
			Request:              &middlewarev1.HttpRequestPreflightHead{Target: r.Target, Headers: r.Headers},
			Phase:                middlewarev1.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
			Context:              r.Context,
			MiddlewareName:       middlewareName,
			Config:               r.Config,
			PermittedBodyModes:   permitted,
			UnavailableBodyModes: unavailable,
			Limits:               bodyLimits(r.Limit, permitted),
			DeclaredBodyBytes:    declaredLength(r),
		},
	}}
}

// declaredLength is the body length the request declares, and nil for a
// chunked one.
func declaredLength(r Request) *uint64 {
	if r.Chunked {
		return nil
	}
	declared := uint64(len(r.Body))
	return &declared
}

// bodyModes returns the body modes r is offered and the ones withheld from it.
// A binding without a limit and a body with a content coding get no mode.
// Otherwise DUPLEX is offered, and WHOLE_BODY unless the body declares a
// length over the limit.
func bodyModes(r Request) ([]middlewarev1.HttpBodyMode, []*middlewarev1.HttpBodyModeUnavailable) {
	switch {
	case r.Limit == 0:
		return nil, nil
	case hasContentCoding(r.Headers):
		const encoded = middlewarev1.HttpBodyUnavailableReason_HTTP_BODY_UNAVAILABLE_REASON_ENCODED
		return nil, []*middlewarev1.HttpBodyModeUnavailable{{Mode: wholeBody, Reason: encoded}, {Mode: duplex, Reason: encoded}}
	case !r.Chunked && uint64(len(r.Body)) > r.Limit:
		return []middlewarev1.HttpBodyMode{duplex}, []*middlewarev1.HttpBodyModeUnavailable{{
			Mode: wholeBody, Reason: middlewarev1.HttpBodyUnavailableReason_HTTP_BODY_UNAVAILABLE_REASON_OVER_LIMIT,
		}}
	}
	return []middlewarev1.HttpBodyMode{wholeBody, duplex}, nil
}

func bodyLimits(limit uint64, permitted []middlewarev1.HttpBodyMode) *middlewarev1.HttpBodyLimits {
	if len(permitted) == 0 {
		return &middlewarev1.HttpBodyLimits{}
	}
	limits := &middlewarev1.HttpBodyLimits{
		MaxChunkBytes: min(limit, maxChunkBytes),
		IdleTimeout:   durationpb.New(idleTimeout),
	}
	if slices.Contains(permitted, wholeBody) {
		limits.MaxWholeBodyBytes = limit
	}
	return limits
}

func hasContentCoding(headers []*middlewarev1.HttpHeader) bool {
	for _, h := range headers {
		if !strings.EqualFold(h.GetName(), "content-encoding") {
			continue
		}
		for coding := range strings.SplitSeq(h.GetValue(), ",") {
			if !strings.EqualFold(strings.TrimSpace(coding), "identity") {
				return true
			}
		}
	}
	return false
}

// Evaluate runs one request exchange against a hook service the way a
// supervisor does and returns what OpenShell does with the request. It waits
// for the service to end the stream, so the error carries the status the
// service's handler returned. It also returns an error for a result OpenShell
// refuses: one out of order, a body mode that was not offered, diagnostics or
// mutations over its limits, a mutation without an operation or an on_existing
// action, or a write of a trailer the request did not send. Only WHOLE_BODY
// with an unchanged body is driven.
func Evaluate(ctx context.Context, c middlewarev1.HttpHooksClient, r Request) (Verdict, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if r.Token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+r.Token)
	}
	stream, err := c.EvaluateHttpRequestHook(ctx)
	if err != nil {
		return Verdict{}, fmt.Errorf("open the hook stream: %w", err)
	}
	x := &exchange{stream: stream}
	reason, err := x.run(r)
	if err != nil {
		return Verdict{}, err
	}
	if err := x.end(reason); err != nil {
		return Verdict{}, err
	}
	return x.verdict, nil
}

// exchange is the supervisor's half of one hook stream.
type exchange struct {
	stream  grpc.BidiStreamingClient[middlewarev1.HttpRequestHookEvent, middlewarev1.HttpRequestHookResult]
	verdict Verdict
}

// run drives the exchange to the stage's last result and returns the reason
// OpenShell ends the session with.
func (x *exchange) run(r Request) (middlewarev1.MiddlewareSessionEndReason, error) {
	if err := x.send(Preflight(r)); err != nil {
		return endNone, err
	}
	res, err := x.recv()
	if err != nil {
		return endNone, err
	}
	switch result := res.GetResult().(type) {
	case *middlewarev1.HttpRequestHookResult_Deny:
		return x.deny(result.Deny)
	case *middlewarev1.HttpRequestHookResult_PreflightResult:
		return x.preflightResult(r, result.PreflightResult)
	}
	return endNone, fmt.Errorf("first result is %T, want preflight_result or deny", res.GetResult())
}

func (x *exchange) preflightResult(r Request, pre *middlewarev1.HttpPreflightResult) (middlewarev1.MiddlewareSessionEndReason, error) {
	if err := x.diagnose(pre.GetDiagnostics()); err != nil {
		return endNone, fmt.Errorf("preflight_result: %w", err)
	}
	head, err := applyMutations(r.Headers, pre.GetHeaderMutations())
	if err != nil {
		return endNone, fmt.Errorf("preflight_result: %w", err)
	}
	x.verdict.HeaderMutations = pre.GetHeaderMutations()
	switch decision := pre.GetDecision().(type) {
	case *middlewarev1.HttpPreflightResult_ContinueWithoutBody:
		x.verdict.Headers, x.verdict.Trailers = head, slices.Clone(r.Trailers)
		return endSkipped, nil
	case *middlewarev1.HttpPreflightResult_Inspect:
		if err := checkInspect(decision.Inspect, r); err != nil {
			return endNone, err
		}
		return x.wholeBody(r, head)
	}
	return endNone, errors.New("preflight_result has no decision")
}

// checkInspect refuses the body modes OpenShell refuses, and a WHOLE_BODY cap
// the request's body is over, which OpenShell fails before the stage sees it.
func checkInspect(inspect *middlewarev1.HttpInspect, r Request) error {
	mode, ok := inspect.GetMode().(*middlewarev1.HttpInspect_WholeBody)
	if !ok {
		return fmt.Errorf("inspect selects %T, and this exchange drives WHOLE_BODY only", inspect.GetMode())
	}
	permitted, _ := bodyModes(r)
	maxBody := mode.WholeBody.GetMaxBodyBytes()
	switch {
	case !slices.Contains(permitted, wholeBody):
		return errors.New("inspect selects WHOLE_BODY, which was not offered")
	case maxBody == 0 || maxBody > r.Limit:
		return fmt.Errorf("inspect max_body_bytes %d is outside 1..%d", maxBody, r.Limit)
	case uint64(len(r.Body)) > maxBody:
		return fmt.Errorf("body of %d bytes is over the selected max_body_bytes %d", len(r.Body), maxBody)
	}
	return nil
}

func (x *exchange) wholeBody(r Request, head []*middlewarev1.HttpHeader) (middlewarev1.MiddlewareSessionEndReason, error) {
	begin := &middlewarev1.HttpRequestHookEvent{Event: &middlewarev1.HttpRequestHookEvent_Begin{
		Begin: &middlewarev1.HttpBegin{Headers: head},
	}}
	if err := x.send(begin); err != nil {
		return endNone, err
	}
	whole := &middlewarev1.HttpRequestHookEvent{Event: &middlewarev1.HttpRequestHookEvent_WholeBody{
		WholeBody: &middlewarev1.HttpWholeBody{Data: r.Body, Trailers: r.Trailers},
	}}
	if err := x.send(whole); err != nil {
		return endNone, err
	}
	res, err := x.recv()
	if err != nil {
		return endNone, err
	}
	switch result := res.GetResult().(type) {
	case *middlewarev1.HttpRequestHookResult_Deny:
		return x.deny(result.Deny)
	case *middlewarev1.HttpRequestHookResult_WholeBodyResult:
		return x.wholeBodyResult(result.WholeBodyResult, head, r.Trailers)
	}
	return endNone, fmt.Errorf("body result is %T, want whole_body_result or deny", res.GetResult())
}

func (x *exchange) wholeBodyResult(res *middlewarev1.HttpWholeBodyResult, head, trailers []*middlewarev1.HttpHeader) (
	middlewarev1.MiddlewareSessionEndReason, error) {
	if _, ok := res.GetBody().(*middlewarev1.HttpWholeBodyResult_Unchanged); !ok {
		return endNone, fmt.Errorf("whole_body_result body is %T, and this exchange forwards an unchanged body only", res.GetBody())
	}
	if err := x.diagnose(res.GetDiagnostics()); err != nil {
		return endNone, fmt.Errorf("whole_body_result: %w", err)
	}
	head, err := applyMutations(head, res.GetHeaderMutations())
	if err != nil {
		return endNone, fmt.Errorf("whole_body_result: %w", err)
	}
	trailers, err = applyTrailerMutations(trailers, res.GetTrailerMutations())
	if err != nil {
		return endNone, fmt.Errorf("whole_body_result trailers: %w", err)
	}
	x.verdict.HeaderMutations = append(x.verdict.HeaderMutations, res.GetHeaderMutations()...)
	x.verdict.TrailerMutations = res.GetTrailerMutations()
	x.verdict.Headers, x.verdict.Trailers = head, trailers
	return endNormal, nil
}

func (x *exchange) deny(d *middlewarev1.HttpDenial) (middlewarev1.MiddlewareSessionEndReason, error) {
	if err := x.diagnose(d.GetDiagnostics()); err != nil {
		return endNone, fmt.Errorf("deny: %w", err)
	}
	x.verdict.Denied = true
	x.verdict.HeaderMutations = nil
	return endDenial, nil
}

// diagnose keeps a result's diagnostics, and refuses those OpenShell fails the
// stage for.
func (x *exchange) diagnose(d *middlewarev1.MiddlewareDiagnostics) error {
	if err := checkDiagnostics(d); err != nil {
		return err
	}
	if d != nil {
		x.verdict.Diagnostics = append(x.verdict.Diagnostics, d)
	}
	return nil
}

// checkDiagnostics applies OpenShell's limits on one result's diagnostics.
func checkDiagnostics(d *middlewarev1.MiddlewareDiagnostics) error {
	switch {
	case len(d.GetReason()) > maxReasonBytes:
		return fmt.Errorf("diagnostics reason of %d bytes is over %d", len(d.GetReason()), maxReasonBytes)
	case d.GetReasonCode() != "" && !stableCode(d.GetReasonCode()):
		return fmt.Errorf("diagnostics reason code %q is not a lowercase code of at most %d bytes", d.GetReasonCode(), maxReasonCodeBytes)
	case len(d.GetFindings()) > maxFindings:
		return fmt.Errorf("diagnostics carry %d findings, over %d", len(d.GetFindings()), maxFindings)
	case len(d.GetMetadata()) > maxMetadataEntries:
		return fmt.Errorf("diagnostics carry %d metadata entries, over %d", len(d.GetMetadata()), maxMetadataEntries)
	}
	for _, f := range d.GetFindings() {
		if size := proto.Size(f); size > maxFindingBytes {
			return fmt.Errorf("diagnostics finding %q of %d bytes is over %d", f.GetType(), size, maxFindingBytes)
		}
	}
	size := 0
	for key, value := range d.GetMetadata() {
		size += len(key) + len(value)
	}
	if size > maxMetadataBytes {
		return fmt.Errorf("diagnostics metadata of %d bytes is over %d", size, maxMetadataBytes)
	}
	return nil
}

// stableCode reports whether code follows OpenShell's reason code grammar: a
// lowercase ASCII letter, then lowercase letters, digits and underscores.
func stableCode(code string) bool {
	if code == "" || len(code) > maxReasonCodeBytes || code[0] < 'a' || code[0] > 'z' {
		return false
	}
	for _, b := range []byte(code) {
		if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '_' {
			return false
		}
	}
	return true
}

// end reports reason to the service, closes the supervisor's half and reads
// the stream to its end.
func (x *exchange) end(reason middlewarev1.MiddlewareSessionEndReason) error {
	sessionEnd := &middlewarev1.HttpRequestHookEvent{Event: &middlewarev1.HttpRequestHookEvent_SessionEnd{
		SessionEnd: &middlewarev1.MiddlewareSessionEnd{Reason: reason},
	}}
	if err := x.send(sessionEnd); err != nil {
		return err
	}
	if err := x.stream.CloseSend(); err != nil {
		return fmt.Errorf("close the event stream: %w", err)
	}
	res, err := x.stream.Recv()
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return fmt.Errorf("stream ended: %w", err)
	}
	return fmt.Errorf("result %T after the stage's last result", res.GetResult())
}

func (x *exchange) send(ev *middlewarev1.HttpRequestHookEvent) error {
	// gRPC reports a stream the service already ended as io.EOF; Recv then
	// returns the status that ended it.
	if err := x.stream.Send(ev); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("send %T: %w", ev.GetEvent(), err)
	}
	return nil
}

func (x *exchange) recv() (*middlewarev1.HttpRequestHookResult, error) {
	res, err := x.stream.Recv()
	switch {
	case errors.Is(err, io.EOF):
		return nil, errors.New("the service ended the stream before its result")
	case err != nil:
		return nil, fmt.Errorf("receive a result: %w", err)
	}
	x.verdict.Results = append(x.verdict.Results, res)
	return res, nil
}

// applyMutations returns head after one result's mutations, applied in order
// by OpenShell's rules: names match without regard to case, a write to an
// absent name adds it, and a write to a present one follows its on_existing
// action. It refuses a mutation without an operation, a write without a known
// action, and more mutations or more name and value bytes than OpenShell
// accepts in one result. The names OpenShell protects are not modeled.
func applyMutations(head []*middlewarev1.HttpHeader, mutations []*middlewarev1.HeaderMutation) ([]*middlewarev1.HttpHeader, error) {
	if len(mutations) > maxMutations {
		return nil, fmt.Errorf("%d header mutations are over %d", len(mutations), maxMutations)
	}
	out := slices.Clone(head)
	size := 0
	for _, m := range mutations {
		switch op := m.GetOperation().(type) {
		case *middlewarev1.HeaderMutation_Write:
			size += len(op.Write.GetName()) + len(op.Write.GetValue())
			var err error
			if out, err = writeHeader(out, op.Write); err != nil {
				return nil, err
			}
		case *middlewarev1.HeaderMutation_Remove:
			size += len(op.Remove.GetName())
			out = withoutHeader(out, op.Remove.GetName())
		default:
			return nil, errors.New("header mutation has no operation")
		}
		if size > maxMutationBytes {
			return nil, fmt.Errorf("header mutations of %d name and value bytes are over %d", size, maxMutationBytes)
		}
	}
	return out, nil
}

// applyTrailerMutations is applyMutations for a request's trailers, where
// OpenShell also refuses a write of a name the request did not send.
func applyTrailerMutations(trailers []*middlewarev1.HttpHeader, mutations []*middlewarev1.HeaderMutation) (
	[]*middlewarev1.HttpHeader, error) {
	for _, m := range mutations {
		if w := m.GetWrite(); w != nil && !slices.ContainsFunc(trailers, named(w.GetName())) {
			return nil, fmt.Errorf("write of trailer %q, which the request did not send", w.GetName())
		}
	}
	return applyMutations(trailers, mutations)
}

func writeHeader(head []*middlewarev1.HttpHeader, w *middlewarev1.WriteHeader) ([]*middlewarev1.HttpHeader, error) {
	written := &middlewarev1.HttpHeader{Name: strings.ToLower(w.GetName()), Value: w.GetValue()}
	switch w.GetOnExisting() {
	case middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_APPEND:
		return append(head, written), nil
	case middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_OVERWRITE:
		return append(withoutHeader(head, w.GetName()), written), nil
	case middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_SKIP:
		if slices.ContainsFunc(head, named(w.GetName())) {
			return head, nil
		}
		return append(head, written), nil
	case middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_UNSPECIFIED:
		return nil, fmt.Errorf("write of %q has no on_existing action", w.GetName())
	}
	return nil, fmt.Errorf("write of %q has unknown on_existing action %d", w.GetName(), w.GetOnExisting())
}

func withoutHeader(head []*middlewarev1.HttpHeader, name string) []*middlewarev1.HttpHeader {
	return slices.DeleteFunc(head, named(name))
}

func named(name string) func(*middlewarev1.HttpHeader) bool {
	return func(h *middlewarev1.HttpHeader) bool { return strings.EqualFold(h.GetName(), name) }
}
