package middleware

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentnameservice/ans-sdk-go/pop"
	"github.com/agentnameservice/ans-sdk-go/verify/scitt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/agentnameservice/ans-openshell/gen/openshell/extensionv1"
	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/extauth"
	"github.com/agentnameservice/ans-openshell/internal/identity"
	"github.com/agentnameservice/ans-openshell/internal/vetting"
)

// Manifest identity and the protocol contract this service negotiates.
const (
	// ManifestName is the diagnostic service name in the manifest.
	ManifestName = "ans-openshell-middleware"
	// ImplementationName identifies this implementation to the gateway.
	ImplementationName = "agentnameservice/ans-openshell"
	// CapabilityContract is the supervisor-middleware contract capability.
	CapabilityContract = "openshell.supervisor-middleware.contract"
	// CapabilityHTTPHooks is the HTTP hooks capability. OpenShell calls a
	// service that requires it on HttpHooks, and has it from v0.1.9.
	CapabilityHTTPHooks = "openshell.supervisor-middleware.http-hooks"
	// ProtocolMajor and ProtocolMinor form the supported protocol version.
	ProtocolMajor uint32 = 1
	ProtocolMinor uint32 = 0
)

// Defaults applied by NewService to zero Config fields.
const (
	// DefaultMaxPayloadBytes is OpenShell's 4 MiB platform cap on request
	// bodies.
	DefaultMaxPayloadBytes uint64 = 4 << 20
	// DefaultVettingBudget bounds the wait for an in-flight destination lookup
	// under require_registered.
	DefaultVettingBudget = 150 * time.Millisecond
)

// Finding attributes.
const (
	findingCount   uint32 = 1
	confidenceHigh        = "high"
	confidenceLow         = "low"
	severityInfo          = "info"
	severityLow           = "low"
	severityMedium        = "medium"
)

// Config tunes the service.
type Config struct {
	// Audience is the exact JWT audience this service verifies on inbound
	// calls; it is returned as expected_audience so the gateway refuses a
	// mis-registered service.
	Audience string
	// MaxPayloadBytes is the largest request body the binding accepts. Zero
	// selects DefaultMaxPayloadBytes.
	MaxPayloadBytes uint64
	// RequestTimeout, when positive, is advertised as the binding's
	// request_timeout (OpenShell accepts 10ms to 30s).
	RequestTimeout time.Duration
	// ImplementationVersion is the build version reported for diagnostics.
	ImplementationVersion string
	// VettingBudget bounds the wait for an in-flight destination lookup under
	// require_registered; observe never waits. Zero selects
	// DefaultVettingBudget.
	VettingBudget time.Duration
	// RequireAuthenticatedCaller denies evaluations that carry no
	// authenticated caller. Set it whenever extension authentication is on;
	// leave it off only with allow_insecure_no_auth.
	RequireAuthenticatedCaller bool
}

func (c Config) withDefaults() Config {
	if c.MaxPayloadBytes == 0 {
		c.MaxPayloadBytes = DefaultMaxPayloadBytes
	}
	if c.VettingBudget <= 0 {
		c.VettingBudget = DefaultVettingBudget
	}
	return c
}

type settings struct {
	now func() time.Time
}

// Option adjusts a Service.
type Option func(*settings)

// WithClock replaces the wall clock that ages a request exchange.
func WithClock(now func() time.Time) Option {
	return func(s *settings) { s.now = now }
}

// IdentityLookup resolves the identity a policy names.
type IdentityLookup interface {
	Identity(name string) (*identity.Identity, bool)
}

// Service implements the manifest and policy validation RPCs of
// openshell.middleware.v1.SupervisorMiddleware and the request hook of
// openshell.middleware.v1.HttpHooks. Every other RPC of the two services
// answers Unimplemented, and the manifest binds none of them.
type Service struct {
	middlewarev1.UnimplementedSupervisorMiddlewareServer
	middlewarev1.UnimplementedHttpHooksServer
	ids   IdentityLookup
	authz IdentityAuthorizer
	vet   vetting.Verifier
	cfg   Config
	log   *slog.Logger
	now   func() time.Time
}

// NewService builds the service. vet may be nil when destination vetting is not
// configured; policies then may not set destination_policy. A nil logger
// discards.
func NewService(ids IdentityLookup, authz IdentityAuthorizer, vet vetting.Verifier, cfg Config, logger *slog.Logger,
	opts ...Option) *Service {
	if ids == nil {
		panic("middleware.NewService: nil IdentityLookup")
	}
	if authz == nil {
		panic("middleware.NewService: nil IdentityAuthorizer")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	set := settings{now: time.Now}
	for _, opt := range opts {
		opt(&set)
	}
	return &Service{ids: ids, authz: authz, vet: vet, cfg: cfg.withDefaults(), log: logger, now: set.now}
}

// Register registers the two gRPC services s serves on r.
func (s *Service) Register(r grpc.ServiceRegistrar) {
	middlewarev1.RegisterSupervisorMiddlewareServer(r, s)
	middlewarev1.RegisterHttpHooksServer(r, s)
}

// Describe negotiates the protocol with the caller, a gateway or a sandbox
// supervisor, and returns the manifest: one HTTP_REQUEST binding at
// PRE_CREDENTIALS, served over HTTP hooks. A caller on another major protocol
// version, one requiring a capability this service lacks, or one without HTTP
// hooks gets FailedPrecondition.
func (s *Service) Describe(ctx context.Context,
	req *middlewarev1.MiddlewareDescribeRequest) (*middlewarev1.MiddlewareManifest, error) {
	gw := req.GetGateway()
	attrs := callerAttrs(ctx)
	attrs = append(attrs, slog.String("gateway", gw.GetImplementationName()),
		slog.String("gateway_version", gw.GetImplementationVersion()))
	if err := negotiate(gw); err != nil {
		attrs = append(attrs, slog.String("reason", err.Error()))
		s.log.LogAttrs(ctx, slog.LevelWarn, "describe rejected", attrs...)
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	s.log.LogAttrs(ctx, slog.LevelInfo, "describe", attrs...)
	binding := &middlewarev1.MiddlewareBinding{
		Operation:       middlewarev1.SupervisorMiddlewareOperation_SUPERVISOR_MIDDLEWARE_OPERATION_HTTP_REQUEST,
		Phase:           middlewarev1.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS,
		MaxPayloadBytes: s.cfg.MaxPayloadBytes,
	}
	if s.cfg.RequestTimeout > 0 {
		binding.RequestTimeout = durationpb.New(s.cfg.RequestTimeout)
	}
	return &middlewarev1.MiddlewareManifest{
		Name:             ManifestName,
		ServiceVersion:   s.cfg.ImplementationVersion,
		Bindings:         []*middlewarev1.MiddlewareBinding{binding},
		ExpectedAudience: s.cfg.Audience,
		Extension: &extensionv1.PeerMetadata{
			ProtocolVersion:       &extensionv1.ProtocolVersion{Major: ProtocolMajor, Minor: ProtocolMinor},
			ImplementationName:    ImplementationName,
			ImplementationVersion: s.cfg.ImplementationVersion,
			SupportedCapabilities: capabilities(),
			RequiredCapabilities:  capabilities(),
		},
	}, nil
}

// capabilities are what this service supports and, equally, what it requires
// of its peer: OpenShell selects HTTP hooks only for a service that requires
// them.
func capabilities() []string {
	return []string{CapabilityContract, CapabilityHTTPHooks}
}

// negotiate checks a peer against this service: the same major protocol
// version, nothing required that this service lacks, and support for
// everything this service requires.
func negotiate(gw *extensionv1.PeerMetadata) error {
	if major := gw.GetProtocolVersion().GetMajor(); major != ProtocolMajor {
		return fmt.Errorf("gateway protocol version %d.%d is not supported (want %d.x)",
			major, gw.GetProtocolVersion().GetMinor(), ProtocolMajor)
	}
	own := capabilities()
	for _, c := range gw.GetRequiredCapabilities() {
		if !slices.Contains(own, c) {
			return fmt.Errorf("gateway requires capability %q, which this middleware does not support", c)
		}
	}
	for _, c := range own {
		if slices.Contains(gw.GetSupportedCapabilities(), c) {
			continue
		}
		if c == CapabilityHTTPHooks {
			return fmt.Errorf("gateway does not support capability %q; this middleware needs OpenShell v0.1.9 or later", c)
		}
		return fmt.Errorf("gateway does not support capability %q, which this middleware requires", c)
	}
	return nil
}

// ValidateConfig checks a policy's config block when the policy is created:
// unknown keys, unknown mode or destination_policy values, a sign policy
// without a known identity, a strip policy naming one, or a destination
// policy without vetting configured are invalid. An absent config struct is
// InvalidArgument.
func (s *Service) ValidateConfig(ctx context.Context,
	req *middlewarev1.ValidateConfigRequest) (*middlewarev1.ValidateConfigResponse, error) {
	if req.GetConfig() == nil {
		return nil, status.Error(codes.InvalidArgument, "config is required")
	}
	p, err := s.parsePolicy(req.GetConfig())
	if err == nil && p.Mode == ModeSign {
		if _, ok := s.ids.Identity(p.Identity); !ok {
			err = fmt.Errorf("unknown identity %q", p.Identity)
		}
	}
	if err != nil {
		s.log.InfoContext(ctx, "policy config rejected", "middleware", req.GetMiddlewareName(), "reason", err.Error())
		return &middlewarev1.ValidateConfigResponse{Valid: false, Reason: err.Error()}, nil
	}
	return &middlewarev1.ValidateConfigResponse{Valid: true}, nil
}

// parsePolicy parses cfg and checks its shape against this service: sign needs
// an identity name, strip must not name one, and a destination policy needs
// a vetting verifier.
func (s *Service) parsePolicy(cfg *structpb.Struct) (PolicyConfig, error) {
	p, err := ParsePolicy(cfg)
	if err != nil {
		return PolicyConfig{}, err
	}
	if p.Mode == ModeSign && p.Identity == "" {
		return PolicyConfig{}, errors.New("identity is required in sign mode")
	}
	if p.Mode == ModeStrip && p.Identity != "" {
		return PolicyConfig{}, errors.New("identity must not be set in strip mode")
	}
	if p.DestinationPolicy != vetting.ModeOff && s.vet == nil {
		return PolicyConfig{}, fmt.Errorf("destination_policy %s requires destination vetting, which is not configured",
			p.DestinationPolicy)
	}
	return p, nil
}

const rewriteUnsupportedReason = "credential placeholders in a signed body or path require signing after credential rewriting"

// headInput is what a request decision reads before the body arrives.
type headInput struct {
	phase  middlewarev1.SupervisorMiddlewarePhase
	reqCtx *middlewarev1.RequestContext
	config *structpb.Struct
	target *middlewarev1.HttpRequestTarget
}

// signPlan is what an admitted request still needs once its body is known: id
// signs method and url. The zero plan signs nothing.
type signPlan struct {
	id          *identity.Identity
	method, url string
}

func (p signPlan) signs() bool { return p.id != nil }

// decideHead admits or denies a request from its head alone. It records
// findings, metadata and a strip policy's header removals in out, and keeps
// the destination finding there on a denial. A strip policy and a denial
// return the zero plan.
func (s *Service) decideHead(ctx context.Context, in headInput, out *outcome) (signPlan, *denial) {
	if in.phase != middlewarev1.SupervisorMiddlewarePhase_SUPERVISOR_MIDDLEWARE_PHASE_PRE_CREDENTIALS {
		return signPlan{}, &denial{ReasonUnsupportedPhase, "phase " + in.phase.String() + " is not bound; only PRE_CREDENTIALS is"}
	}
	sandboxID := in.reqCtx.GetSandboxId()
	if d := checkCaller(ctx, sandboxID, s.cfg.RequireAuthenticatedCaller); d != nil {
		return signPlan{}, d
	}
	policy, err := s.parsePolicy(in.config)
	if err != nil {
		return signPlan{}, &denial{ReasonPolicyInvalid, "policy config: " + err.Error()}
	}
	method, url, err := requestTarget(in.target)
	if err != nil {
		return signPlan{}, &denial{ReasonTargetInvalid, err.Error()}
	}
	if policy.DestinationPolicy != vetting.ModeOff {
		if d := s.vetDestination(ctx, policy.DestinationPolicy, in.target.GetHost(), out); d != nil {
			return signPlan{}, d
		}
	}
	if policy.Mode == ModeStrip {
		out.strip()
		return signPlan{}, nil
	}
	id, ok := s.ids.Identity(policy.Identity)
	if !ok {
		return signPlan{}, &denial{ReasonIdentityUnknown, fmt.Sprintf("identity %q is not configured", policy.Identity)}
	}
	if !s.authz.Allows(sandboxID, policy.Identity) {
		return signPlan{}, &denial{ReasonIdentityUnauthorized, "sandbox is not authorized to use the selected identity"}
	}
	if containsCredentialMarker([]byte(in.target.GetPath())) {
		return signPlan{}, &denial{ReasonRequestRewriteUnsupported, rewriteUnsupportedReason}
	}
	return signPlan{id: id, method: method, url: url}, nil
}

// signBody signs the request admitted by plan, binding body, and records the
// identity header writes in out. A denial records nothing.
func (s *Service) signBody(ctx context.Context, plan signPlan, body []byte, out *outcome) *denial {
	if containsCredentialMarker(body) {
		return &denial{ReasonRequestRewriteUnsupported, rewriteUnsupportedReason}
	}
	return s.attach(ctx, plan.id, plan.method, plan.url, body, out)
}

const wholeBody = middlewarev1.HttpBodyMode_HTTP_BODY_MODE_WHOLE_BODY

// bodyOffer is what OpenShell offers a stage for a request's body.
type bodyOffer struct {
	permitted   []middlewarev1.HttpBodyMode
	unavailable []*middlewarev1.HttpBodyModeUnavailable
	limits      *middlewarev1.HttpBodyLimits
	// declared is the request's declared body length; nil when it has none.
	declared *uint64
}

// decideBody returns the largest whole body a signed request may hand over:
// the smaller of OpenShell's limit and this service's. The proof binds the
// body's digest, so it denies a request OpenShell offers no whole body for,
// and one whose declared length is over that limit.
func (s *Service) decideBody(offer bodyOffer) (uint64, *denial) {
	maxBody := min(offer.limits.GetMaxWholeBodyBytes(), s.cfg.MaxPayloadBytes)
	switch {
	case !slices.Contains(offer.permitted, wholeBody) || maxBody == 0:
		return 0, &denial{withheldCode(offer.unavailable), "no whole request body to sign: " + s.describeOffer(offer)}
	case offer.declared != nil && *offer.declared > maxBody:
		return 0, &denial{ReasonBodyOverLimit, "declared request body is over the limit: " + s.describeOffer(offer)}
	}
	return maxBody, nil
}

// withheldCode is the reason code for OpenShell's reason to withhold the whole
// body.
func withheldCode(unavailable []*middlewarev1.HttpBodyModeUnavailable) string {
	const (
		encoded   = middlewarev1.HttpBodyUnavailableReason_HTTP_BODY_UNAVAILABLE_REASON_ENCODED
		overLimit = middlewarev1.HttpBodyUnavailableReason_HTTP_BODY_UNAVAILABLE_REASON_OVER_LIMIT
	)
	for _, u := range unavailable {
		if u.GetMode() != wholeBody {
			continue
		}
		if u.GetReason() == encoded {
			return ReasonBodyEncoded
		}
		if u.GetReason() == overLimit {
			return ReasonBodyOverLimit
		}
	}
	return ReasonBodyUnavailable
}

// describeOffer renders offer for a denial's reason: the modes OpenShell
// withheld and why, the declared length and both limits.
func (s *Service) describeOffer(offer bodyOffer) string {
	withheld := make([]string, 0, len(offer.unavailable))
	for _, u := range offer.unavailable {
		withheld = append(withheld, enumName(u.GetMode(), "HTTP_BODY_MODE_")+"="+
			enumName(u.GetReason(), "HTTP_BODY_UNAVAILABLE_REASON_"))
	}
	declared := "unknown"
	if offer.declared != nil {
		declared = strconv.FormatUint(*offer.declared, 10)
	}
	return fmt.Sprintf("withheld [%s], declared length %s, OpenShell whole body limit %d, service limit %d",
		strings.Join(withheld, " "), declared, offer.limits.GetMaxWholeBodyBytes(), s.cfg.MaxPayloadBytes)
}

// enumName is a protobuf enum value's name without its type prefix, in lower
// case.
func enumName(value fmt.Stringer, prefix string) string {
	return strings.ToLower(strings.TrimPrefix(value.String(), prefix))
}

// denialLevel separates expected policy outcomes (INFO) from denials that mean
// the service, its dependencies or its registration are broken (WARN).
func denialLevel(code string) slog.Level {
	switch code {
	case ReasonSignFailed, ReasonStatusTokenUnavailable, ReasonReceiptUnavailable, ReasonIdentityUnknown, ReasonPolicyInvalid,
		ReasonBodyUnavailable:
		return slog.LevelWarn
	}
	return slog.LevelInfo
}

// callerAttrs names the authenticated caller in a log line. An unauthenticated
// call has none.
func callerAttrs(ctx context.Context) []slog.Attr {
	c, ok := extauth.CallerFromContext(ctx)
	if !ok {
		return nil
	}
	return []slog.Attr{slog.String("caller_kind", string(c.Kind)), slog.String("sandbox_id", c.SandboxID)}
}

// checkCaller binds the evaluation to its caller: only a sandbox supervisor
// evaluates requests, and only for the sandbox its credential was minted for.
// An unauthenticated call is denied when the service requires authentication
// and otherwise carries no binding to check (insecure transport mode).
func checkCaller(ctx context.Context, sandboxID string, require bool) *denial {
	c, ok := extauth.CallerFromContext(ctx)
	if !ok {
		if require {
			return &denial{ReasonCallerUnauthenticated, "no authenticated caller on an evaluation"}
		}
		return nil
	}
	if c.Kind != extauth.CallerSupervisor {
		return &denial{ReasonCallerNotSupervisor, fmt.Sprintf("caller kind %q may not evaluate requests", c.Kind)}
	}
	if c.SandboxID != sandboxID {
		return &denial{ReasonCallerSandboxMismatch,
			fmt.Sprintf("supervisor credential is for sandbox %q but the request context names %q", c.SandboxID, sandboxID)}
	}
	return nil
}

// requestTarget returns the method and bound URL of the target.
func requestTarget(t *middlewarev1.HttpRequestTarget) (string, string, error) {
	if t.GetMethod() == "" {
		return "", "", errors.New("target method is required")
	}
	target, err := TargetURL(t)
	if err != nil {
		return "", "", err
	}
	return t.GetMethod(), target, nil
}

// vetDestination records the host's verdict as a finding and denies when the
// policy mode says so. Only require_registered waits for an in-flight lookup.
func (s *Service) vetDestination(ctx context.Context, mode vetting.Mode, host string, out *outcome) *denial {
	var wait time.Duration
	if mode == vetting.ModeRequire {
		wait = s.cfg.VettingBudget
	}
	v := s.vet.Lookup(ctx, host, wait)
	label := v.Status.String()
	out.finding(FindingDestinationPrefix+label, "ANS destination "+label, destinationConfidence(v.Status), destinationSeverity(v.Status))
	out.meta(MetadataDestinationStatus, label)
	if d := vetting.Decide(mode, v); d.Deny {
		return &denial{d.ReasonCode, fmt.Sprintf("destination %s is %s under %s: %s", host, label, mode, v.Detail)}
	}
	return nil
}

// attach signs the request as id and writes the three identity headers with
// OVERWRITE, so nothing the workload sent under those names survives.
func (s *Service) attach(ctx context.Context, id *identity.Identity, method, target string, body []byte,
	out *outcome) *denial {
	arts := id.Artifacts().Current()
	if arts.StatusTokenBase64 == "" {
		return &denial{ReasonStatusTokenUnavailable, fmt.Sprintf("identity %q has no unexpired status token", id.Name())}
	}
	if arts.ReceiptBase64 == "" {
		return &denial{ReasonReceiptUnavailable, fmt.Sprintf("identity %q has no receipt", id.Name())}
	}
	proof, err := id.Signer().Sign(ctx, method, target, sha256.Sum256(body))
	if err != nil {
		return &denial{ReasonSignFailed, fmt.Sprintf("identity %q: sign: %v", id.Name(), err)}
	}
	out.write(pop.DPoPHeader, proof)
	out.write(scitt.HeaderReceipt, arts.ReceiptBase64)
	out.write(scitt.HeaderStatusToken, arts.StatusTokenBase64)
	out.finding(FindingIdentityAttached, "ANS identity attached", confidenceHigh, severityInfo)
	out.meta(MetadataIdentity, id.Name())
	out.meta(MetadataAnsName, id.AnsName())
	out.meta(MetadataAgentID, id.AgentID())
	return nil
}

func destinationSeverity(st vetting.Status) string {
	switch st {
	case vetting.StatusRegistered, vetting.StatusExempt:
		return severityInfo
	case vetting.StatusUnknown, vetting.StatusError:
		return severityLow
	case vetting.StatusUnregistered, vetting.StatusRevoked, vetting.StatusUntrustedTL, vetting.StatusBelowThreshold:
		return severityMedium
	}
	return severityMedium
}

func destinationConfidence(st vetting.Status) string {
	if st == vetting.StatusUnknown || st == vetting.StatusError {
		return confidenceLow
	}
	return confidenceHigh
}

// denial is a fail-closed decision: the stable reason code OpenShell may relay
// and the free-text reason, which only this service's log carries.
type denial struct {
	code   string
	reason string
}

// outcome accumulates the findings, metadata and header mutations of one step
// of a request decision.
type outcome struct {
	findings  []*middlewarev1.Finding
	metadata  map[string]string
	mutations []*middlewarev1.HeaderMutation
}

func (o *outcome) finding(typ, label, confidence, severity string) {
	o.findings = append(o.findings, &middlewarev1.Finding{
		Type: typ, Label: label, Count: findingCount, Confidence: confidence, Severity: severity,
	})
}

func (o *outcome) meta(key, value string) {
	if o.metadata == nil {
		o.metadata = make(map[string]string)
	}
	o.metadata[key] = value
}

func (o *outcome) write(name, value string) {
	o.mutations = append(o.mutations, &middlewarev1.HeaderMutation{
		Operation: &middlewarev1.HeaderMutation_Write{Write: &middlewarev1.WriteHeader{
			Name:       name,
			Value:      value,
			OnExisting: middlewarev1.ExistingHeaderAction_EXISTING_HEADER_ACTION_OVERWRITE,
		}},
	})
}

// strip removes the identity headers and records the finding.
func (o *outcome) strip() {
	o.mutations = append(o.mutations, identityHeaderRemovals()...)
	o.finding(FindingIdentityStripped, "ANS identity headers stripped", confidenceHigh, severityInfo)
}

// diagnostics renders what the step recorded for the result that ends it, and
// nil when it recorded nothing.
func (o *outcome) diagnostics() *middlewarev1.MiddlewareDiagnostics {
	if len(o.findings) == 0 && len(o.metadata) == 0 {
		return nil
	}
	return &middlewarev1.MiddlewareDiagnostics{Findings: o.findings, Metadata: o.metadata}
}

// identityHeaderRemovals removes the three headers that carry an ANS identity.
func identityHeaderRemovals() []*middlewarev1.HeaderMutation {
	names := []string{pop.DPoPHeader, scitt.HeaderReceipt, scitt.HeaderStatusToken}
	removals := make([]*middlewarev1.HeaderMutation, 0, len(names))
	for _, name := range names {
		removals = append(removals, &middlewarev1.HeaderMutation{
			Operation: &middlewarev1.HeaderMutation_Remove{Remove: &middlewarev1.RemoveHeader{Name: name}},
		})
	}
	return removals
}
