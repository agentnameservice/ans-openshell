package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/hooktest"
	"github.com/agentnameservice/ans-openshell/internal/middleware"
	"github.com/agentnameservice/ans-openshell/internal/vetting"
)

// identityHeaderCount is DPoP, X-SCITT-Receipt and X-ANS-Status-Token.
const identityHeaderCount = 3

func (d *demo) run(ctx context.Context) error {
	token := d.supervisorToken(sandboxID)
	signPolicy := map[string]string{"mode": "sign", "identity": identityKey}
	call := outbound{method: http.MethodPost, path: "/v1/tasks", body: `{"task":"settle invoice 42"}`, forged: true}

	d.section("1. Signed request")
	v, err := d.evaluate(ctx, token, signPolicy, call)
	if err != nil {
		return err
	}
	d.check("middleware signs the request over its whole body and replaces the forged identity headers",
		!v.Denied && exchange(v) == "inspect>whole_body_result" && writes(v) == identityHeaderCount && forgedLeft(v) == 0,
		fmt.Sprintf("exchange=%s writes=%d forged_left=%d findings=%s", exchange(v), writes(v), forgedLeft(v), findings(v)))
	for _, m := range v.HeaderMutations {
		if w := m.GetWrite(); w != nil {
			d.sayf("%-19s %s (%d bytes)", w.GetName(), w.GetOnExisting(), len(w.GetValue()))
		}
	}
	code, body, err := d.forward(ctx, call, v.Headers, call.body)
	if err != nil {
		return err
	}
	d.check("callee authenticates the sandboxed agent", code == http.StatusOK && strings.Contains(body, ansName),
		fmt.Sprintf("status=%d body=%s", code, body))

	d.section("2. Replay, tampering, no identity")
	code, _, err = d.forward(ctx, call, v.Headers, call.body)
	if err != nil {
		return err
	}
	d.check("replaying the same proof is rejected", code == http.StatusUnauthorized, fmt.Sprintf("status=%d", code))
	fresh, err := d.evaluate(ctx, token, signPolicy, call)
	if err != nil {
		return err
	}
	code, _, err = d.forward(ctx, call, fresh.Headers, `{"task":"settle invoice 43"}`)
	if err != nil {
		return err
	}
	d.check("a body changed after signing is rejected", !fresh.Denied && code == http.StatusUnauthorized,
		fmt.Sprintf("exchange=%s status=%d", exchange(fresh), code))
	unsigned := call
	unsigned.forged = false
	code, _, err = d.forward(ctx, unsigned, unsigned.head(), unsigned.body)
	if err != nil {
		return err
	}
	d.check("an unsigned request is rejected", code == http.StatusUnauthorized, fmt.Sprintf("status=%d", code))

	if err := d.bodyScenarios(ctx, token, signPolicy, call); err != nil {
		return err
	}
	if err := d.policyScenarios(ctx, token, call); err != nil {
		return err
	}
	d.authScenarios(ctx, signPolicy, call)
	return d.summary()
}

func (d *demo) bodyScenarios(ctx context.Context, token string, policy map[string]string, call outbound) error {
	d.section("3. Request bodies")
	bodyless := outbound{method: http.MethodGet, path: "/v1/tasks/42"}
	v, err := d.evaluate(ctx, token, policy, bodyless)
	if err != nil {
		return err
	}
	code, body, err := d.forward(ctx, bodyless, v.Headers, bodyless.body)
	if err != nil {
		return err
	}
	d.check("a request with no body is signed and the callee authenticates it",
		!v.Denied && code == http.StatusOK && strings.Contains(body, ansName),
		fmt.Sprintf("exchange=%s status=%d", exchange(v), code))

	encoded := call
	encoded.encoding = "gzip"
	v, err = d.evaluate(ctx, token, policy, encoded)
	if err != nil {
		return err
	}
	d.check("a body with a content coding is denied from the head alone",
		v.Denied && v.ReasonCode() == middleware.ReasonBodyEncoded && len(v.Results) == 1,
		fmt.Sprintf("exchange=%s reason_code=%s", exchange(v), v.ReasonCode()))
	return nil
}

func (d *demo) policyScenarios(ctx context.Context, token string, call outbound) error {
	d.section("4. Policy modes")
	v, err := d.evaluate(ctx, token, map[string]string{"mode": "strip"}, call)
	if err != nil {
		return err
	}
	d.check("strip mode removes the forged identity headers from the head alone",
		!v.Denied && exchange(v) == "continue_without_body" && removes(v) == identityHeaderCount && forgedLeft(v) == 0,
		fmt.Sprintf("exchange=%s removes=%d forged_left=%d", exchange(v), removes(v), forgedLeft(v)))

	v, err = d.evaluate(ctx, token, map[string]string{"identity": staleKey}, call)
	if err != nil {
		return err
	}
	d.check("another configured identity is not authorized for this sandbox",
		v.Denied && v.ReasonCode() == middleware.ReasonIdentityUnauthorized,
		fmt.Sprintf("exchange=%s reason_code=%s", exchange(v), v.ReasonCode()))

	v, err = d.evaluate(ctx, token, map[string]string{"identity": identityKey, "destination_policy": "require_registered"}, call)
	if err != nil {
		return err
	}
	d.check("require_registered denies an unregistered destination",
		v.Denied && v.ReasonCode() == vetting.ReasonUnregistered,
		fmt.Sprintf("exchange=%s reason_code=%s", exchange(v), v.ReasonCode()))

	v, err = d.evaluate(ctx, token, map[string]string{"identity": identityKey, "destination_policy": "observe"}, call)
	if err != nil {
		return err
	}
	d.check("observe allows and records the destination finding",
		!v.Denied && strings.Contains(findings(v), "ans_destination_unregistered"),
		fmt.Sprintf("exchange=%s findings=%s", exchange(v), findings(v)))
	return nil
}

func (d *demo) authScenarios(ctx context.Context, policy map[string]string, call outbound) {
	d.section("5. Caller authentication")
	v, err := d.evaluate(ctx, d.supervisorToken("sb-other"), policy, call)
	d.check("a supervisor credential for another sandbox is denied",
		err == nil && v.Denied && v.ReasonCode() == middleware.ReasonCallerSandboxMismatch,
		fmt.Sprintf("err=%v reason_code=%s", err, v.ReasonCode()))
	_, err = d.evaluate(ctx, "", policy, call)
	d.check("a call without a gateway credential is unauthenticated",
		status.Code(err) == codes.Unauthenticated, fmt.Sprintf("grpc code=%s", status.Code(err)))
}

func (d *demo) summary() error {
	d.section("Summary")
	if d.failures > 0 {
		return fmt.Errorf("%d expectation(s) failed", d.failures)
	}
	d.sayf("all expectations held")
	return nil
}

// exchange names the results the middleware answered an exchange with, in
// order.
func exchange(v hooktest.Verdict) string {
	names := make([]string, 0, len(v.Results))
	for _, res := range v.Results {
		switch {
		case res.GetDeny() != nil:
			names = append(names, "deny")
		case res.GetWholeBodyResult() != nil:
			names = append(names, "whole_body_result")
		case res.GetPreflightResult().GetInspect() != nil:
			names = append(names, "inspect")
		case res.GetPreflightResult().GetContinueWithoutBody() != nil:
			names = append(names, "continue_without_body")
		}
	}
	return strings.Join(names, ">")
}

func findings(v hooktest.Verdict) string {
	types := v.FindingTypes()
	if len(types) == 0 {
		return "-"
	}
	return strings.Join(types, ",")
}

func writes(v hooktest.Verdict) int {
	return count(v.HeaderMutations, func(m *middlewarev1.HeaderMutation) bool { return m.GetWrite() != nil })
}

func removes(v hooktest.Verdict) int {
	return count(v.HeaderMutations, func(m *middlewarev1.HeaderMutation) bool { return m.GetRemove() != nil })
}

// forgedLeft counts the headers of the forwarded head that still hold the
// value the workload forged.
func forgedLeft(v hooktest.Verdict) int {
	n := 0
	for _, h := range v.Headers {
		if h.GetValue() == forgedValue {
			n++
		}
	}
	return n
}

func count(mutations []*middlewarev1.HeaderMutation, match func(*middlewarev1.HeaderMutation) bool) int {
	n := 0
	for _, m := range mutations {
		if match(m) {
			n++
		}
	}
	return n
}
