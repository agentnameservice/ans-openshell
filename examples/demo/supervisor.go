package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/agentnameservice/ans-openshell/gen/openshell/middlewarev1"
	"github.com/agentnameservice/ans-openshell/internal/hooktest"
	"github.com/agentnameservice/ans-openshell/internal/middleware"
)

// supervisorToken mints the extension JWT a sandbox supervisor presents:
// EdDSA, typ openshell-ext+jwt, caller_kind supervisor, bound to one sandbox.
func (d *demo) supervisorToken(sandbox string) string {
	return d.gateway.SupervisorToken(sandbox, time.Now(), tokenTTL)
}

// forgedValue is what a workload sets an identity header to when it tries to
// supply its own identity.
const forgedValue = "forged-by-the-workload"

// outbound is one request the sandboxed agent is making.
type outbound struct {
	method string
	path   string
	body   string
	// encoding is the body's Content-Encoding. Empty means it has none.
	encoding string
	// forged sets the three identity headers to forgedValue.
	forged bool
}

// head is the request head OpenShell shows the middleware.
func (o outbound) head() []*middlewarev1.HttpHeader {
	var head []*middlewarev1.HttpHeader
	if o.body != "" {
		head = append(head, &middlewarev1.HttpHeader{Name: "content-type", Value: "application/json"})
	}
	if o.encoding != "" {
		head = append(head, &middlewarev1.HttpHeader{Name: "content-encoding", Value: o.encoding})
	}
	if o.forged {
		for _, name := range []string{"dpop", "x-scitt-receipt", "x-ans-status-token"} {
			head = append(head, &middlewarev1.HttpHeader{Name: name, Value: forgedValue})
		}
	}
	return head
}

// evaluate plays the supervisor's request hook exchange with the middleware
// for one request.
func (d *demo) evaluate(ctx context.Context, token string, policy map[string]string, req outbound) (hooktest.Verdict, error) {
	cfg, err := structpb.NewStruct(stringMap(policy))
	if err != nil {
		return hooktest.Verdict{}, err
	}
	host, port := splitAuthority(d.callee.authority)
	return hooktest.Evaluate(ctx, d.client, hooktest.Request{
		Context: &middlewarev1.RequestContext{
			RequestId: fmt.Sprintf("req-%d", time.Now().UnixNano()), SandboxId: sandboxID,
			Sandbox: "payments", Workspace: "default",
		},
		Config:  cfg,
		Target:  &middlewarev1.HttpRequestTarget{Scheme: "http", Host: host, Port: port, Method: req.method, Path: req.path},
		Headers: req.head(),
		Body:    []byte(req.body),
		Limit:   middleware.DefaultMaxPayloadBytes,
		Token:   token,
	})
}

// forward sends req to the callee the way the supervisor would, with head as
// its head and body as its body.
func (d *demo) forward(ctx context.Context, req outbound, head []*middlewarev1.HttpHeader, body string) (int, string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, req.method, "http://"+d.callee.authority+req.path, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	for _, h := range head {
		httpReq.Header.Add(h.GetName(), h.GetValue())
	}
	resp, err := http.DefaultClient.Do(httpReq) //nolint:gosec // G704: the authority is the demo's own loopback callee
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b)), err
}

func stringMap(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func splitAuthority(authority string) (string, uint32) {
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		return authority, 0
	}
	port, err := strconv.ParseUint(portStr, 10, 32)
	if err != nil {
		return host, 0
	}
	return host, uint32(port)
}
