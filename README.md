# ans-openshell

ANS identity for agents running in [OpenShell](https://github.com/ai-openshell/openshell).

An agent inside an OpenShell sandbox never sees its own credentials: the supervisor outside the
sandbox injects them. This repository extends that model to agent identity. A supervisor
middleware signs every allowed outbound request as the sandbox's registered
[Agent Name Service](https://github.com/agentnameservice/ans-spec) (ANS) agent using
ANS-6 Method B (a DPoP proof plus the agent's transparency-log receipt and status token), so any
callee that implements ANS-6 can verify who is calling without the sandbox ever holding the
identity key. A gateway interceptor vets destination hosts against ANS registration before a
policy is committed, and a hydrator turns OpenShell's OCSF audit export into Trust Index
observations.

| Binary | Purpose |
| --- | --- |
| `ans-openshell-middleware` | OpenShell supervisor middleware (`PRE_CREDENTIALS`): mints the ANS-6 proof, staples the receipt and status token, optionally vets the destination |
| `ans-openshell-interceptor` | OpenShell gateway interceptor (`validate`): denies or annotates proposed network policies whose hosts are not registered ANS agents |
| `ans-ocsf-hydrator` | Aggregates OCSF JSONL into signed Trust Index observations |
| `ans-reference-callee` | Demo callee that verifies ANS-6 Method B callers with the SDK's `pop.Middleware` |

Example configurations for every service are under [deploy/examples](deploy/examples). The reason
codes the middleware and the interceptor return to the gateway are defined in
`internal/middleware/reasons.go` and `internal/vetting/verdict.go`.

## Status

Research preview. OpenShell's supervisor-middleware and gateway-interceptor contracts are
themselves marked as research previews upstream and may change. The extension is built against
the OpenShell protos recorded in `third_party/openshell/VERSION` and ANS SDK v0.2.0.

The middleware evaluates requests over OpenShell's HTTP hooks
(`HttpHooks.EvaluateHttpRequestHook`). It needs OpenShell v0.1.9 or later and is tested against
v0.1.11 only. ans-openshell 0.1.x serves the request RPC that OpenShell removes in its own
0.2.0 release; use 0.1.x with an older OpenShell. Moving an existing deployment is a cutover:
read [Upgrading from 0.1.x](#upgrading-from-01x) first.

## Quick start

Build everything:

```bash
make build
```

Run the in-process demo, which starts a fake transparency log, the middleware service, a
reference callee, and plays the supervisor: it runs request hook exchanges, sends real HTTP
requests with the head each exchange leaves, and shows the callee accepting a signed call, with
and without a body, and rejecting a replay, a tampered body and an unsigned request:

```bash
make demo
```

Run the tests:

```bash
make cover
```

Run the extension against a real OpenShell gateway, supervisor and sandbox on Docker. It
downloads the pinned OpenShell release, mints disposable identity and trust material, and
asserts that an authorized sandbox's plain request arrives signed, with and without a body,
forged identity headers are replaced, an unapproved sandbox is denied, a request is blocked
while the middleware is down, a body with a content coding is denied, and an identity header
that carries a credential placeholder blocks the request. See
[examples/openshell-smoke](examples/openshell-smoke/README.md):

```bash
make openshell-smoke
```

`make openshell-smoke-trust-index` runs the same test and then scores the run's behavior: it
enables OpenShell's OCSF export, feeds the supervisor's records through the hydrator into a pinned
`agent-trust-discovery` release it downloads and runs, and checks the score on the agent's trust
evaluation.

## Running the services

Every service takes one YAML file. Flags: `--config` (required), `--listen` to override the
configured address, `--log-level` (`debug`, `info`, `warn`, `error`), `--log-format` (`json`,
`text`) and `--version`. Both services expose plaintext `GET /healthz` and `GET /readyz` on
`health_listen` (default `:8081`) for probes.

```bash
./bin/ans-openshell-middleware --config deploy/examples/middleware.yaml
./bin/ans-openshell-interceptor --config deploy/examples/interceptor.yaml
```

The hydrator is a batch job over the sandbox supervisors' OCSF records. Enable OpenShell's JSON
export with `openshell settings set --global --key ocsf_json_enabled --value true` (at a terminal
the CLI asks you to confirm that a global value disables per-sandbox control of the key; pass
`--yes` only where no terminal is attached); each
supervisor then writes one `OCSF-JSON` line per event to its stderr and, where its `/var/log` is
writable, to `/var/log/openshell-ocsf.<date>.jsonl` inside the supervisor container. Collect
either with your log pipeline into a file the hydrator can read, one bare line per record: it
accepts raw supervisor stderr lines and plain JSONL, aggregates per agent and posts one batch.
`--window-last 15m` restricts a scheduled run to the trailing window so it does not re-post the
whole file. The gateway's own `ocsf_log` JSONL holds gateway-origin events only, not sandbox
traffic, so it is not the input.

```bash
./bin/ans-ocsf-hydrator --config deploy/examples/hydrator.yaml --input supervisor-ocsf.jsonl --window-last 15m
```

`--dry-run` prints the import request instead of posting it; `--window-start` and
`--window-end` (RFC 3339) pin the observation window. The job exits non-zero when events were
parsed but none mapped to a configured agent, which usually means the sandbox mapping drifted,
or when the optional activity output is degraded (see `docs/hydrator-activity.md`);
`--allow-unmapped` accepts that. The Trust Index admin key comes from
`trust_index.admin_key_file` or the `ANS_TRUST_INDEX_ADMIN_KEY` environment variable.

The optional `openshell.behavior.activity` output applies corrected policy-decision
counting and imports directly into the Trust Index reference implementation
(`agent-trust-discovery`). See [policy-adherence setup and migration](docs/hydrator-activity.md)
for its signal registration, a weight-0 rollout, and `--evidence-output` JSONL.
The new output is off by default; legacy outputs retain their existing behavior.
Findings remain evidence and explanation text, without changing the adherence score.
Keep the new signal's weight 0 until the consumer can invalidate stale scores.

The reference callee takes flags only:

```bash
./bin/ans-reference-callee --listen :8443 --root-keys-file tl-root-keys.txt --trusted-host callee.example:8443
```

## Deploying with OpenShell

1. Register the services in the gateway configuration: see
   [deploy/examples/gateway.toml](deploy/examples/gateway.toml). The middleware needs
   `max_payload_bytes` large enough for the request bodies your agents send, because the body is
   hashed into the proof. A request that declares a larger body is denied
   (`ans_body_over_limit`). See [Sizing](#sizing) for what that limit costs in memory.
2. Configure the middleware with the identities sandboxes may sign as:
   [deploy/examples/middleware.yaml](deploy/examples/middleware.yaml). Each identity is an ANS
   registration (ANS name, agent id) plus its Identity Certificate and P-256 key, read from files
   or mounted secrets. The transparency log base URL and its pinned root keys let the service
   fetch and refresh the receipt and status token in the background.
3. Provision the gateway's JWKS (its `/.well-known/jwks.json`) as `auth.jwks_file` so the service
   can authenticate the gateway and the sandbox supervisors on their first call.
4. Bind the middleware in sandbox policies: [deploy/examples/policy.yaml](deploy/examples/policy.yaml).
   `config.identity` picks the identity; `config.destination_policy` chooses `off`, `observe` or
   `require_registered`. After creating the sandbox, approve its gateway-issued ID in the
   middleware service configuration: `sandbox_identities: {<sandbox-id>: payments-agent}`.
   Restart the service (or upgrade its Helm values) to apply the approval. Until then, signing
   is denied. Sandbox names and workspace labels cannot grant identity access.
5. Optionally register the interceptor ([deploy/examples/interceptor.yaml](deploy/examples/interceptor.yaml))
   to vet hosts when sandboxes are created, policies are updated, custom provider profiles are
   imported or updated, and Advisor proposals are submitted, edited or approved. An operation
   naming more than 64 destinations is denied under `require_registered`, so import large profile
   sets in batches. Approving a stored draft installs a rule the request does not carry, so the
   interceptor resolves it from the gateway state attached to the evaluation (`current_state`,
   which must carry the draft policy's `chunks`); the pinned OpenShell release does not populate
   that state, so under `require_registered` draft approvals are refused until it does, while
   `observe` allows and annotates them. Proposals are vetted when submitted or edited, so before
   moving a gateway from `observe` to `require_registered` clear its pending drafts. Proposals the
   gateway auto-approves (`proposal_approval_mode` auto) never pass through the approve RPCs and
   are vetted at submission only. Built-in provider profiles never pass through an interceptable
   RPC, so the interceptor cannot vet their endpoints; the middleware still vets the destination
   of every signed request, so under its `require_registered` list the built-in endpoints your
   sandboxes use in the middleware's `vetting.exempt_hosts`, as exact hosts where possible: a
   `*.suffix` pattern exempts every host under it.
6. Ship the collected supervisor OCSF feed to the hydrator ([deploy/examples/hydrator.yaml](deploy/examples/hydrator.yaml))
   on a schedule to feed the Trust Index; the Helm chart's CronJob reads `hydrator.input` from a
   volume your log collector writes. The signal ids it emits are configurable; the Trust
   Index must register them before it scores them.

A Helm chart for both gRPC services is in [deploy/helm/ans-openshell](deploy/helm/ans-openshell)
and a multi-stage Dockerfile in [deploy/Dockerfile](deploy/Dockerfile).

### Sizing

A signed request holds its whole body in the middleware until the proof is minted, for a moment
twice: the gRPC message and its decoded copy. A body is at most the smaller of the registration's
`max_payload_bytes` and the service's own `max_payload_bytes` (4 MiB by default). OpenShell runs
at most 64 such requests at once for each sandbox supervisor, so one busy supervisor sending
4 MiB bodies can hold 64 x 4 MiB x 2 = 512 MiB in the middleware. The Helm chart's default
memory limit of 1 GiB covers one such supervisor. Raise it for each further supervisor that is
busy at the same time, or lower `max_payload_bytes`. OpenShell documents
that a request that finds no free slot waits and gets `503` if none frees up in time.

The service accepts at most 512 open RPCs on one connection. OpenShell admits at most 320 hook
requests at once for each supervisor (64 that buffer a body and 256 that stream one, from
OpenShell's source), so a healthy supervisor stays under the bound.

## Upgrading from 0.1.x

ans-openshell 0.1.x serves the request RPC `SupervisorMiddleware.EvaluateHttpRequest`. This
release serves `HttpHooks.EvaluateHttpRequestHook` and answers the old RPC with `Unimplemented`.
A gateway or a sandbox supervisor reads a middleware's manifest when it connects, and picks the
RPC from it. So after the service changes, every gateway and supervisor that connected earlier
keeps calling the old RPC until it reconnects.

Everything below was run on macOS with the Docker compute driver, OpenShell v0.1.11, the
v0.1.2 build of this service and this build. Where a statement comes from OpenShell's source or
documentation and was not run, it says so.

### What a sandbox does between the service change and the gateway restart

| Policy `on_error` | Matched requests | Signals |
| --- | --- | --- |
| `fail_closed` | Blocked: `403`, `error: middleware_failed`, no `failure_code` | The service logs WARN `unimplemented RPC called` with the sandbox ID, once per request. The supervisor records an `openshell.middleware.failure` finding at High |
| `fail_open` | **Forwarded with the stage skipped: not signed, not stripped, destination not vetted.** A callee that verifies ANS-6 rejects the request (`401`) | The same WARN line. The finding reads "Supervisor middleware failed open", at Medium |

A sandbox that sends no matched request in that window shows neither signal. `/readyz` reports
the service's own keys and identities, not which RPC its callers use, so no probe shows the
window. Re-applying a policy does not end it. With `allow_insecure_no_auth` the WARN line has no
sandbox ID.

### Before the upgrade

1. Upgrade OpenShell to v0.1.9 or later first. This service refuses an older gateway. That
   gateway keeps running until its next restart and then does not start while the service is
   registered (from OpenShell's source, not run).
2. Set every policy entry bound to this middleware to `on_error: fail_closed`, in each sandbox
   policy and in the global policy. Confirm with `openshell policy get <sandbox> --full`. After
   the upgrade the gateway refuses `fail_open` for this service: `openshell policy set` and
   `openshell sandbox create` both fail with "cannot use on_error: fail_open". A stored
   `fail_open` entry still loads. Its supervisor logs one warning, and a stage failure blocks
   the request.
3. Give this middleware endpoint selectors of its own. The built-in `openshell/regex` request
   rules and any other middleware on the legacy contract cannot share a selector with it. After
   the upgrade the gateway refuses such a policy, and a sandbox whose stored policy still has
   one gets `403` with `failure_code: middleware_hook_versions_mixed` on every matched request
   until the policy is fixed. A regex entry on another host is accepted.

### The upgrade

Stop the gateway, roll out the service on every replica, start the gateway. With the Docker
driver the gateway stops each sandbox's supervisor when it shuts down and starts a new one when
it comes back, so every sandbox reads the new manifest before it sends another request. In the
run both sandboxes, one on `fail_closed` and one on `fail_open`, were signed on their first
request after the gateway came back, with the same sandbox IDs and no approval to redo. The
service logged no `unimplemented RPC called` line.

A gateway stop also stops each sandbox's own container, and the gateway starts it again when it
comes back. In the run the container kept its ID and had a new start time, so whatever was
running in the sandbox ended. That holds for every gateway restart on this page: plan each one
as a restart of the sandboxes' workloads.

If the service is swapped first, the table above applies until the gateway restarts. The gateway
does not start while a registered service is unreachable (from OpenShell's source, not run), so
start the service before the gateway.

The Docker, Podman and VM drivers restart supervisors with the gateway. The Kubernetes driver
does not (from OpenShell's source, not run): there, a supervisor that is still running keeps
the old manifest, and OpenShell's documentation says to recreate the sandboxes that use the
service. A recreated sandbox has a new ID, which must be approved in `sandbox_identities` (and
in the hydrator's `sandbox_uids` if it maps by UID) before its requests are signed.

### Without a window: a second registration

This path keeps 0.1.x serving until each policy has moved. The run used two local binaries.
The Helm values below were not run.

1. Start this build as a second service with its own `auth.audience`. With Helm, install a
   second release in the same namespace with `interceptor.enabled=false` and
   `hydrator.enabled=false`, the same identity Secrets, identities and `sandbox_identities`.
   Its Service is `<release>-middleware`: the certificate in `tls.secretName` must carry that
   name, or the release needs a `tls.secretName` of its own.
2. Register it in the gateway under a new name and restart the gateway. Sandboxes keep
   their IDs and keep being signed by 0.1.x.
3. Move each policy to the new name with `on_error: fail_closed`. The next request is signed by
   the new service: its log has `request signed` with `step=body`, and the 0.1.x log has no
   further line for that sandbox.
4. When no policy names the old registration, stop 0.1.x, remove its registration and restart
   the gateway.

### Rollback

Put the 0.1.x build back and restart the gateway. 0.1.x needs an OpenShell release that still
serves the old request RPC, which OpenShell removes in 0.2.0. The run used ans-openshell v0.1.2
on OpenShell v0.1.11 with the Docker driver: every sandbox was signed again over the old RPC
after the restart, including one created under this release.

That result holds where the gateway restarts every supervisor, as in
[The upgrade](#the-upgrade). The Kubernetes driver does not (from OpenShell's source, not run):
there, a supervisor that read this release's manifest keeps calling the hook RPC, which 0.1.x
does not serve, so its matched requests stay blocked as described below. Recreate those
sandboxes, and approve each new ID in `sandbox_identities` (and in the hydrator's
`sandbox_uids` if it maps by UID).

Between the swap and the restart, a sandbox is blocked with `403`, `error: middleware_failed`,
`failure_code: middleware_lifecycle_violation`. The run read this for a `fail_closed` sandbox and
for one created under this release. A `fail_open` sandbox was not read in that window: from
OpenShell's source it is blocked too, because a supervisor that read the hook manifest runs a
stage failure fail-closed. The 0.1.x service logs nothing for those calls: find the affected
sandboxes by their `openshell.middleware.failure` findings.

### What else changes

| Change | 0.1.x |
| --- | --- |
| A request whose body has a content coding is denied on a signed route (`ans_body_encoded`) | The encoded bytes are signed |
| A request that carries a credential placeholder in an identity header is blocked (`failure_code: header_mutation_protected_header`) | The header is overwritten |
| A request that declares a body above the smaller of the registration's and the service's `max_payload_bytes` is denied (`403`, `error: middleware_denied`, `ans_body_over_limit`). Run with the service limit at the registration limit and below it: a body at the limit is signed, one byte over is denied | Platform failure |
| A chunked body that turns out larger than that limit is a platform failure: `403`, `error: middleware_failed`, `failure_code: body_over_limit`. The service logs INFO `exchange ended before a decision was delivered` with `awaiting=whole_body` | Platform failure |
| A chunked request with trailers is forwarded on a signed route, and the middleware removes the three identity names from the trailers. From OpenShell's source and this service's tests: not run against OpenShell | The request is refused |
| Strip mode covers the request head only. It ends at the head, so the trailers of a chunked request pass as the workload sent them, identity names included. From OpenShell's source and this service's tests: not run against OpenShell | The request is refused |
| A request blocked by a stage failure carries a `failure_code`. Seen in the runs: `middleware_unavailable` and `middleware_timeout` while the service is down, `middleware_lifecycle_violation`, `middleware_hook_versions_mixed`, `header_mutation_protected_header`, `body_over_limit` | `middleware_failed` only |
| A denial sends OpenShell its reason code and findings. The reason text stays in this service's log, on the `request denied` line: OpenShell does not relay it | The reason text was sent |
| A strip logs `identity headers stripped`. Every request line has `step` and `duration_ms`, and `sandbox_id` is the authenticated caller's. See [Request log lines](#request-log-lines) | A strip logs `request signed` |
| With another HTTP-hook middleware after this one on the same endpoint, a request is blocked when more than three minutes pass between the start of the exchange and the body reaching this service. Not run | No such limit |
| On shutdown, an exchange still waiting on a slow upload after the 10 s grace period fails closed | Calls finish in milliseconds |
| A body denial is a middleware deny in OpenShell's records. The hydrator withholds an agent's activity score for a window that holds one | Same rule, fewer triggers |
| OpenShell runs up to 64 buffered requests at once for each sandbox supervisor: see [Sizing](#sizing) | 32 |

The interceptor does not read hosts named in Cedar policy source. OpenShell v0.1.11 release
builds reject Cedar policies (from OpenShell's source), so no such policy reaches it today.

### Request log lines

| Message | Level | Meaning |
| --- | --- | --- |
| `request signed` | INFO | The proof was sent to OpenShell. Carries the identity |
| `identity headers stripped` | INFO | The strip result was sent |
| `request denied` | By reason code | The denial was sent. Carries `reason_code` and `reason` |
| `exchange failed after the decision` | WARN, or INFO for a cancelled stream | OpenShell reported a failure after this service decided: it refused the result, or another middleware on the endpoint failed. OpenShell reports it best effort, so a missing line does not prove the request was forwarded |
| `exchange ended before a decision was delivered` | INFO or WARN | OpenShell ended the exchange first, or a result could not be sent. `awaiting` names the event the service was waiting for. `undelivered` names a result that could not be sent, with its `reason_code` and `reason` when it was a denial. WARN when OpenShell reported a failed stage before it began sending the body (it refused this service's result, or another middleware on the endpoint failed), when it reported a protocol error, and for a stream that broke for a reason other than cancellation. INFO otherwise, including a failure OpenShell reports once it has begun sending the body, as for a chunked body over the limit |
| `exchange rejected` | WARN | The peer broke the protocol, or the exchange was older than three minutes when the body arrived |
| `unimplemented RPC called` | WARN | A caller used an RPC this release does not serve: see [Upgrading from 0.1.x](#upgrading-from-01x) |

## How a signed request looks to the callee

```http
POST /v1/tasks HTTP/1.1
Host: tools.example.com
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2Iiwiandr...
X-SCITT-Receipt: 0oRDoQEmoQRQ...
X-ANS-Status-Token: 0oRDoQEmoQRQ...
Authorization: Bearer <provider credential injected by OpenShell after the middleware ran>
```

The callee verifies the proof's signature under the certificate in `x5c`, checks the certificate
fingerprint against the status token's valid identity certificates, checks the certificate's
`ans://` name against the status token and the receipt, confirms `htm`, `htu` and
`ans_content_digest` match the request it received, and rejects a reused `jti`. The SDK's
`pop.Middleware` does all of this; `cmd/ans-reference-callee` shows the wiring.

## Security notes

- The middleware is a signing oracle for the identities it holds. It authenticates every caller
  with the OpenShell extension JWT and only mints proofs for a supervisor's own sandbox. Do not
  run it with `allow_insecure_no_auth` outside local development.
- Policy authors can request an identity, but the operator-owned `sandbox_identities` map must
  authorize that exact sandbox ID and identity before any proof is issued. Missing bindings
  deny signing, including in local unauthenticated mode.
- Stale or missing artifacts, signer errors and unverifiable destinations under
  `require_registered` all deny. Bind the middleware with `on_error: fail_closed`, the only
  value OpenShell accepts for a service on HTTP hooks, and `order` last so no later middleware
  rewrites a signed request. Signing rejects raw or percent-encoded OpenShell credential
  placeholders in the body or URL path: OpenShell substitutes them after `PRE_CREDENTIALS`,
  which would invalidate the proof. Credential headers and query-only substitution remain
  supported, with one exception: a request that carries a credential placeholder in `DPoP`,
  `X-SCITT-Receipt` or `X-ANS-Status-Token` is blocked, because OpenShell refuses the
  middleware's overwrite of such a header.
- A signed route denies a request whose body has a content coding (`ans_body_encoded`).
  OpenShell hands an encoded body to no middleware, so the proof could not bind it.
- `mode: strip` removes the three identity headers from the request head. It does not read the
  body, so it cannot remove them from the trailers of a chunked request. A signed route removes
  them from the trailers as well.
- `require_registered` screens destination registration; the current OpenShell API does not
  provide the actual TLS peer certificate, so ANS-6 server-certificate binding is not implemented.
  Normal TLS CA/hostname verification still applies.
- OAuth `ath` binding is not available at `PRE_CREDENTIALS` because the injected bearer token is
  not visible to middleware; proofs carry no `ath`, which RFC 9449 permits when no DPoP-bound
  token is presented.

## Contributing

This repository follows [ANS governance](https://github.com/agentnameservice/governance/blob/main/GOVERNANCE.md).
See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance and
[MAINTAINERS.md](MAINTAINERS.md) for the repository's Maintainers.
The [Code of Conduct](CODE_OF_CONDUCT.md) applies to participation;
report vulnerabilities privately using [SECURITY.md](SECURITY.md).

## License

New original contributions use the [Apache License, Version 2.0](LICENSE),
under the [contribution policy](CONTRIBUTING.md#licensing-new-contributions).
Pre-existing MIT-licensed contributions retain their [MIT license](LICENSES/MIT.txt)
and copyright notices; see [NOTICE](NOTICE).

Distributions containing both kinds of material must comply with the applicable
terms of both licenses (`Apache-2.0 AND MIT`). New contributions are not offered
under MIT as an alternative. Separately licensed material retains its own terms.
