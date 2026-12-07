# OpenShell protocol definitions

The `.proto` files in `proto/` are copied verbatim from
[ai-openshell/openshell](https://github.com/ai-openshell/openshell) (`proto/` directory) at
the revision recorded in `VERSION`, which is the commit of the OpenShell release pinned in
`examples/openshell-smoke/openshell-release.env`. They are licensed under the Apache License 2.0
(see `LICENSE`), separately from the project's legacy MIT-licensed material.

Only the files needed by the supervisor-middleware and gateway-interceptor
contracts, and their transitive imports, are vendored. Go bindings are generated
into `gen/openshell` with `make proto`.
