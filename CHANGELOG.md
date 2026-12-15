# Changelog

## [0.2.1](https://github.com/agentnameservice/ans-openshell/compare/v0.2.0...v0.2.1) (2026-12-15)


### Miscellaneous

* **deps:** Bump google.golang.org/grpc ([#37](https://github.com/agentnameservice/ans-openshell/issues/37)) ([eb718e2](https://github.com/agentnameservice/ans-openshell/commit/eb718e22bbd57b84fc7e29e640d6ecbb8384d17b))
* **deps:** Bump googleapis/release-please-action ([#38](https://github.com/agentnameservice/ans-openshell/issues/38)) ([68abb00](https://github.com/agentnameservice/ans-openshell/commit/68abb00c41b06e1ab6fc1e90185bbec58394f0b8))

## [0.2.0](https://github.com/agentnameservice/ans-openshell/compare/v0.1.2...v0.2.0) (2026-12-07)


### ⚠ BREAKING CHANGES

* **middleware:** the service requires OpenShell v0.1.9 or later and no longer serves SupervisorMiddleware.EvaluateHttpRequest. A sandbox supervisor that read the 0.1.x manifest keeps calling the removed RPC until it reconnects. Until then its matched requests are blocked under on_error: fail_closed and forwarded without the stage under on_error: fail_open. The README section "Upgrading from 0.1.x" gives the order that avoids this.

### Features

* **middleware:** evaluate requests over OpenShell HTTP hooks ([#36](https://github.com/agentnameservice/ans-openshell/issues/36)) ([a6546ae](https://github.com/agentnameservice/ans-openshell/commit/a6546ae6858aeb6266520fc423eae6270a2b7db0))


### Miscellaneous

* **deps:** Bump actions/setup-go ([#33](https://github.com/agentnameservice/ans-openshell/issues/33)) ([2e27f15](https://github.com/agentnameservice/ans-openshell/commit/2e27f15da50e01ad28c8a158000e69a48617d643))

## [0.1.2](https://github.com/agentnameservice/ans-openshell/compare/v0.1.1...v0.1.2) (2026-11-19)


### Features

* **examples:** score the smoke run's behavior into a pinned Trust Index ([#27](https://github.com/agentnameservice/ans-openshell/issues/27)) ([3a2ac05](https://github.com/agentnameservice/ans-openshell/commit/3a2ac05d799b8244871d818effa3d60af75d76f6))


### Bug Fixes

* **hydrator:** read sandbox identity from device.container ([#24](https://github.com/agentnameservice/ans-openshell/issues/24)) ([b9ac477](https://github.com/agentnameservice/ans-openshell/commit/b9ac477c0b78c339395b297deededa80b311a34a)), closes [#23](https://github.com/agentnameservice/ans-openshell/issues/23)


### Miscellaneous

* adopt ANS governance and contribution licensing ([#14](https://github.com/agentnameservice/ans-openshell/issues/14)) ([421b913](https://github.com/agentnameservice/ans-openshell/commit/421b9133d278d4fc0784772e5e23a72332950bfa))
* **deps:** Bump github.com/agentnameservice/ans-sdk-go ([#30](https://github.com/agentnameservice/ans-openshell/issues/30)) ([dc8339b](https://github.com/agentnameservice/ans-openshell/commit/dc8339b4a755f127958409bdb4faa8a95b19d8c9))
* **deps:** Bump the actions-minor-patch group across 1 directory with 2 updates ([#32](https://github.com/agentnameservice/ans-openshell/issues/32)) ([f4dfdd9](https://github.com/agentnameservice/ans-openshell/commit/f4dfdd923fa22c588b5f9c7dc7e6758b22cbee5f))

## [0.1.1](https://github.com/agentnameservice/ans-openshell/compare/v0.1.0...v0.1.1) (2026-11-05)


### Features

* ANS identity extension for NVIDIA OpenShell ([2096d09](https://github.com/agentnameservice/ans-openshell/commit/2096d09fb1dba8db99b3a3acceb730577bc0f20f))
* ANS identity extension for NVIDIA OpenShell ([2bbbe3f](https://github.com/agentnameservice/ans-openshell/commit/2bbbe3fbdaf83b9740b2d1f12fe1ab2230751c7a))
* **examples:** add a real-runtime OpenShell smoke test ([#21](https://github.com/agentnameservice/ans-openshell/issues/21)) ([efebb84](https://github.com/agentnameservice/ans-openshell/commit/efebb84ecb2da70620aad60d61dd90473efbc357))
* **hydrator:** correct policy adherence counts and add Trust Index output ([#12](https://github.com/agentnameservice/ans-openshell/issues/12)) ([b8896ea](https://github.com/agentnameservice/ans-openshell/commit/b8896eafb156434c333f4e063179ca84dc6a98c2))


### Bug Fixes

* assert readiness before serving, vet provider-profile endpoints, back off failed refreshes ([c49a707](https://github.com/agentnameservice/ans-openshell/commit/c49a70734ae5e16673c6d8a79eb18aaa6fc6e4b0))
* regenerate bindings with the CI toolchain and pin the proto plugins ([5fa87ce](https://github.com/agentnameservice/ans-openshell/commit/5fa87ce2b9633feb6f08ca429a895890b762b55e))
* vet draft approvals, feed the hydrator from supervisors, judge attribution not observations ([cb7c025](https://github.com/agentnameservice/ans-openshell/commit/cb7c025ff656f12bdfd03fece74ff52ae42c948d))


### Miscellaneous

* **deps:** Bump actions/upload-artifact from 7.0.1 to 7.0.2 ([a736022](https://github.com/agentnameservice/ans-openshell/commit/a7360220aba7df74e81b6020c09e3a181a61ac73))
* **deps:** Bump actions/upload-artifact from 7.0.1 to 7.0.2 ([caa5d36](https://github.com/agentnameservice/ans-openshell/commit/caa5d36e976ea7ee90c16a5f593e48b0588d3269))
* **deps:** Bump azure/setup-helm from 4.3.0 to 5.0.1 ([e2ad108](https://github.com/agentnameservice/ans-openshell/commit/e2ad10890abe4a9afbdaa026a1908180b97ffe22))
* **deps:** Bump azure/setup-helm from 4.3.0 to 5.0.1 ([4bff070](https://github.com/agentnameservice/ans-openshell/commit/4bff0708737803ba0850d9ddad658ad82e09176f))
* **deps:** Bump bufbuild/buf-action from 1.5.0 to 1.6.0 ([2026fb4](https://github.com/agentnameservice/ans-openshell/commit/2026fb4b554fe765d04476dedea98cabc8190676))
* **deps:** Bump bufbuild/buf-action from 1.5.0 to 1.6.0 ([2cc8843](https://github.com/agentnameservice/ans-openshell/commit/2cc884303d9a20afa227dfcc850781a71bbe473f))
* **deps:** Bump goreleaser/goreleaser-action from 7.2.3 to 7.3.0 ([6b05d76](https://github.com/agentnameservice/ans-openshell/commit/6b05d76de0b8beb704f4c614017f639906608a41))
* **deps:** Bump goreleaser/goreleaser-action from 7.2.3 to 7.3.0 ([972eb9c](https://github.com/agentnameservice/ans-openshell/commit/972eb9c0dabdc7f2bfec115af8c9b46b34bff3b8))
* **deps:** Bump the go-minor-patch group with 2 updates ([09bc274](https://github.com/agentnameservice/ans-openshell/commit/09bc27407e6cd10b941f5280e712442f8b15b586))
* **deps:** Bump the go-minor-patch group with 2 updates ([b208cd5](https://github.com/agentnameservice/ans-openshell/commit/b208cd5aaffa5b05bf9b75952bf49b677803ee62))
* **deps:** Bump the go-minor-patch group with 2 updates ([#20](https://github.com/agentnameservice/ans-openshell/issues/20)) ([6ab0367](https://github.com/agentnameservice/ans-openshell/commit/6ab0367201019cfa8b5e94fa9732246a1d3e1650))
* initialize repository ([62e5470](https://github.com/agentnameservice/ans-openshell/commit/62e54702e1302c04b3b0d7209acde7d2d3d15750))

## Changelog
