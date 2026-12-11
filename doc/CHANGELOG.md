# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor
version may contain breaking changes.

## Unreleased

First public distribution.

### Security

- Go 1.27.5 (toolchain and build image) and `golang.org/x/net` v0.64.0 fix
  GO-2026-7052, GO-2026-7051, GO-2026-7049, GO-2026-7039, GO-2026-7038 and
  GO-2026-7037 (HTTP/2 trailers, IDNA, proxy pooling, multipart and JSON
  resource use). OpenTelemetry v1.47.0 fixes GO-2026-6975 (baggage parsing)
  and GO-2026-6974 (attribute length limit).

### Breaking

- The gateway no longer serves web pages. The showcase (`/`, `/showcase`), the
  operator console (`/console`), `/playground`, `/events`,
  `/showcase/experiments/` and the experiment lab (`/v1/lab`, `/v1/lab/run`)
  are gone, with `GUARDRAILS_DASHBOARD`, `GUARDRAILS_EXPERIMENTS_DIR`,
  `GUARDRAILS_EXPERIMENTS_RUN` and `GUARDRAILS_EVAL_CORPUS`. The project's
  overview and experiment results moved to a separate static site; the API,
  `/v1/events`, `/metrics` and `grctl experiment` are unchanged.
- Documentation moved from `docs/` to `doc/`, together with the changelog,
  contributing guide, security policy and code of conduct. The README now
  covers the library; the design walkthrough is `doc/how-it-works.md`, the
  gateway reference `doc/gateway.md` and the measured results
  `doc/experiments.md`.

- Licensed under the Apache License 2.0 (was MIT). Copyright 2026 Vico Winner
  Sebastian Aritonang; see `LICENSE` and `NOTICE`.

- The Go module path is now `go.vicoworks.com/guard-rails`, a vanity import
  path served by a Cloudflare Worker (`deploy/cloudflare/go-vanity`) that points the
  Go toolchain at the GitHub repository. Imports of `github.com/VicoAritonang/...`
  must be rewritten; the source, issues, CI and images stay on GitHub.
- Go 1.26 is the minimum version, required by the patched `golang.org/x/net`.
- `GUARDRAILS_ADDR` defaults to `127.0.0.1:8080`. The Docker image still sets `:8080`.
- The gateway refuses to start on a network address with provider credentials and
  no `GUARDRAILS_API_KEYS`, or with a secret published in this repository. Set
  `GUARDRAILS_INSECURE_DEV=true` for a container published on loopback only.
- With API keys set, `/events`, `/playground` and `/showcase/experiments/` now
  require a key. The pages stay open and fall back to their labelled simulation.
- The development compose stack publishes every port on loopback only, gives
  anonymous Grafana visitors the Viewer role instead of Admin, no longer ships a
  default `GUARDRAILS_SECRET`, and leaves `GUARDRAILS_EXPERIMENTS_RUN` off.
- `tools`, tool turns, `file_id` references, unknown content parts and `n > 1` on
  `/v1/chat/completions` now return 400 with a clear message. Image, audio and
  inline file parts are scanned and accepted.

### Added

- `guard-history.log`: an opt-in record of every decision, one JSON line each,
  with stages, actions, categories, scores, offsets and guard timings and never
  the matched text. Library: `Options.HistoryFile` (or `History` for any
  `io.Writer`, `HistoryFindingsOnly` to skip clean allows) and `Engine.Close`;
  tool calls brokered by `ExecuteTool` are recorded too. Gateway:
  `GUARDRAILS_HISTORY_FILE` and `GUARDRAILS_HISTORY_FINDINGS_ONLY`.
- `grctl history`: summarises the history file (actions per stage, top
  categories, slowest decision, recent decisions) and filters it by stage,
  action, category, tenant and age, or prints the matches as JSON lines.

- A stable, versioned API contract: `api/openapi.yaml` (OpenAPI 3.1, every
  operation marked `stable`, `beta` or `experimental`) and
  `api/proto/guardrails/v1/guardrails.proto`. The compatibility rules are in
  `docs/api.md`; CI lints the proto, rejects breaking changes against `main`,
  and fails when the Go types, the OpenAPI schemas and the proto disagree.
- gRPC API (`guardrails.v1.GuardService`: `Guard`, `ListGuards`) with the
  standard health service and reflection, enabled by `GUARDRAILS_GRPC_ADDR`.
  It shares the HTTP keys, rate limits, timeouts and the same guard code path.
  Go stubs are importable from `go.vicoworks.com/guard-rails/pkg/api/guardrailsv1`.

- Multimodal ingest (`internal/media`): PDF, DOCX/XLSX/PPTX, ODF, HTML, SVG, RTF,
  ZIP listings, image metadata, OCR (vision route or HTTP sidecar), speech-to-text
  (OpenAI, Groq, local Whisper) and image safety (Llama Guard 4, omni-moderation).
  New guards `media` and `media_result`; `POST /v1/guard/media` (multipart) and
  `GET /v1/media`. Image, audio and file content parts are now accepted on
  `/v1/chat/completions` and MCP image/audio/resource blocks are scanned.
- Guard-model classifiers: Llama Guard 3/4, Qwen3Guard, Granite Guardian, Nemotron
  safety, and `tei:` self-hosted sequence classifiers; `local` provider for vLLM/Ollama.
- Tool-call alignment judging on the runtime stage; semantic tier on `/v1/guard/*`.
- `custom_rules*` (keyword/regex rules in policy) and `url_filter*` guards.
- Helm chart (`deploy/helm`) and a local-models compose overlay.
- `pkg/guardrails`: `ExecuteTool` runs the application's own tools under the
  tool control plane and records their effects (dry runs, approvals, idempotency,
  taint); `Approve` mints single-use approvals; `Request.ApprovalToken`,
  `IdempotencyKey`, `DryRun`; `Options.ToolCatalogFile`; `ScanFile`;
  `DefaultPolicy`, `StrictPolicy`, `LoadPolicy`; pluggable OCR and speech backends.
- `deploy/cloudflare/go-vanity`: the Worker serving the `go.vicoworks.com` import path.
- `docs/go-library.md`: the guide to importing the engine from another Go project.
- `pkg/guardrails`: a public Go library that runs the engine in process.
- Modular Go library: `pkg/guardrails/engine` plus the modules `textguard`,
  `ruleguard`, `toolguard` and `mediaguard`, so a program compiles only the guards
  it uses. `engine.New(engine.Options{}, textguard.Module())` builds a text-only
  engine (3.3 MB, one third-party module); `Module(names...)` narrows a module to
  single guards. `pkg/guardrails` is unchanged and loads every module.
  `Engine.Guards()` lists what was compiled in, and `ErrNotLoaded` is returned
  for a stage or an attachment no loaded module can check.
- Python (`guard-rails-engine`) and JavaScript (`guard-rails-engine`) clients.
- OpenAI compatibility on `/v1/chat/completions` and `/v1/models`: the `choices`
  response, `stream`, content parts, `max_completion_tokens`, system turns, and
  `guardrails.ignored_params` for settings the gateway did not act on.
- `vault_token` on `/v1/guard/*`, so a sidecar can restore masked values across two
  stateless calls. `session` now comes back from those routes too.
- `GUARDRAILS_ADMIN_KEYS`, separating who can approve a tool call from who can make
  one.
- `headers` on MCP upstream servers, with `${ENV_VAR}` expansion.
- `GUARDRAILS_OTLP_INSECURE`, for trace backends over TLS.
- Multi-architecture images, signed, with an SBOM and provenance; release binaries
  for Linux, macOS and Windows; `grctl healthcheck` and an image `HEALTHCHECK`.
- `deploy/compose` and `deploy/kubernetes`.
- LICENSE, SECURITY, CONTRIBUTING, a code of conduct and issue templates.

### Fixed

- Go toolchain 1.27.4 (GO-2026-6859, an HTTP/1 server crash in `net/http`'s
  MaxBytesReader) and `google.golang.org/grpc` v1.83.2 (GO-2026-6443, a server
  panic on a missing authority header). The Docker build image is re-pinned to
  the 1.27.4 digest.

- Importing `pkg/guardrails` compiled Prometheus, OpenTelemetry, gRPC and the
  OpenAI and Anthropic SDKs, none of which the library runs: the quota guard
  reached its price table through `internal/telemetry`, and the media package
  imported the provider router for vision OCR. The price table is now
  `internal/prices` and vision OCR lives in the gateway. A program that imports
  the library goes from 42 `require` lines and a 29.6 MB binary to 3 and 8.4 MB,
  and a test holds each public package to its dependency budget.
- `golang.org/x/net` updated to clear 4 reachable vulnerabilities, and the toolchain
  moved off Go 1.25, which no longer receives security patches.
- Addresses such as `127.1`, `2130706433` and `0x7f.0.0.1` were classified as public,
  bypassing the private-network check. `0.0.0.0/8` and `100.64.0.0/10` are now private.
- URLs with schemes other than HTTP skipped the egress host checks.
- A spent approval could be replayed by dropping the session; replicas now remember
  spent grants.
- Cross-site browser requests could reach a local gateway. They are now refused.
- The rate limit could be reset by sending a new `X-Api-Key` when auth was off, and
  `/playground` had no rate or body limit.
- `.callcache` was readable through `/showcase/experiments/`, and reports were served
  with the API's origin. Dot paths are now hidden and reports are sandboxed.
- An upstream 401 or 403 was passed to the caller, who would read it as their own key
  being wrong. It is now a 502.
- Event streams are capped, and `X-Request-Id` is validated before it is logged.
- The MCP client no longer follows redirects from upstream servers.
- The Go SDK applies `FailOpen` to a 5xx, as it does to a refused connection.
- `docs/` was gitignored, so README links were dead and CI could not find
  `docs/tool-matrix.md`.
