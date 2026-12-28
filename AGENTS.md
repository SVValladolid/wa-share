# AGENTS.md

This repository is a small Go gateway plus a rootless Podman Chromium/noVNC
kiosk. Keep changes narrow, security decisions explicit, and the documentation
accurate.

## Before changing anything

- Read `README.md`, this file, and the relevant files under `docs/`.
- When the user asks for a plan, do not edit files until they explicitly say to
  start implementing.
- Stay within the requested scope. Preserve unrelated work in the tree.
- If something is genuinely ambiguous and affects the security model, ask.

## Non-negotiable security rules

- Authentication and authorization are enforced on the server. Fail closed when
  a session, identity or group decision is unknown.
- `/websockify` must check a valid session cookie, current authorization, an
  acceptable Origin and the VNC lease **before** upgrading the WebSocket.
  Never add an auth bypass, a token-in-URL shortcut, or a permissive dev login.
- Do not publish VNC port 5900. The kiosk VNC server has no password and must
  remain reachable only through the pod's loopback.
- Do not add credentials, session IDs, OIDC tokens or authorization codes to
  application URLs, logs or committed files. OAuth callback parameters belong
  to the provider redirect and must be consumed server-side without logging.
  The session cookie is `HttpOnly`; the explicit loopback HTTP development
  switch is the only exception to `Secure` cookies.
- The Google service-account key is a secret. Keep it read-only to the gateway
  and never commit it.
- Do not weaken container isolation by adding privileged mode, host networking,
  unconfined seccomp/SELinux, or `--no-sandbox` without an explicit decision from
  the user. Rootless Chromium sandbox behavior is a deployment decision.
- noVNC is vendored at a pinned version. Do not edit its JavaScript. Configure
  it through `defaults.json` / `mandatory.json` and keep its `LICENSE.txt`.
  Access control must never depend on which noVNC client mode is used.

## Open extension points

Read `docs/extension-points.md` for the current open items. They include session
persistence/logout, cancellation of already-started HTTP downloads,
release-workflow verification and rootless Chromium sandbox verification. Do
not silently widen these gaps while doing unrelated work; follow the
fail-closed rules and document accepted limitations.

## Code rules

- Use Go 1.26 or newer. Do not drop below the version in `go.mod`.
- The OIDC client wiring keeps issuer, client and scopes configurable, but
  direct Google Workspace authentication and authorization is the only supported
  path; do not add alternative identity-provider integrations. Authentication
  alone does not grant access; the authorizer is a separate decision.
- Group authorization uses the Google Admin SDK `members.hasMember` endpoint
  with a service-account domain-wide-delegated Workspace user. Prefer a
  dedicated Workspace user with the prebuilt Groups Reader admin role for that
  delegated subject. Preserve direct and same-domain nested-group support; the
  endpoint does not support cross-domain nested membership, so those lookups
  must fail closed rather than silently adding a Cloud Identity fallback.
  Preserve the multi-group rule: a confirming group grants access; a lookup
  error is only returned when no group confirms and at least one lookup failed.
- Fresh authorization is mandatory for WebSocket handshakes and active-bridge
  revalidation (`auth.ServerAuthorizer`). Do not add a cached fallback for those
  paths. Ordinary HTTP requests use the short-lived per-`(group, email)`
  membership decision cache; keep its TTL, entry bound, pruning/eviction,
  generation/in-flight cleanup and revocation windows explicit and documented.
- Keep the Google HTTP, source-lookup, request-check and revalidation-cycle
  timeouts, plus the bounded decision cache and cache generation fencing. One
  failed lookup must not become an allow decision.
- Downloads must stay behind authorization. List and serve through the
  `os.Root`; use `isDownloadableName` so only top-level, visible, complete files
  are served. Reject path separators, hidden names and `.crdownload`; serve
  files as attachments with `X-Content-Type-Options: nosniff`.
- The VNC lease is in-memory and single-holder. A rejected lease must not
  upgrade the WebSocket. Do not rely on the browser page to enforce exclusivity.
- After a WebSocket is accepted, do not use the original request context for
  the lifetime of the bridge. Keep the bounded context and the read-limit
  setting in `internal/vnc`.
- Keep browser-origin protection. The noVNC page and assets are protected by
  the same session/authorization middleware as the rest of the private routes.

## Build, test and versioning

- Put tests next to the code they cover. Use hermetic fakes; keep the suite
  race-safe and do not weaken assertions to raise coverage.
- Run `gofmt`, `go vet ./...`, `make test`, and `golangci-lint run` for Go
  changes. The lint workflow also runs ShellCheck, actionlint and Hadolint.
- CI runs Go builds, race tests and both image builds for `linux/amd64` and
  `linux/arm64` on pull requests and pushes to `main`. The lint workflow runs on
  pull requests, pushes to `main` and `v*` tags. The release workflow on `v*`
  tags validates the SemVer tag and both Quadlet `Image=` pins, reruns tests,
  preflights both images, and then publishes GHCR multi-architecture images.
  Keep the platform list consistent across CI, preflight and publish; arm64 is
  built through QEMU emulation on GitHub-hosted amd64 runners. Keep GitHub
  Actions pinned to full commit SHAs with minimal permissions.
- `make build` builds `bin/wa-share` and the two images. Image tags come from
  `scripts/version.sh`; do not reintroduce a mutable `latest` tag without being
  asked.
- `make clean` may remove `bin/` and images built from this repository. It must
  never delete host bind directories, Chromium profiles, downloads or Podman
  volumes.
- Quadlets pin a literal SemVer tag. A release requires a clean tag and matching
  image/unit tags; the release workflow rejects mismatched pins, so bump both
  before tagging. Do not create or push Git tags unless the user asks.
- Report verification honestly. Podman may be unavailable in the agent
  environment; say which image or runtime checks were not performed.

## Deployment rules

- Rootless Podman Quadlets only. One pod, with the gateway as the only published
  service (`127.0.0.1:8080`). Caddy is external and handles TLS; do not add a
  Caddy container or a third application container.
- Host persistence is under `%h/wa-share`: `downloads` (shared, gateway read-only)
  and `chromium-profile` (kiosk only). Configuration belongs outside the repo at
  `%h/.config/wa-share/wa-share.env`; never commit a real env file.
- Both images run as UID 1000 and the pod uses `keep-id:uid=1000,gid=1000` so a
  rootless service user can own the bind mounts. Keep that mapping consistent.
- Units start at boot through their `[Install]` section. Rootless boot also
  requires lingering; deployment docs cover it.

## Git and documentation

- Keep commits in the logical stages requested by the user (app, build,
  quadlets, README, agent rules, docs). Use the existing imperative style.
- Do not commit build output, `.tmp-*`, local env files or credentials.
- Update the relevant document when behavior, configuration, routes, security
  boundaries or extension points change. Do not add marketing prose.
