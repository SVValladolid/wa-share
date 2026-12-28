# wa-share

Small Go gateway and Chromium/noVNC kiosk for sharing one WhatsApp Web session.
Users authenticate through Google OIDC and must pass a Google Workspace group
check; only then can they use the shared session or download its files.

The gateway serves the UI and downloads, embeds noVNC, and proxies
`/websockify` to the kiosk's loopback VNC port. The kiosk runs rootless under
Podman with a persistent Chromium profile. A single WebSocket lease prevents
two people from controlling WhatsApp at once; downloads remain available to
authorized users while the lease is held.

## Status

Direct Google Workspace OIDC authentication and group authorization are
implemented, including direct and same-domain nested groups; cross-domain
nested membership is unsupported and fails closed unless another allowed group
confirms membership. Group membership decisions are cached in a bounded
per-`(group, email)` cache, new WebSocket connections get a fresh authorization
check, and active VNC sessions are periodically revalidated and closed when
authorization is lost. The Go suite includes hermetic tests for OIDC, sessions,
authorization, server routes, leases and VNC; CI runs Go builds, race tests and
image builds, and the lint workflow enforces static and style checks. Session
persistence/logout, cancellation of already-started downloads, runtime
verification of the Google/container integrations and the first tag-driven GHCR
release remain open. See
[docs/extension-points.md](docs/extension-points.md).

## Build

Requirements: Go 1.26+, rootless Podman for images, Podman Quadlet/systemd for
deployment, and a Google Workspace OAuth client plus a service account with
domain-wide delegation for group membership reads.

```sh
make build     # bin/wa-share plus locally tagged gateway and kiosk images (host architecture)
make test
make clean     # binary and this repository's images; never the bind mounts
```

Image tags are derived from Git. A clean commit tagged `vX.Y.Z` produces image
tag `X.Y.Z`; other commits produce SemVer prereleases. The quadlets pin a
literal tag, so a release build requires that tag and matching unit references.

The release workflow on new `vMAJOR.MINOR.PATCH` tags validates the tag and both
Quadlet image pins, reruns the Go tests, builds both images in a no-push
preflight, and publishes them to GHCR as multi-architecture manifests for
`linux/amd64` and `linux/arm64`. Pre-release tags are rejected. The committed
Quadlets still use locally built images; see
[Deployment and local development](docs/deployment.md#published-images).

## Tests and checks

Unit tests live next to the code and use hermetic fakes, including a local OIDC
provider. Run `make test` for the race suite; the Go checks can be run locally
with:

```sh
go vet ./...
golangci-lint run
```

CI builds the Go packages and both container images for `linux/amd64` and
`linux/arm64` on pull requests and pushes to `main`; `v*` tag pushes are
covered by the release workflow. The Lint workflow runs golangci-lint,
ShellCheck, actionlint and Hadolint on pull requests, pushes to `main` and `v*`
tags; see [.golangci.yml](.golangci.yml) and
[.github/workflows](.github/workflows).

## Run

Production TLS is terminated by Caddy, which proxies to `127.0.0.1:8080`.
Only that loopback port is published by the pod; VNC never leaves it.

```sh
install -d -m 700 ~/wa-share/downloads ~/wa-share/chromium-profile ~/.config/wa-share
install -m 600 deploy/quadlet/wa-share.env.example ~/.config/wa-share/wa-share.env
# Put the Google service-account JSON at:
# ~/.config/wa-share/google-service-account.json (mode 600)
# Edit the env file and, if needed, the image tags in the units, then:
cp deploy/quadlet/wa-share.pod deploy/quadlet/wa-share-*.container ~/.config/containers/systemd/
loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user start wa-share-pod.service
```

Scan the WhatsApp QR code once through the VNC view; the profile lives in
`~/wa-share/chromium-profile`. Detailed setup, the OAuth redirect URI, local
development, and Caddy configuration are in
[docs/deployment.md](docs/deployment.md).

## Documentation

- [Architecture and trust boundaries](docs/architecture.md)
- [OIDC authentication and group authorization](docs/oidc.md)
- [Deployment and local development](docs/deployment.md)
- [Extension points](docs/extension-points.md)
