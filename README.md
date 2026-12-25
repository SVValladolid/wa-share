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

This is the kickoff skeleton. The Go application compiles and the authentication
flow is present, but **group authorization is a fail-closed placeholder**. The
OIDC callback currently stops with HTTP 503 and no session is created until it
is implemented. Active session revocation and session persistence/logout are
also still open. See [docs/extension-points.md](docs/extension-points.md).

## Build

Requirements: Go 1.26+, rootless Podman for images, and Podman Quadlet/systemd
for deployment.

```sh
make build     # bin/wa-share plus locally tagged gateway and kiosk images
make test
make clean     # binary and this repository's images; never the bind mounts
```

Image tags are derived from Git. A clean commit tagged `vX.Y.Z` produces image
tag `X.Y.Z`; other commits produce SemVer prereleases. The quadlets pin a
literal tag, so a release build requires that tag and matching unit references.

## Run

Production TLS is terminated by Caddy, which proxies to `127.0.0.1:8080`.
Only that loopback port is published by the pod; VNC never leaves it.

```sh
mkdir -p ~/wa-share/downloads ~/wa-share/chromium-profile ~/.config/wa-share
cp deploy/quadlet/wa-share.env.example ~/.config/wa-share/wa-share.env
chmod 600 ~/.config/wa-share/wa-share.env
# edit the env file and the image tags in the units, then:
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
