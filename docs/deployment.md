# Deployment and local development

## Prerequisites

- A rootless Podman service user with a working user systemd session.
- Podman with Quadlet support, and cgroup v2.
- Caddy on the host (or equivalent) for TLS, with a public hostname.
- Go 1.26+ and Podman as the service user for `make build`.
- A Google OAuth web client, a dedicated Workspace user with the prebuilt
  Groups Reader admin role (recommended) and a service account with
  domain-wide delegation for group membership reads.
- `loginctl enable-linger "$USER"` if the service must start at boot without an
  interactive login.

Only the gateway port is published. Caddy must be able to reach host loopback
`127.0.0.1:8080`. If Caddy runs in a container, adapt its networking so it can
reach that address; this repository does not add a Caddy container.

## Build and image versions

`scripts/version.sh` derives the image tag from Git:

- a clean commit tagged `vX.Y.Z` produces `X.Y.Z`;
- other commits produce a SemVer prerelease such as
  `0.1.1-dev.4.g<sha>`;
- a dirty tracked tree adds `.dirty`.

`make build` builds `bin/wa-share` and these images:

```text
localhost/wa-share-gateway:<version>
localhost/wa-share-kiosk:<version>
```

The committed quadlets pin `0.2.0`. To deploy that release, the checked-out
commit must be the `v0.2.0` tag and `make build` must be run as the same
rootless user that runs the Quadlets. For any other version, update the two
`Image=` lines in `deploy/quadlet/*.container` before tagging, installing or
restarting them. The release workflow rejects a tag whose unit pins do not
match its version. The units use `Pull=never`, so a missing local image is an
error rather than a registry pull.

`make clean` removes the local binary and those two images. It does not remove
bind mounts, downloaded files, the Chromium profile or Podman volumes.

## Published images

Pushing a new `vMAJOR.MINOR.PATCH` tag runs the GitHub Actions release workflow.
It checks the tag against `scripts/version.sh`, requires both Quadlet `Image=`
pins to end with `:<version>`, reruns the Go tests, builds both images in a
no-push preflight, and then pushes:

```text
ghcr.io/<lowercase repository owner>/wa-share-gateway:<version>
ghcr.io/<lowercase repository owner>/wa-share-kiosk:<version>
```

The version is the tag without `v`; no `latest` tag is pushed, and tags with a
pre-release suffix fail validation. The workflow uses `GITHUB_TOKEN` with
`packages: write`; package visibility and any organization policy are controlled
in GitHub. It builds with Docker Buildx on GitHub-hosted runners, while local
`make build` uses rootless Podman.

Both images are published as multi-architecture manifests containing
`linux/amd64` and `linux/arm64`. On the amd64 GitHub-hosted runners, arm64 is
built through QEMU emulation. The versioned image reference is the same for both
architectures; Podman selects the image matching the host when pulling. Local
`make build` builds only for the host's architecture.

CI, release preflight and release publish pin the privileged QEMU binfmt helper
image to
`docker.io/tonistiigi/binfmt@sha256:400a4873b838d1b89194d982c45e5fb3cda4593fbfd7e08a02e76b03b21166f0`.
To refresh the pin, resolve the current digest with
`skopeo inspect --format '{{.Digest}}' docker://docker.io/tonistiigi/binfmt:latest`,
replace it in all three `Set up QEMU` steps and in this note, then confirm both
architectures still build. Refresh only for a deliberate QEMU upgrade, not to
follow the mutable `latest` tag.

Preflight prevents a build failure in either image from publishing the other.
A registry push failure during the final two pushes can still leave one image
published. The existing `v0.2.0` tag predates this workflow; create a new
SemVer tag to publish release images.

The committed Quadlets still reference locally built images and use
`Pull=never`. The release workflow does not modify them. To consume GHCR images,
update both `Image=` lines and set an appropriate pull policy; the pins must
still match the release version for the workflow to accept the tag. If the GHCR
package is private, authenticate the host with Podman before pulling.

## Host directories and configuration

The Quadlets use `%h/wa-share` and `%h/.config/wa-share` for the service user:

```sh
install -d -m 700 ~/wa-share/downloads ~/wa-share/chromium-profile
install -d -m 700 ~/.config/wa-share
install -m 600 deploy/quadlet/wa-share.env.example ~/.config/wa-share/wa-share.env
install -m 600 /path/to/service-account.json ~/.config/wa-share/google-service-account.json
```

Edit `~/.config/wa-share/wa-share.env`. At minimum, set the public URL, OIDC
client credentials, the Workspace domain, the allowed Google groups, the
delegated Workspace user subject and the credentials-file path. The public URL
must not include a path; the callback is derived as
`<public-url>/auth/callback`.

The service uses `keep-id:uid=1000,gid=1000`. Both images run as UID 1000, so
the host user running the units owns the bind directories and the containers
see the same UID. The Quadlet binds use `:z`/`:Z` labels for SELinux hosts; the
labels are harmless when SELinux is disabled.

The gateway mounts `~/wa-share/downloads` read-only at `/data/downloads`. The
kiosk mounts it read-write at `/home/kiosk/downloads`. The Chromium profile is
only mounted into the kiosk.

## Configuration

The application reads these variables from the environment:

| Variable | Default | Notes |
|---|---|---|
| `WA_SHARE_PUBLIC_URL` | required | Absolute URL, no path; HTTPS unless loopback dev mode |
| `WA_SHARE_DEV_INSECURE_HTTP` | `false` | Loopback-only development exception |
| `WA_SHARE_LISTEN_ADDR` | `:8080` | Listener inside the pod |
| `WA_SHARE_DOWNLOADS_DIR` | `/data/downloads` | Gateway's read-only downloads mount |
| `WA_SHARE_VNC_ADDR` | `127.0.0.1:5900` | Kiosk VNC endpoint on the pod loopback |
| `WA_SHARE_VNC_CONNECT_TIMEOUT` | `5s` | TCP connect timeout |
| `WA_SHARE_VNC_MAX_DURATION` | `30m` | Maximum duration of one WebSocket lease |
| `WA_SHARE_SESSION_TTL` | `8h` | In-memory session lifetime |
| `WA_SHARE_OIDC_ISSUER` | `https://accounts.google.com` | Google issuer; direct Google Workspace is the only supported authentication path |
| `WA_SHARE_OIDC_CLIENT_ID` | required | OIDC client ID |
| `WA_SHARE_OIDC_CLIENT_SECRET` | required | OIDC client secret |
| `WA_SHARE_OIDC_SCOPES` | `openid,email,profile` | Comma-separated |
| `WA_SHARE_OIDC_HOSTED_DOMAIN` | empty | Optional Google `hd` restriction |
| `WA_SHARE_GOOGLE_GROUPS` | required | Comma-separated allowed Workspace groups |
| `WA_SHARE_GOOGLE_ADMIN_SUBJECT` | required | Workspace user impersonated for directory reads; prefer a dedicated user with the prebuilt Groups Reader admin role |
| `WA_SHARE_GOOGLE_CREDENTIALS_FILE` | required | Service-account JSON path inside the gateway |
| `WA_SHARE_GOOGLE_GROUP_CACHE_TTL` | `1m` | Per-`(group, email)` decision cache TTL; range `5s`–`5m`; at most 4096 entries |
| `WA_SHARE_GOOGLE_RECHECK_INTERVAL` | `1m` | Active-VNC recheck interval; range `5s`–`5m` |

The OAuth client secret and the Google service-account key are secrets. Keep
the environment file and the key at mode `600` and never commit either. Missing
required configuration prevents startup. The gateway's Google client and each
`(group, email)` membership lookup are bounded by a 15-second timeout. The
per-`(group, email)` decision cache holds at most 4096 entries; expired entries
are pruned and the entry closest to expiry is evicted at capacity. Group
details and revocation windows are in [OIDC](oidc.md).

## OAuth client

Register the exact callback URL for every environment:

```text
https://wa-share.example.org/auth/callback
```

Use a separate development OAuth client if the local callback differs. The
OAuth consent screen should be internal to the Workspace organization. Enable
the Admin SDK API and configure the service account and domain-wide delegation
described in [OIDC](oidc.md#google-group-authorization-setup).

## Install and run the Quadlets

Copy the three unit files, not the environment example, to the rootless Quadlet
directory:

```sh
install -m 644 \
  deploy/quadlet/wa-share.pod \
  deploy/quadlet/wa-share-gateway.container \
  deploy/quadlet/wa-share-kiosk.container \
  ~/.config/containers/systemd/
systemctl --user daemon-reload
systemctl --user start wa-share-pod.service
```

The `[Install]` sections make the units start with the user's default target.
Lingering must be enabled for that target to run at boot:

```sh
loginctl enable-linger "$USER"
```

The generated services are transient Quadlet services; do not rely on
`systemctl --user enable` for them. Check them with:

```sh
systemctl --user status wa-share-pod.service wa-share-gateway.service wa-share-kiosk.service
journalctl --user -u wa-share-gateway.service -f
journalctl --user -u wa-share-kiosk.service -f
```

Stop the whole pod with `systemctl --user stop wa-share-pod.service`. The pod
publishes only `127.0.0.1:8080`; do not add a publish for 5900.

Group authorization is mandatory. A successful Google login is not enough; the
identity must be in an allowed group. Missing configuration prevents startup,
and Directory API failures fail closed. Active VNC sessions are invalidated and
closed when revalidation cannot verify membership.

## Caddy

The repository does not provide a Caddy service. The production Caddy site
should reverse-proxy the public hostname to host loopback:

```caddyfile
wa-share.example.org {
    reverse_proxy 127.0.0.1:8080
    header Strict-Transport-Security "max-age=31536000"
}
```

Caddy handles TLS and WebSocket upgrades. The app uses
`WA_SHARE_PUBLIC_URL=https://wa-share.example.org`; keep Caddy's original Host
header so the WebSocket origin check sees the public host. Do not publish the
gateway on a public interface just to bypass the proxy.

## WhatsApp login and profile

1. Open the public URL as an authorized user.
2. When the noVNC view is available, an administrator scans the WhatsApp Web QR
   code and confirms the persistent session.
3. The Chromium profile lives in `~/wa-share/chromium-profile`. Restarting the
   kiosk keeps the session.

Back up the profile only while the kiosk is stopped. It contains the WhatsApp
session and is sensitive. Downloads are shared by every authorized user; there
is no per-user file isolation.

Rootless Chromium may need sandbox-related adjustment depending on the host's
user-namespace and seccomp policy. Diagnose that with the container logs. Do not
add `--no-sandbox` unless that security trade-off is accepted explicitly.

## Language

The kiosk Chromium includes the `chromium-l10n` language packs and sets
`LANG=C.UTF-8` with `LANGUAGE=es`. Chromium on Linux selects its UI locale from
those environment variables, which gives it a Spanish UI. It is launched with
`--accept-lang=es-ES,es` so websites receive `es-ES,es` as the browser's
language preference and `navigator.language` is `es-ES`. This does not change a
content language that WhatsApp has already saved in the persistent profile;
change that in WhatsApp's own settings.

The noVNC interface follows the client browser's preferred languages; it has no
server-side locale setting. The vendored noVNC includes Spanish as `es`, so
setting the browser's preferred language to Spanish (Spain) selects it.

## Local development

### Easiest: loopback HTTP

This path avoids local certificates entirely:

1. Register `http://localhost:8080/auth/callback` on a development OAuth client.
2. In the environment file use:

   ```text
   WA_SHARE_PUBLIC_URL=http://localhost:8080
   WA_SHARE_DEV_INSECURE_HTTP=true
   ```

3. Build the current checkout. If its version is not `0.2.0`, update the two
   Quadlet `Image=` tags.
4. Install the units, start `wa-share-pod.service`, and open
   `http://localhost:8080`.

Google permits HTTP redirect URIs for localhost web-server testing, noVNC
treats localhost as a secure context, and the gateway disables `Secure` on
session/state cookies only in this explicit mode. The app rejects non-loopback
HTTP and production configuration must not set the flag.

The local instance still enforces Google group authorization. Use a development
service account and an allowed test group; do not introduce a development
bypass or an alternative identity provider.

### Production parity: local Caddy TLS

To test the reverse-proxy path and Secure cookies, run Caddy locally with its
internal CA:

```caddyfile
https://localhost:8443 {
    tls internal
    reverse_proxy 127.0.0.1:8080
}
```

Trust Caddy's local root (for example with `caddy trust`) and register
`https://localhost:8443/auth/callback`. Set:

```text
WA_SHARE_PUBLIC_URL=https://localhost:8443
```

Leave `WA_SHARE_DEV_INSECURE_HTTP` unset. This exercises the same TLS,
WebSocket and Secure-cookie path as production.

## Upgrades and operations

- Check out the desired release, `make build` as the service user, update any
  differing image tags in the two container units, then:

  ```sh
  systemctl --user daemon-reload
  systemctl --user restart wa-share-gateway.service wa-share-kiosk.service
  ```

- Use `make clean` only when the images are no longer wanted; it never removes
  user data.
- Download cleanup is manual. Keep the host directory permissions restricted.
- If the gateway restarts, in-memory sessions are lost and users must
  authenticate again. WhatsApp login remains in the kiosk profile.
- The gateway releases the VNC lease when the WebSocket closes or when
  `WA_SHARE_VNC_MAX_DURATION` expires.

## Troubleshooting

- **OIDC redirect mismatch:** the value in the Google client must exactly match
  `<WA_SHARE_PUBLIC_URL>/auth/callback`, including scheme and port.
- **The OIDC callback returns 503:** the group lookup failed closed. Check the
  gateway log for the Google API/credential error, domain-wide delegation, the
  allowed group addresses and the impersonated user's group-read access
  (recommended: a dedicated user with the prebuilt Groups Reader admin role).
- **A signed-in user gets Unauthorised:** the identity is not in any allowed
  group. Confirm direct or same-domain nested membership (cross-domain nested
  membership is unsupported and fails closed unless another allowed group
  confirms membership) and remember that ordinary requests can use a cached
  decision until
  `WA_SHARE_GOOGLE_GROUP_CACHE_TTL` expires.
- **Nested membership from another Workspace domain is denied:**
  `members.hasMember` rejects cross-domain nested membership and no Cloud
  Identity fallback is implemented; access may still be granted by another
  allowed group.
- **A removed member can still load downloads briefly:** the group cache allows
  reuse up to its TTL (bounded to 4096 decisions); active VNC connections are
  closed by the recheck monitor.
- **The gateway exits at startup:** look for missing required OIDC/Google
  variables or an unreadable service-account key. The group config is required.
- **Membership lookups time out or fail closed:** each `(group, email)`
  `members.hasMember` lookup has a fixed 15-second budget. Slow directory
  latency or checking several allowed groups can exhaust the request or
  revalidation budget; active VNC sessions fail closed and close when it is
  exceeded.
- **The release workflow rejects a tag or publishes nothing:** only
  `vMAJOR.MINOR.PATCH` tags are accepted; `scripts/version.sh` and both Quadlet
  pins must match the version. Pre-release tags fail validation, and the
  existing `v0.2.0` tag predates the workflow.
- **GHCR push fails:** verify that Actions has `packages: write` and that the
  repository/package permissions allow publishing to the lowercase owner
  namespace.
- **Published images are not used by the units:** the committed Quadlets still
  reference local images and `Pull=never`; update both `Image=` lines and the
  pull policy.
- **NoVNC shows a connection failure:** verify the kiosk is running and VNC is
  listening on the pod loopback; the gateway returns 502 when it cannot connect.
- **"is currently working":** another authorized user holds the single VNC
  lease. `/downloads` remains available.
- **Permission errors on downloads/profile or secret:** confirm the units,
  environment file, service-account file and bind directories belong to the
  service user and that the pod's `keep-id` mapping is unchanged.
- **Chromium does not start:** inspect the kiosk journal for sandbox or
  user-namespace failures before changing security settings.
