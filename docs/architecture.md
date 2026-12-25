# Architecture

## Scope

This repository contains the Go gateway and the Chromium/VNC kiosk. Caddy, Google
Workspace and the WhatsApp account are external dependencies.

The application has two separate access decisions:

1. **Authentication:** Google OIDC establishes who the user is.
2. **Authorization:** the identity must be in an allowed Google Workspace group.

Group authorization is a deliberate extension point. The current placeholder
authorizer rejects the OIDC callback, so no session is created and the protected
UI is not usable yet.

## Components

```text
Internet
   |
   v
Caddy (external, TLS, public hostname)
   |
   v  127.0.0.1:8080
Gateway (Go, UID 1000) -------- Google OIDC / Google Workspace API
   |  shares pod network
   v  127.0.0.1:5900
TigerVNC --- Openbox --- Chromium (WhatsApp Web, kiosk)
   |
   v
Host bind mounts: ~/wa-share/downloads, ~/wa-share/chromium-profile
```

Only Caddy is reachable from outside the host. The pod publishes only
`127.0.0.1:8080`. The VNC port is not published by the pod and the kiosk's VNC
server listens on `127.0.0.1` inside the shared pod network. VNC has no password;
the gateway WebSocket is the sole authenticated entry point.

Both containers run rootless under one Podman pod. The pod uses
`keep-id:uid=1000,gid=1000`; both images run as UID 1000 and the host bind
directories are owned by the rootless service user.

## Request flows

### Login and session

1. An unauthenticated HTML request is redirected to `/auth/login`.
2. `/auth/login` sets short-lived `state`, `nonce` and PKCE cookies and redirects
   to Google.
3. Google redirects back to `/auth/callback`. The gateway exchanges the code,
   verifies the ID token and extracts the identity.
4. The authorizer receives the identity. A denied identity gets the
   **Unauthorised** page; a lookup error fails closed with HTTP 503.
5. Only an authorized identity gets a server-side session and an `HttpOnly`
   session cookie.

The OIDC client has generic configuration wiring, but direct Google Workspace
authentication and authorization is the only supported path. The generic
configuration wiring is not a supported path for other identity providers. The
full flow and the group-lookup methods are described in
[OIDC authentication and authorization](oidc.md).

### Protected requests

Every protected route is wrapped by the same middleware:

- `/` and the noVNC assets
- `/downloads` and `/downloads/{name}`
- `/websockify`

The middleware requires a session, asks the authorizer about the identity, and
only then adds the identity to the request context. There is no path that
reaches noVNC or the downloads handler without passing it.

The current authorizer is an intentionally unavailable placeholder, so login
fails closed after Google authentication. It is the first extension point to
complete.

### WebSocket and lease

`GET /websockify` is a normal HTTP request until the upgrade. Before upgrading,
the gateway checks:

1. the session cookie and current group authorization (shared middleware);
2. that no other person holds the single VNC lease;
3. that the WebSocket Origin is acceptable (the WebSocket library rejects
   cross-origin handshakes by default).

It also connects to the VNC server before accepting the upgrade, so an
unavailable kiosk returns HTTP 502 rather than a half-open session. A rejected
or failed connection never leaves a lease held.

The lease is in-memory and grants one active VNC connection. Its owner's display
name is shown to other authorized users on `/`. Downloads do not use the lease
and remain available to authorized members while it is held. The connection is
bounded by `WA_SHARE_VNC_MAX_DURATION` (30 minutes by default).

The bridge preserves binary WebSocket messages and disables the library's
default 32 KiB message limit because RFB updates commonly exceed it. After the
upgrade it uses a bounded context, not the original HTTP request context.

### Downloads

Chromium downloads into `/home/kiosk/downloads`, which is the host's
`~/wa-share/downloads` bind mount. The gateway mounts the same host directory
read-only at `/data/downloads`.

Every authorized member sees every regular, non-hidden file. The list excludes
`.crdownload` partial files. The handler opens files through `os.Root`, serves
them as attachments, disables MIME sniffing, and sets `Cache-Control: no-store`.
The files are untrusted data; never execute or render them.

### noVNC

The full noVNC 1.7.0 application is vendored under
`web/static/novnc/` and embedded in the gateway binary. The gateway serves it
under `/novnc/` behind the authorization middleware. The wrapper page at `/`
embeds it in a same-origin iframe.

This is noVNC's standard application/embedding mode rather than library mode.
We do not maintain a custom RFB client. Upstream documentation:
[Embedding and deploying noVNC](https://github.com/novnc/noVNC/blob/v1.7.0/docs/EMBEDDING.md).

The site-level `mandatory.json` fixes the WebSocket path to `/websockify`,
enables automatic connection and resizing, and disables automatic reconnect.
The noVNC application's own JavaScript is not modified. Its license is included
in the vendored directory.

The iframe and the WebSocket are same-origin, so the browser sends the gateway
session cookie. An unauthorized WebSocket connection is rejected before
upgrade; noVNC's client-side settings and UI are not part of the authorization
decision.

## Trust boundaries and security notes

- Caddy terminates TLS. The gateway refuses plain HTTP unless the public URL is
  explicitly a loopback development URL and `WA_SHARE_DEV_INSECURE_HTTP=true`.
  Production cookies are `Secure`; all session cookies are `HttpOnly` and
  `SameSite=Lax`.
- The pod's network namespace is shared. VNC has no authentication; never add a
  published port for 5900 or move VNC outside the pod.
- The kiosk holds the WhatsApp login in a persistent Chromium profile. Treat
  the profile and downloads directory as sensitive application data.
- The browser is untrusted. The authorization decision is never made in
  JavaScript.
- Responses set `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`
  and `Referrer-Policy: no-referrer`. Caddy is the appropriate place for HSTS.
- The OIDC session is in memory. A gateway restart logs everyone out. That is
  an accepted skeleton limitation, not a revocation guarantee.

## Code map

| Path | Responsibility |
|---|---|
| `cmd/wa-share/` | Configuration wiring, placeholder authorizer, HTTP server lifecycle |
| `internal/config/` | Environment loading and public-URL/cookie validation |
| `internal/auth/` | OIDC flow, token validation, sessions, authorizer interface |
| `internal/server/` | Authorization middleware, pages, downloads, WebSocket route |
| `internal/lease/` | Single-holder VNC lease |
| `internal/vnc/` | WebSocket-to-TCP bridge |
| `web/templates/` | Viewer, busy, unauthorized and downloads pages |
| `web/static/novnc/` | Vendored noVNC application and license |
| `deploy/quadlet/` | Rootless pod, containers and environment example |

## Known gaps

The current skeleton intentionally leaves these open; see
[Extension points](extension-points.md) for details and acceptance criteria.

- Google Workspace group lookup and nested group support.
- Revocation of active sessions and WebSocket connections.
- Persistent sessions, logout and background expiry cleanup.
- Runtime verification of rootless Chromium sandbox settings.
