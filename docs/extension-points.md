# Extension points

These are intentionally incomplete. The code protects the intended boundary
with fail-closed placeholders; do not replace a placeholder with a fake allow
decision. Search for `TODO(extension)` in the source.

## 1. Google Workspace group authorization

**Current state:** `notConfiguredAuthorizer` in `cmd/wa-share/main.go` returns an
error. The OIDC login flow can authenticate, but the callback stops with HTTP
503 and never creates a session, so protected requests have no session. The
authorizer interface lives in `internal/auth/auth.go`.

**Implement:**

- Add a direct Google Admin SDK authorizer using the service account and
  domain-wide delegation described in [OIDC](oidc.md).
- Check membership in an allowlisted group, including nested members
  (`members.list` with `includeDerivedMembership=true`, or a bounded group
  ancestry walk).
- Add explicit configuration for the group addresses, delegated admin subject
  and credentials file; mount the key read-only in the gateway Quadlet.
- Cache results with a documented TTL and fail closed on errors.
- Replace the placeholder in `cmd/wa-share/main.go` and add focused tests for
  member, non-member, nested member, API error and cache-expiry cases.

**Acceptance:** a configured member reaches `/` and `/downloads`; a signed-in
non-member gets the Unauthorised page and cannot open the WebSocket; directory
errors do not grant access; no group data is exposed in client code.

## 2. Revoke active sessions and VNC connections

**Current state:** once group authorization is implemented, authorization is
checked on every new request, including WebSocket upgrades, but a session that
is already approved can continue until its WebSocket closes or its 8-hour
session expires. The bridge has the hook in `internal/vnc/vnc.go`.

**Implement:**

- Maintain a registry of authorized sessions and their active WebSocket
  contexts, keyed by identity or session ID.
- Revalidate active sessions on a configurable interval and invalidate sessions
  on a definitive denial.
- Cancel the bridge context, close the WebSocket and release the lease when an
  active user loses access.
- Decide and document how directory API failures affect active sessions;
  transient errors must not become an allow decision.

**Acceptance:** membership removal prevents new requests and new WebSocket
connections after a fresh check or when the cache TTL expires; an active VNC
connection is closed within the configured interval and the lease becomes
available.

## 3. Session lifecycle

**Current state:** sessions are stored in memory in `internal/auth/session.go`.
Restarting the gateway logs everyone out. There is no logout route, no
background expiry sweep and no revocation API.

**Implement:**

- Choose a durable store or explicitly accept restart-based logout as an
  operating property.
- Add a logout flow with CSRF protection and server-side deletion.
- Sweep expired sessions in the background.
- Keep session IDs out of URLs and logs; retain `HttpOnly`, `Secure` (except the
  loopback development override) and `SameSite=Lax`.

**Acceptance:** logout invalidates the server-side session and browser cookie;
logout CSRF is not possible; expired entries do not accumulate; the chosen
persistence and revocation behavior is documented.

## 4. OIDC broker mode

**Current state:** the OIDC client accepts a configured issuer, but there is no
group-claim handling or broker-specific trust configuration. The documented
default is still direct Google authentication plus the admin API.

**Implement, only if a broker is actually adopted:**

- Add configuration for the groups claim and accept the broker's issuer.
- Extend the identity to carry validated group claims.
- Implement a claim-based authorizer that still applies a documented
  revalidation/refresh policy.
- Update the Quadlets, environment example and [OIDC](oidc.md) instructions.

**Acceptance:** broker group claims are semantically validated and rechecked;
the Google-specific `hd` rule does not accidentally apply to broker identities;
the active-session behavior is as strong as the direct path.

## 5. Operations and hardening

Open operational work, in no required order:

- Decide how to run Chromium under rootless user namespaces and seccomp.
  Test the existing kiosk image before changing security settings; never
  disable the sandbox silently.
- Add image publishing/registry policy if local images stop being sufficient.
  Quadlets currently pin local SemVer tags and use `Pull=never`.
- Consider an audit log of login, authorization decisions, VNC lease
  acquire/release and download access. Never log tokens, cookies or credentials.
- Add CSP and any headers required by the actual noVNC UI. The current security
  headers are `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy`.
- Add integration tests for OIDC callback validation, WebSocket auth/lease
  ordering, and safe download handling. The existing test target compiles all
  packages but the repository has no test suites yet.
- Review download retention and cleanup. All authorized members can see every
  file; there is no uploader attribution or per-user isolation.

## 6. noVNC upgrades

The vendored application is noVNC 1.7.0. Its JavaScript and CSS are upstream
files; only the site configuration (`mandatory.json`) is ours.

To upgrade:

1. Replace the complete runtime (`vnc.html`, `app/`, `core/`, `vendor/`) and
   `LICENSE.txt` from the same upstream release.
2. Preserve the site's `mandatory.json` settings or reapply them after the
   upgrade.
3. Run the UI through the authenticated gateway and confirm the WebSocket still
   goes to `/websockify` with the session cookie.
4. Do not fork noVNC's JavaScript to add authorization. That boundary stays in
   the gateway.
