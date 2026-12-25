# Extension points

Direct Google Workspace group authorization, group caching and active VNC
bridge revocation are implemented. This file tracks what remains open and which
trade-offs have been deliberately accepted.

Do not replace a security boundary with a convenience bypass. If you change an
open item, update the relevant document and keep the fail-closed behavior.

## 1. Session persistence, logout and expiry cleanup

**Current state:** sessions live in memory in `internal/auth/session.go`.
Restarting the gateway logs everyone out. There is no logout route, no
background expiry sweep and no durable session store. Group revocation can
invalidate individual sessions.

**Implement:**

- Choose a durable store or explicitly keep restart-based logout as an operating
  property.
- Add a logout flow with CSRF protection and server-side deletion.
- Sweep expired sessions in the background.
- Keep session IDs out of URLs and logs; retain `HttpOnly`, `Secure` (except the
  loopback development override) and `SameSite=Lax`.

**Acceptance:** logout invalidates the server-side session and browser cookie;
logout CSRF is not possible; expired entries do not accumulate; the chosen
persistence and revocation behavior is documented.

## 2. In-flight HTTP download cancellation

**Current state:** a request is authorized when it enters the middleware. A
download that has already started can finish after its session is invalidated
or expires. New requests are still denied, and active VNC bridges are cancelled
by the revalidation monitor. This is an explicitly accepted limitation.

**Implement if required:**

- Register session-scoped HTTP request contexts and cancel them when a session
  is invalidated.
- Make the download stream observe cancellation and bound response lifetime.
- Keep the cancellation registry race-safe and shut down cleanly.

**Acceptance:** an in-progress response stops promptly after revocation without
affecting unrelated sessions.

## 3. Google group lookup tuning and cancellation contract

**Current state:** each source lookup has a fixed 15-second budget, the Google
HTTP client has a 15-second timeout, and each group listing is capped at 1000
pages. The source is queried once per allowed group per fresh check/batch. A
source that ignores context cancellation can leave an abandoned goroutine after
the lookup timeout; the current Google client is independently bounded.

This can cause fail-closed logouts for very large groups or slow directory
latency. It is not an authorization bypass.

**Implement if required:**

- Expose a tunable lookup/page budget (or budget per page plus a total cycle
  budget).
- Make context cancellation an enforced source contract, or bound/concurrency-
  limit abandoned calls.
- Consider a lower-data group-ancestry lookup for very large groups.

**Acceptance:** large groups can be queried predictably; an unavailable or
non-cooperative source cannot wedge or leak unbounded work; failures still deny.

## 4. OIDC callback and authorization test coverage

**Current state:** the group authorizer, Admin SDK wrapper, cache/revocation
behavior and bridge lifecycle have fake-based tests. The pre-existing OIDC
callback path (state/nonce/PKCE, token exchange, ID-token validation, cookie
issuance) still lacks dedicated tests. WebSocket fresh-check and lease tests
exist.

**Implement:**

- Add an end-to-end callback test with a local fake OIDC provider (discovery,
  token endpoint and JWKS): state/nonce/PKCE mismatch, expired/invalid token,
  wrong audience, unverified email, hosted-domain mismatch and success.
- Keep the success and failure paths fail-closed and cover session issuance.

**Acceptance:** the tests fail if the state/nonce/PKCE checks, signature
verification or audience validation are removed.

## 5. Operations and hardening

Open operational work, in no required order:

- Decide how to run Chromium under rootless user namespaces and seccomp.
  Test the existing kiosk image before changing security settings; never
  disable the sandbox silently.
- Add image publishing/registry policy if local images stop being sufficient.
  Quadlets pin local SemVer tags and use `Pull=never`.
- Consider an audit log of login, authorization decisions, VNC lease
  acquire/release and download access. Never log tokens, cookies or credentials.
- Add CSP and any headers required by the actual noVNC UI. The current security
  headers are `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy`.
- Add integration tests for a download while VNC is busy and for Origin
  rejection at the server boundary.
- Review download retention and cleanup. All authorized members can see every
  file; there is no uploader attribution or per-user isolation.
- Run the images and Quadlets on the target host; automated tests do not exercise
  rootless Chromium, Podman networking or the live Google Admin API.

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
