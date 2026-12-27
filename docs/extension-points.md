# Extension points

Direct Google Workspace group authorization, group caching and active VNC
bridge revocation are implemented. Unit tests, CI, static/style analysis and
tagged GHCR image publishing are also in place. This file tracks what remains
open and which trade-offs have been deliberately accepted.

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

**Current state:** each `(group, email)` membership lookup has a fixed
15-second budget and the Google HTTP client has a 15-second timeout. Ordinary
requests cache each `(group, email)` decision for the group cache TTL; fresh
checks and revalidation call `members.hasMember` per distinct normalized
identity and allowed group, stopping at the first confirming group. Fresh
batches deduplicate identities by normalized email. There is no full
member-list fetch; each check is a single per-user lookup. The decision cache
holds at most 4096 entries: expired entries are pruned when a decision is
stored, the entry closest to expiry is evicted at capacity, and per-key
generation/in-flight state is removed once no lookup for that key is active. A
source that ignores context cancellation can leave an abandoned goroutine after
the lookup timeout; the current Google client is independently bounded.

`members.hasMember` resolves direct and same-domain nested membership only.
Cross-domain nested membership returns an API error and fails closed unless
another allowed group confirms membership; no Cloud Identity fallback is
implemented.

Fresh-check and revalidation call volume scales with distinct identities ×
allowed groups, stopping at the first confirming group per identity. The
in-memory VNC lease allows only one active bridge, which normally limits
revalidation to one active identity; ordinary HTTP requests are bounded by the
decision cache. Slow directory latency or many distinct identities/allowed
groups can still cause fail-closed denials. It is not an authorization bypass.

**Implement if required:**

- Expose a tunable per-lookup budget (or a total revalidation-cycle budget).
- Make context cancellation an enforced source contract, or bound/concurrency-
  limit abandoned calls.
- Decide explicitly whether a Cloud Identity fallback for cross-domain nested
  groups is needed; do not add it silently or widen access.

**Acceptance:** lookups and revalidation stay predictably bounded; an
unavailable or non-cooperative source cannot wedge or leak unbounded work;
cache and in-flight state remain bounded, failures still deny and cross-domain
nested lookups remain fail-closed unless another group confirms membership.

## 4. Operations and hardening

Open operational work, in no required order:

- Decide how to run Chromium under rootless user namespaces and seccomp.
  Test the existing kiosk image before changing security settings; never
  disable the sandbox silently.
- Consider an audit log of login, authorization decisions, VNC lease
  acquire/release and download access. Never log tokens, cookies or credentials.
- Add CSP and any headers required by the actual noVNC UI. The current security
  headers are `X-Content-Type-Options`, `X-Frame-Options` and `Referrer-Policy`.
- Review download retention and cleanup. All authorized members can see every
  file; there is no uploader attribution or per-user isolation.
- Exercise the release workflow with a real SemVer tag and verify GHCR package
  permissions and visibility. Preflight prevents a build failure in one image
  from publishing the other; a registry push failure after preflight can still
  leave one image published.
- Add deterministic tests for the late VNC handshake revocation fences and the
  command startup path; those branches are not deterministically covered.
- Run the images and Quadlets on the target host; automated tests do not exercise
  rootless Chromium, Podman networking or the live Google Admin API.

## 5. noVNC upgrades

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
