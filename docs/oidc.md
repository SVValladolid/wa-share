# OIDC authentication and authorization

The application makes two separate decisions:

1. **Authentication:** identify the person through Google OIDC.
2. **Authorization:** prove that the authenticated person is in an allowed
   Google Workspace group.

Direct Google Workspace authentication and Admin SDK group authorization are the
only supported path. Google's OIDC ID tokens do **not** contain Group
membership; the group check uses the Directory API separately. The `hd` claim
is a domain filter, not group membership.

## What is implemented

- OIDC discovery for the configured issuer at startup.
- Authorization Code flow with PKCE and a confidential client secret.
- Random `state`, `nonce` and PKCE values in short-lived, `HttpOnly` cookies.
- ID-token signature, issuer, audience and expiry validation through
  `go-oidc`.
- Nonce and state checks, `email_verified`, and an optional hosted-domain
  (`hd`) check.
- Google Admin SDK group authorization through a service account with
  domain-wide delegation and a delegated Workspace user.
- Per-user membership checks through `members.hasMember`, covering direct and
  same-domain nested membership. Cross-domain nested membership is not
  supported by this endpoint; such a lookup fails closed unless another allowed
  group confirms membership.
- Per-`(group, email)` membership decision caching bounded to 4096 entries
  (expired entries pruned, oldest evicted at capacity), cache-generation
  fencing, timeouts and fail-closed handling.
- Fresh authorization before every WebSocket upgrade and periodic revalidation
  of active VNC bridges.
- Single-session VNC lease, forced closure of an active bridge when its session
  loses authorization, and release of the lease.
- Server-side sessions in memory, with a configurable lifetime (8 hours by
  default).

The ID token is not stored; the application does not request offline access.
The OIDC session is not persisted across gateway restarts, and logout is not
implemented.

## Configuration

The gateway refuses to start if the required OIDC or Google configuration is
missing.

| Variable | Default | Purpose |
|---|---|---|
| `WA_SHARE_PUBLIC_URL` | required | Origin used for the callback and cookie policy |
| `WA_SHARE_OIDC_ISSUER` | `https://accounts.google.com` | Google OIDC issuer; direct Google is the only supported path |
| `WA_SHARE_OIDC_CLIENT_ID` | required | OAuth web client ID |
| `WA_SHARE_OIDC_CLIENT_SECRET` | required | OAuth web client secret |
| `WA_SHARE_OIDC_SCOPES` | `openid,email,profile` | Comma-separated OIDC scopes |
| `WA_SHARE_OIDC_HOSTED_DOMAIN` | empty | Optional Google `hd` restriction |
| `WA_SHARE_GOOGLE_GROUPS` | required | Comma-separated allowed group addresses |
| `WA_SHARE_GOOGLE_ADMIN_SUBJECT` | required | Workspace user impersonated by the service account; prefer a dedicated user with the prebuilt Groups Reader admin role |
| `WA_SHARE_GOOGLE_CREDENTIALS_FILE` | required | Service-account JSON path |
| `WA_SHARE_GOOGLE_GROUP_CACHE_TTL` | `1m` | Per-`(group, email)` decision cache TTL; allowed range `5s`–`5m` |
| `WA_SHARE_GOOGLE_RECHECK_INTERVAL` | `1m` | Active-VNC revalidation interval; allowed range `5s`–`5m` |
| `WA_SHARE_SESSION_TTL` | `8h` | In-memory session lifetime |

The redirect URI is `<WA_SHARE_PUBLIC_URL>/auth/callback`. Group addresses and
the delegated subject (`WA_SHARE_GOOGLE_ADMIN_SUBJECT`) must be valid email
addresses. The service account key is a secret and must not be committed.

## Google OAuth client

Create a **Web application** OAuth client in the Google Cloud project:

1. Enable the Admin SDK API for group reads.
2. Add the exact redirect URI, for example
   `https://wa-share.example.org/auth/callback`.
3. Configure the OAuth consent screen for internal Workspace use.
4. Put the client ID and secret in the gateway environment file.
5. Set `WA_SHARE_OIDC_HOSTED_DOMAIN` to the Workspace domain when accounts from
   other domains must be rejected.

## Google group authorization setup

### Service account and domain-wide delegation

1. Create a service account in the same Google Cloud project. Download one
   JSON key; it is a secret.
2. Enable the Admin SDK API for the project.
3. In the Admin console, open **Security > Access and data control > API
   controls > Domain-wide delegation**. Add the service account's client ID
   with the scope:

   ```text
   https://www.googleapis.com/auth/admin.directory.group.readonly
   ```

4. Choose the Workspace user the gateway will impersonate for directory reads.
   Prefer a dedicated user with the prebuilt **Groups Reader** admin role (or
   equivalent group-read access) rather than an everyday login or a super-admin
   account. It must be able to read each allowed group and its members.
5. Put the key at `~/.config/wa-share/google-service-account.json` with mode
   `600`. The gateway Quadlet mounts it read-only at
   `/run/secrets/google-service-account.json`.
6. Put the allowed group addresses in `WA_SHARE_GOOGLE_GROUPS` and the
   impersonated user in `WA_SHARE_GOOGLE_ADMIN_SUBJECT`.

The delegated read scope lets the service account check group membership. It
does not let it modify groups or read unrelated user data.

### Membership lookup

The implementation in `internal/googleadmin/directory.go` calls the Admin SDK
`members.hasMember` endpoint for one normalized email and one allowed group,
using the group-read-only scope above. A valid cached decision for that
`(group, email)` can satisfy an ordinary request without a call. On a cache
miss or fresh check, allowed groups are checked in order and the check stops at
the first group that confirms membership. A fresh batch deduplicates identities
by normalized email within that batch. There is no full member-list fetch;
each check is a single per-user lookup.

- The API resolves direct and same-domain nested membership.
- Cross-domain nested membership is not supported by `members.hasMember`; the
  API rejects it and the gateway treats that as a failed lookup. The check
  fails closed unless another allowed group confirms membership. No Cloud
  Identity fallback is implemented.
- Group addresses and identity emails are normalized (trimmed and
  case-insensitive) before the check.

Google documents the endpoint in the
[`members.hasMember` reference](https://developers.google.com/workspace/admin/directory/reference/rest/v1/members/hasMember).

Cloud Identity's
[`checkTransitiveMembership`](https://docs.cloud.google.com/identity/docs/reference/rest/v1/groups.memberships/checkTransitiveMembership)
is not used: it is limited to certain Enterprise and Cloud Identity Premium
editions and has historically been unavailable to Google Workspace for
Nonprofits. Adding it as a cross-domain nested fallback would be a separate
decision and is deliberately not implemented.

### Multi-group semantics

`WA_SHARE_GOOGLE_GROUPS` is an allowlist. A membership confirmation from any
allowed group grants access. If one group lookup fails, the other groups are
still checked; an error is returned only when no group confirms membership and
at least one lookup failed. This prevents one broken or unreadable group from
denying a member who is confirmed by another allowed group.

## Runtime behavior

### Authentication and session creation

1. An unauthenticated HTML request is redirected to `/auth/login`.
2. `/auth/login` sets the OIDC state, nonce and PKCE cookies and redirects to
   Google.
3. Google redirects back to `/auth/callback`. The gateway exchanges the code,
   verifies the ID token and extracts the identity.
4. The callback checks group membership through the authorizer. A denied
   identity gets the **Unauthorised** page; an error is returned only when no
   group confirms membership and at least one lookup failed, which fails closed
   with HTTP 503.
5. An authorized identity gets a server-side session and an `HttpOnly` cookie.

The callback, ordinary protected HTTP requests and downloads use the
short-lived per-`(group, email)` membership decision cache, which is bounded to
4096 entries. `WA_SHARE_GOOGLE_GROUP_CACHE_TTL` bounds how long a cached
decision (allow or deny) can be reused for the same group and normalized email.
If that decision has expired, was evicted at capacity, or is otherwise absent,
it is checked through `members.hasMember` again; if that lookup fails, the
request fails closed unless another allowed group confirms membership.

The code requires `auth.ServerAuthorizer`, which includes both
`AuthorizeFresh` and `AuthorizeFreshBatch`. There is no cached fallback for a
WebSocket upgrade or active-bridge revalidation.

### Timeouts, errors and cache fencing

- The Google HTTP client and token source have a 15-second timeout.
- Each `(group, email)` source lookup has a 15-second budget.
- Each request authorization decision has a 30-second budget.
- A revalidation cycle is bounded by
  `min(WA_SHARE_GOOGLE_RECHECK_INTERVAL, 30s)`.
- A source call that ignores cancellation is abandoned at the lookup deadline
  so it cannot wedge later cycles; the Google client is independently bounded
  by its HTTP timeout.
- Per-`(group, email)` cache writes are generation-fenced so an older, slower
  refresh cannot overwrite a newer decision.
- The decision cache holds at most 4096 entries; expired entries are pruned
  when a decision is stored, and the entry closest to expiry is evicted at
  capacity. Per-key generation/in-flight state is removed once no lookup for
  that key is active.
- A lookup error is never treated as membership. A failed latest refresh
  removes the cached allow or deny for that `(group, email)` without removing
  other cached decisions; an older, abandoned refresh cannot overwrite or
  remove a newer decision.

### WebSocket authorization

`GET /websockify` is checked before the upgrade:

1. session cookie and cached authorization by the shared middleware;
2. a fresh group check in the WebSocket handler (no cache);
3. an available single VNC lease;
4. an acceptable WebSocket Origin.

A denied or unverifiable fresh check invalidates the session, creates no lease
and returns an HTTP error before the upgrade. A new WebSocket does not rely on a
previous page load's authorization decision.

### Active VNC revocation

At each `WA_SHARE_GOOGLE_RECHECK_INTERVAL`, the gateway performs one batch
refresh:

1. for every distinct normalized email among active VNC bridge identities,
   check every allowed group fresh with `members.hasMember` until one confirms
   membership;
2. a lookup error for one group does not stop the remaining groups or
   identities;
3. when no group confirms membership — including a denial or a lookup error
   after all groups are checked — invalidate the session, cancel the bridge,
   close its WebSocket promptly and release the VNC lease.

Lookup volume per cycle is at most distinct active identities × allowed groups,
stopping at the first confirming group for each identity. The single VNC lease
allows one active bridge, so there is normally at most one active identity to
revalidate.

Only bridges with an active VNC connection are polled. Idle sessions are not
polled; their next HTTP request is checked against the group cache, so an idle
session can receive cached authorization until the cache TTL expires. The
active revocation window is up to the recheck interval plus one bounded cycle.
It is a polling design, not an event-driven notification mechanism.

An already-started HTTP download may finish after its session is invalidated or
expires. New requests still pass through the authorization middleware. This is
an accepted limitation; download responses are not force-cancelled mid-stream.

### Failure behavior

| Condition | Result |
|---|---|
| No session on an HTML navigation | Redirect to `/auth/login` |
| No session on WebSocket/API-like request | HTTP 401 |
| Invalid state, nonce, code or ID token | HTTP 403; no session |
| Authenticated identity not in an allowed group | `Unauthorised` page; no session on callback |
| No group confirms and at least one group lookup fails during callback or ordinary request | HTTP 503; fail closed |
| No group confirms and at least one group lookup fails during active-VNC revalidation | Session invalidated and bridge closed |
| Cross-domain nested membership lookup | Treated as a failed group lookup; another confirming group may still grant access, otherwise fail closed |
| Authorized, VNC lease taken | HTTP 409 before WebSocket upgrade |
| Group removed while VNC is active | Bridge closed within the recheck interval plus one bounded cycle |
| Group removed with only an idle session | Next request is denied once the group-cache TTL expires |
| Group removed while a download is in flight | The in-flight response may finish |

## Code map

| Path | Responsibility |
|---|---|
| `internal/auth/oidc.go` | OIDC login start, callback, PKCE/state/nonce and ID-token validation |
| `internal/auth/session.go` | In-memory sessions, cookies, session enumeration and invalidation |
| `internal/auth/group.go` | Group allowlist, per-decision cache, fresh/batch checks and timeouts |
| `internal/googleadmin/directory.go` | Admin SDK client, delegated service account and `members.hasMember` checks |
| `internal/server/server.go` | Request authorization, OIDC callback wiring, WebSocket checks and active-session monitor |
| `internal/vnc/vnc.go` | Lease, WebSocket bridge, connection fencing and cancellation |

## Local testing and HTTPS

The quickest local loop:

- Configure a development OAuth client with
  `http://localhost:8080/auth/callback`.
- Configure the Google group/service-account settings in the environment file.
  The gateway still requires them; there is no development auth bypass.
- Set `WA_SHARE_PUBLIC_URL=http://localhost:8080` and
  `WA_SHARE_DEV_INSECURE_HTTP=true`.
- The browser treats localhost as a secure context, so noVNC still runs;
  cookies are not `Secure` in this mode.

[Google permits localhost HTTP redirect URIs](https://developers.google.com/identity/protocols/oauth2/web-server#uri-validation)
for web-server testing. Never set the development flag for a non-loopback host;
the application rejects that combination. For a production-like local setup,
use Caddy with an internal certificate and an HTTPS public URL; see
[Deployment and local development](deployment.md#local-development).

## Remaining limitations

- Sessions are in memory; restarting the gateway logs everyone out.
- Logout and persistent session storage are not implemented.
- Already-started HTTP downloads are not cancelled after revocation.
- `members.hasMember` resolves only direct and same-domain nested membership;
  cross-domain nested lookups fail closed unless another allowed group confirms
  membership.
- The OIDC flow is exercised against a local fake provider, and the Google group
  source through fake directory responses; live Google endpoints, domain-wide
  delegation and a live Admin API were not exercised in this environment.
