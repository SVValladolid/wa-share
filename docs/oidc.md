# OIDC authentication and authorization

The application makes two separate decisions:

1. **Authentication:** identify the person through OIDC.
2. **Authorization:** prove that the authenticated person is in an allowed
   Google Workspace group.

The second decision is still the fail-closed placeholder in
`cmd/wa-share/main.go`. Until it is replaced, successful Google
authentication ends in HTTP 503 and no session is created.

## What the skeleton implements

- OIDC discovery for the configured issuer at startup.
- Authorization Code flow with PKCE and a confidential client secret.
- Random `state`, `nonce` and PKCE values in short-lived, `HttpOnly` cookies.
- ID-token signature, issuer, audience and expiry validation through
  `go-oidc`.
- Nonce and state checks, `email_verified`, and an optional hosted-domain
  (`hd`) check.
- Server-side sessions in memory, with a configurable lifetime (8 hours by
  default).
- A per-request `auth.Authorizer` decision; the WebSocket route is wrapped in
  the same middleware and therefore checks authorization before upgrading.
- Fail-closed behavior: a token or authorizer error never creates or extends a
  session.

The `hd` check is a domain filter, not group membership. The ID token is not
stored; the application does not request offline access.

Configuration used by the code:

| Variable | Purpose |
|---|---|
| `WA_SHARE_PUBLIC_URL` | Origin used for the callback and cookie policy |
| `WA_SHARE_OIDC_ISSUER` | Defaults to `https://accounts.google.com` |
| `WA_SHARE_OIDC_CLIENT_ID` | OIDC client |
| `WA_SHARE_OIDC_CLIENT_SECRET` | OIDC client secret |
| `WA_SHARE_OIDC_SCOPES` | Defaults to `openid,email,profile` |
| `WA_SHARE_OIDC_HOSTED_DOMAIN` | Optional `hd` restriction |
| `WA_SHARE_SESSION_TTL` | Session lifetime |

The redirect URI is `<WA_SHARE_PUBLIC_URL>/auth/callback`.

## Direct Google authentication

Create a **Web application** OAuth client in the Google Cloud project:

1. Enable the APIs you need. Authentication uses Google OIDC; group reads use
   the Admin SDK Directory API.
2. Add the exact redirect URI:
   `https://wa-share.example.org/auth/callback`.
3. Configure the OAuth consent screen for internal Workspace use.
4. Put the client ID and secret in the gateway environment file. Do not commit
   them.
5. Set `WA_SHARE_OIDC_HOSTED_DOMAIN` to the Workspace domain if the OIDC client
   should reject Accounts outside it.

Google's OIDC ID tokens do **not** contain Google Workspace group membership.
The group check must call the Directory API (or delegate to a broker; see
below). Do not treat the `hd` claim as sufficient authorization.

## Direct group authorization

### Google Cloud and Workspace setup

1. Create a service account in the same Google Cloud project. Download one
   JSON key; it is a secret.
2. Enable the Admin SDK API for the project.
3. In the Admin console, open **Security > Access and data control > API
   controls > Domain-wide delegation**. Add the service account's client ID
   with the scope:

   ```text
   https://www.googleapis.com/auth/admin.directory.group.readonly
   ```

4. Choose a Workspace admin account that the gateway will impersonate for
   directory reads. It must be able to read the allowed group and its members;
   it does not need to be the everyday login account.
5. Mount the key read-only into the gateway and point the eventual authorizer
   configuration at it. The commented `Volume` line in
   `deploy/quadlet/wa-share-gateway.container` shows the expected shape.

The delegated read scope lets the service account list group membership. It
does not let it modify groups or read unrelated user data.

### Membership lookup

Set an allowlist of group addresses. For each allowed group, the simplest
correct lookup that includes nested groups is:

1. Call the Admin SDK `members.list` endpoint with
   `includeDerivedMembership=true` and page through the result:
   `GET https://admin.googleapis.com/admin/directory/v1/groups/{groupKey}/members`.
2. Match the authenticated identity's email (case-insensitive) against the
   returned user entries.
3. Treat the result as membership in that allowed group.

This API includes indirect memberships when requested; Google documents the
parameter as "Whether to list indirect memberships" in the
[`members.list` reference](https://developers.google.com/workspace/admin/directory/reference/rest/v1/members/list).
It requires the Directory API group read scope above.

For a very large allowed group, an alternative is to walk ancestry:

1. [`groups.list`](https://developers.google.com/workspace/admin/directory/v1/guides/manage-groups)
   with `userKey=<user primary email>` returns the user's groups.
2. For each group, `groups.list` with `userKey=<group primary email>` returns
   the groups that contain it.
3. Repeat with pagination, a visited set and a depth limit until the allowed
   group is found.

Cloud Identity's
[`checkTransitiveMembership`](https://docs.cloud.google.com/identity/docs/reference/rest/v1/groups.memberships/checkTransitiveMembership)
is purpose-built for a single user/group query, but it is limited to certain
Enterprise and Cloud Identity Premium editions and has historically been
unavailable to Google Workspace for Nonprofits. Do not make it the only path
without checking the edition.

### Implementation contract

Implement `auth.Authorizer` and replace `notConfiguredAuthorizer` in
`cmd/wa-share/main.go`:

```go
type Authorizer interface {
    Authorize(ctx context.Context, identity auth.Identity) (bool, error)
}
```

The implementation should:

- use service-account impersonation, not the end user's OAuth token;
- page through API results;
- cache per-group results for a short TTL to protect API quota;
- treat an API error as an error, never as membership;
- log the identity and reason without logging tokens or credentials.

The environment names for these settings are not wired yet. A reasonable
extension is `WA_SHARE_GOOGLE_GROUPS`, `WA_SHARE_GOOGLE_ADMIN_SUBJECT` and
`WA_SHARE_GOOGLE_CREDENTIALS_FILE`.

### Revocation and active connections

The current middleware checks the authorizer on every new protected request.
That is enough to stop a removed member from starting any new page, download or
WebSocket once authorization is implemented and the check is not served from a
stale cache. It does **not** close a WebSocket that is already running.

The intended design is:

- keep the request authorization cache short (a few minutes at most);
- re-check the active VNC session periodically; on a definitive denial, cancel
  its context, close both directions of the bridge and release the lease;
- force a fresh check when a new VNC connection is attempted, rather than
  relying on a long cached value;
- fail closed on a fresh check, and only close an active connection on a
  definitive denial if transient API errors should not interrupt service.

Tracking active connections and their cancel functions is not implemented yet.
The bridge carries the TODO in `internal/vnc/vnc.go`; persistent sessions and
logout are also extension points. Immediate event-driven revocation would need
additional Google Workspace notification infrastructure and is not required for
the initial design.

## Local testing and HTTPS

For the quickest local loop:

- Set `WA_SHARE_PUBLIC_URL=http://localhost:8080` and
  `WA_SHARE_DEV_INSECURE_HTTP=true`.
- Register `http://localhost:8080/auth/callback` on the OAuth client.
  [Google permits localhost HTTP redirect URIs](https://developers.google.com/identity/protocols/oauth2/web-server#uri-validation)
  for web-server testing.
- The browser treats localhost as a secure context, so noVNC still runs;
  cookies are not `Secure` in this mode.

Never set the development flag for a non-loopback host. The application rejects
that combination. For a production-like local setup, use Caddy with an internal
certificate and an HTTPS public URL; see
[Deployment and local development](deployment.md#local-development).

## Alternative: an OIDC broker

A broker makes the gateway an OIDC client of the broker and leaves Google
federation and group synchronization to the broker. This changes the trust
boundary; it is not implemented by the current code.

### Trade-off

Bringing up an Authentik or Keycloak instance, its database/Redis, Google
federation, group synchronization, an OIDC application and group-claim mapping,
plus backups and upgrades, is more operational work than the direct path for a
single application. It can reduce Go code, but active revocation then depends
on broker synchronization and token/session lifetime. Use a broker only if it is
already operated or multiple applications need the same federation.

### Authentik path

[Authentik documents a Google Workspace SAML source](https://docs.goauthentik.io/users-sources/sources/social-logins/google/workspace/)
that can receive and sync group membership; Google's plain OIDC userinfo does
not include groups. The outline is:

1. Run Authentik as a production service with its database and Redis, and
   back it up.
2. In Google Workspace, create a custom SAML application for Authentik and add
   the group membership attribute. Google
   [caps the groups sent in one SAML response at 75](https://knowledge.workspace.google.com/admin/apps/about-group-membership-mapping?hl=en),
   and nested behavior depends on how that mapping is configured.
3. In Authentik, add the Google Workspace SAML source, map group membership,
   and synchronize the relevant group. The SAML group claim commonly used by
   Authentik is `http://schemas.xmlsoap.org/claims/Group`.
4. Create an OIDC provider/application for wa-share in Authentik and add a
   groups claim to its scope mapping.
5. Change the gateway's issuer, client ID and secret to the Authentik
   application. Disable the Google-specific hosted-domain check or map an
   equivalent claim.
6. Extend `auth.Identity` and the token handling to carry the groups claim, and
   implement an authorizer that checks the configured group(s).

Revocation still needs a revalidation strategy: Authentik learns group changes
when it synchronizes or a user logs in, and the gateway will not see a change
until it rechecks. Do not assume the claim is live membership.

### Keycloak path

Keycloak's standard Google identity provider does not expose Google Workspace
groups. Achieving the same result requires a custom identity-provider mapper or
extension that reads group membership from Google (potentially using the
Cloud Identity or Directory API), or a separate group-sync mechanism. That is
more setup than Authentik's documented SAML source.

### Gateway changes for any broker

- Keep OIDC discovery and the authorization-code/PKCE flow.
- Accept the broker's issuer and client credentials.
- Read and validate the broker's groups claim (scope and claim name must be
  fixed by configuration).
- Replace the authorizer with a group-claim authorizer; still apply current
  membership or a refresh policy before granting access.
- Ensure the broker callback URL is
  `<WA_SHARE_PUBLIC_URL>/auth/callback`.

## Current failure behavior

| Condition | Result |
|---|---|
| No session on an HTML navigation | Redirect to `/auth/login` |
| No session on WebSocket/API-like request | HTTP 401 |
| Invalid state, nonce, code or ID token | HTTP 403; no session |
| Authenticated identity not in the allowed group | `Unauthorised` page, HTTP 403 |
| Authorizer lookup error | HTTP 503; no new session |
| Authorized, VNC lease taken | HTTP 409 before WebSocket upgrade |
| Valid session but group removed while VNC is active | Not yet enforced against the live WebSocket |

The last row is the main security gap remaining after group authorization is
implemented.
