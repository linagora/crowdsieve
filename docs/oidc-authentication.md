# Authentication

CrowdSieve supports two authentication modes for the dashboard:

| Mode      | When to use                                                                                                                                                                       |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `oidc`    | Standard OpenID Connect deployment. The dashboard handles the login flow itself via the iron-session cookie. Documented in this page.                                             |
| `headers` | A trusted reverse proxy (LemonLDAP-NG handler, NGINX `auth_request`, Apache `mod_auth_*`, etc.) authenticates the user upstream and forwards their identity via `Auth-*` headers. |
| `none`    | No authentication enforced. Default when neither OIDC nor headers mode is configured (a warning is logged at startup; set `AUTH_MODE=none` explicitly to acknowledge it).         |

The mode is selected via `AUTH_MODE` (`oidc` | `headers` | `none`). When unset, the dashboard auto-detects: `oidc` if `OIDC_ISSUER` and `OIDC_CLIENT_ID` are set, otherwise `none`. In that last case anyone who can reach the dashboard can read all data and ban or unban any IP, so the dashboard logs a prominent warning at startup; an explicit `AUTH_MODE=none` only logs a notice. An unknown `AUTH_MODE` value is ignored with a warning. The provided `docker-compose.yml` publishes the dashboard on `127.0.0.1` only (`DASHBOARD_BIND`) for this reason. Jump to [HTTP Headers Mode](#http-headers-mode-lemonldap-ng-handler) for the proxy-based setup.

### Cross-site request protection

In every mode, including `none`, the dashboard rejects with HTTP **403** any `POST`, `PUT`, `PATCH` or `DELETE` on `/api/*` that the browser flags as coming from another site: a `Sec-Fetch-Site` header other than `same-origin`, or an `Origin` whose host is neither the request's `Host`, the first `X-Forwarded-Host` entry, nor the host of `NEXTAUTH_URL`. `/api/auth/backchannel-logout`, called server-to-server by the OIDC provider, is exempt. The routes that take a JSON body (ban, unban, analyzer run) also require `Content-Type: application/json` and answer **415** otherwise, which an HTML form cannot send.

Behind a reverse proxy that rewrites the `Host` header, make it send `X-Forwarded-Host` (or set `NEXTAUTH_URL`) so that same-origin requests from the dashboard UI are recognized.

### Host names accepted without authentication

In `none` mode, a web page could rebind its own domain name to the address of the dashboard (DNS rebinding) and then read and write through the browser of someone who can reach it. The dashboard therefore answers **403** to any request, `GET` included, whose `Host` or `X-Forwarded-Host` is not one of:

- `localhost`, `*.localhost` or an IP address;
- a name without a dot, such as a Docker service name;
- the host of `NEXTAUTH_URL`;
- a name listed in `DASHBOARD_ALLOWED_HOSTS`, separated by commas. `*.example.com` accepts the subdomains of `example.com`, and `*` disables the check.

Ports are ignored. Rejected names are logged once. The Helm chart passes its ingress hosts, `dashboard.publicUrl` and its service names; add others to `dashboard.allowedHosts`. The `oidc` and `headers` modes do not check host names. In `headers` mode, set [`AUTH_PROXY_SECRET`](#proxy-shared-secret) to be protected.

**Behind a reverse proxy**, the dashboard can only check the name that the proxy forwards. The proxy must keep the original `Host` or send it in `X-Forwarded-Host`, or reject unknown host names itself. NGINX does neither by default: use `proxy_set_header Host $host;`. Otherwise a rebound name that reaches the proxy is not detected.

### Read-only users and operator groups

By default every signed-in user is an **Operator**: they can ban and unban any IP or range on any LAPI and run analyzers. To open the dashboard to more people (helpdesk, auditors, developers) without that risk, list in `AUTH_OPERATOR_GROUPS` the groups allowed to write. Every other signed-in user is a **Viewer**:

- the user menu shows the name, the e-mail and "Viewer (read-only)" ("Operator" for operators);
- the Manual Ban cards (home page, alert detail) are replaced by the note "Read-only access: ask an operator to ban an IP"; the unban (trash) buttons and bulk unban of the Decisions page and the "Run Now" buttons of the Analyzers page are not rendered;
- everything else (alerts, details, map, statistics, bouncers, decision search, audit log, filter test) works as for an operator;
- the write API routes (`POST /api/decisions/ban`, `DELETE /api/decisions/:id`, `POST /api/analyzers/:id/run`) answer HTTP **403** `{"error":"Your account is read-only"}` before anything is sent to the proxy, whatever the browser sends.

| Variable               | Default                | Description                                                                                                                                                                      |
| ---------------------- | ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AUTH_OPERATOR_GROUPS` | empty                  | Comma-separated group names (case-sensitive). Empty or unset: every signed-in user is an Operator, as before.                                                                    |
| `OIDC_GROUPS_CLAIM`    | `groups`               | (OIDC) Claim that lists the user's groups: an array of strings, or a string separated by commas, semicolons or pipes. A dotted path (`realm_access.roles`) reads a nested claim. |
| `OIDC_SCOPES`          | `openid email profile` | (OIDC) Scopes requested at sign-in, space- or comma-separated (`openid` is always added). Add the scope that releases the groups claim when the provider needs one.              |
| `AUTH_GROUPS_HEADER`   | `X-Forwarded-Groups`   | (Headers mode) Request header that carries the user's groups, separated by commas, semicolons or pipes.                                                                          |

How the role is computed:

- **OIDC mode:** at sign-in, from the `OIDC_GROUPS_CLAIM` claim of the ID token or, when the ID token has no such claim, of the userinfo response. A user whose groups include one of `AUTH_OPERATOR_GROUPS` is an Operator, anyone else a Viewer (also when the userinfo request fails). The role is sealed in the session cookie with the groups that granted it, and refreshed at the next sign-in: a user added to or removed from a group in the identity provider gets the new role when they sign in again (sessions last as long as the access token). Removing a group from `AUTH_OPERATOR_GROUPS` demotes its members at once; adding one takes effect at their next sign-in.
- **Sessions opened before the upgrade, or before `AUTH_OPERATOR_GROUPS` was set,** carry no role and no groups, so the role cannot be recomputed: they are **Viewers until the user signs in again**. When `AUTH_OPERATOR_GROUPS` is unset they stay Operators.
- **Headers mode:** on every request, from the `AUTH_GROUPS_HEADER` header, only after the `AUTH_PROXY_SECRET` / `TRUSTED_PROXY_IPS` checks. **The proxy must set this header, or remove it, on every request**: a value sent by the client and passed through unchanged would grant the operator role (the same rule as for `Auth-*` headers, see [HTTP Headers Mode](#http-headers-mode-lemonldap-ng-handler)). If you name it `Auth-Groups`, it is also exposed as a `groups` user claim; claims such as `Auth-Role` are only display data and never grant a role.
- **`none` mode:** there is no user, everyone is an Operator; `AUTH_OPERATOR_GROUPS` is ignored (with a warning at startup).

The role is always computed on the server. The `role` field of `GET /api/auth/session` (`"operator"`, `"viewer"`, or `null` when signed out) only drives the UI. Roles do not apply to the proxy's REST API keys.

#### Example: Dex

Dex puts a `groups` claim in the ID token only when the `groups` scope is requested, and only for connectors that know groups (LDAP with `groupSearch`, GitHub, GitLab, an upstream OIDC provider with `insecureEnableGroups: true`...):

```bash
AUTH_OPERATOR_GROUPS=secops
OIDC_SCOPES="openid email profile groups"
# OIDC_GROUPS_CLAIM=groups (default)
```

#### Example: LemonLDAP::NG (OIDC)

In the Relying Party, export the groups and release them for a `groups` scope:

- `Exported attributes`: claim `groups`, variable `groups`, type `string`, array `always` (LemonLDAP::NG stores the groups as a `; `-separated string, which is split either way);
- `Extra claims`: scope `groups` → claims `groups`.

```bash
AUTH_OPERATOR_GROUPS=secops
OIDC_SCOPES="openid email profile groups"
```

CrowdSieve reads the claim from the ID token, or from the userinfo endpoint when the ID token does not carry it, so enabling "release claims in ID token" is optional.

#### Example: headers mode

LemonLDAP::NG handler (Manager > Virtual Hosts > Headers), next to the `Auth-*` headers:

```
X-Forwarded-Groups = $groups
```

NGINX `auth_request`:

```nginx
auth_request_set $auth_groups $upstream_http_x_forwarded_groups;
# Always set: an empty value removes the header sent by the client.
proxy_set_header X-Forwarded-Groups $auth_groups;
```

oauth2-proxy sends `X-Forwarded-Groups` with `--pass-user-headers`; with Authelia or authentik, set `AUTH_GROUPS_HEADER=Remote-Groups` or `X-authentik-groups`.

## OIDC Mode

CrowdSieve supports OpenID Connect (OIDC) authentication for the dashboard. When configured, users must authenticate via an OIDC provider to access the dashboard.

## Overview

```mermaid
sequenceDiagram
    participant User
    participant Dashboard as CrowdSieve Dashboard
    participant Provider as OIDC Provider

    User->>Dashboard: 1. Access dashboard
    Dashboard->>User: 2. Redirect to provider
    User->>Provider: 3. Follow redirect
    User->>Provider: 4. Authenticate (login)
    Provider->>User: 5. Redirect with auth code
    User->>Dashboard: 6. Callback with auth code

    alt client_secret (default)
        Dashboard->>Provider: 7a. Exchange code + client_secret
    else private_key_jwt (JWS enabled)
        Dashboard->>Provider: 7b. Exchange code + signed JWT
    end

    alt Plain token (default)
        Provider->>Dashboard: 8a. ID Token (JWT)
    else Encrypted token (JWE enabled)
        Provider->>Dashboard: 8b. ID Token (JWE)
        Dashboard->>Dashboard: Decrypt with private key
    end

    Dashboard->>Dashboard: 9. Create session
    Dashboard->>User: 10. Authenticated
```

### Session validation

The session is stored in the encrypted `crowdsieve-session` cookie (iron-session, sealed with `SESSION_SECRET`). It is checked on every request:

- The middleware unseals the cookie and requires a signed-in user and an expiry (`expiresAt`, taken from the access token lifetime) in the future. Otherwise pages are redirected to `/login` and API calls get `401 {"error":"Unauthorized"}`. The cookie that `/api/auth/login` saves while a login is in progress does not qualify.
- Every API route (except `/api/auth/*` and `/api/jwks`) and every server page that loads data checks the session again, adding the [back-channel logout](#back-channel-logout) revocation check, which the Edge middleware cannot see.

## Configuration

### Environment Variables

| Variable                  | Required | Default | Description                                                                                                                                                                    |
| ------------------------- | -------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `AUTH_MODE`               | No       | auto    | `oidc`, `headers`, or `none`. Auto-detects to `oidc` when `OIDC_ISSUER` + `OIDC_CLIENT_ID` are set, otherwise `none`.                                                          |
| `OIDC_ISSUER`             | Yes\*    | -       | OIDC provider URL (e.g., `https://auth.example.com/`). \*Required for OIDC mode.                                                                                               |
| `OIDC_CLIENT_ID`          | Yes\*    | -       | OAuth2 client ID. \*Required for OIDC mode.                                                                                                                                    |
| `OIDC_CLIENT_SECRET`      | No\*     | -       | OAuth2 client secret (\*required for OIDC unless JWS is enabled).                                                                                                              |
| `AUTH_ACTOR_CLAIM`        | No       | `sub`   | Claim used as audit-log actor. Any non-empty string (e.g. `sub`, `email`, `name`, `preferredUsername`, `familyName`). Wins over `OIDC_ACTOR_CLAIM` when both are set.          |
| `OIDC_ACTOR_CLAIM`        | No       | `sub`   | Legacy alias for `AUTH_ACTOR_CLAIM`. Kept for back-compat.                                                                                                                     |
| `SESSION_SECRET`          | Yes\*    | -       | Session encryption key (minimum 32 characters). \*Required for OIDC mode: without it, sign-in is refused in production (see below).                                            |
| `SESSION_COOKIE_SECURE`   | No       | `true`  | Set to `false` for HTTP-only development.                                                                                                                                      |
| `NEXTAUTH_URL`            | No       | auto    | Base URL for callbacks (auto-detected if not set).                                                                                                                             |
| `DASHBOARD_ALLOWED_HOSTS` | No       | -       | (`none` mode only) Extra host names accepted by the dashboard, comma-separated. See [Host names accepted without authentication](#host-names-accepted-without-authentication). |
| `AUTH_PROXY_SECRET`       | No       | -       | (Headers mode only, recommended) Shared secret the proxy must send in the `X-Auth-Proxy-Secret` header. Requests without it get 403.                                           |
| `TRUSTED_PROXY_IPS`       | No       | -       | (Headers mode only) Allowlist of IPs / IPv4 CIDR ranges for the right-most `X-Forwarded-For` entry. Not a protection against direct access. Empty = no IP check.               |
| `AUTH_LOGOUT_URL`         | No       | -       | (Headers mode only) External logout URL the dashboard redirects to when a user clicks "Sign out". When unset, the link is hidden.                                              |
| `AUTH_LOGIN_URL`          | No       | -       | (Headers mode only) External login URL surfaced as a "Go to login portal" button on the headers-mode 401 page.                                                                 |
| `AUTH_OPERATOR_GROUPS`    | No       | -       | Groups allowed to ban, unban and run analyzers; other users are read-only. Empty = everyone. See [Read-only users](#read-only-users-and-operator-groups).                      |
| `OIDC_GROUPS_CLAIM`       | No       | -       | Claim (ID token, else userinfo) that lists the user's groups. Defaults to `groups`.                                                                                            |
| `OIDC_SCOPES`             | No       | -       | Scopes requested at sign-in. Defaults to `openid email profile` (Dex: add `groups`).                                                                                           |
| `AUTH_GROUPS_HEADER`      | No       | -       | (Headers mode only) Header with the user's groups, default `X-Forwarded-Groups`. The proxy must set or remove it.                                                              |

The `AUTH_ACTOR_CLAIM` (or legacy `OIDC_ACTOR_CLAIM`) variable controls which
claim identifies the user that issued or revoked a decision (recorded on every
manual ban and unban event, and on the matching local audit rows persisted in
the alerts table). Defaults to `sub` (always present, stable, opaque). Set to
`email`, `name`, `preferredUsername`, etc. for a more human-readable audit
trail. If the configured claim is missing on the user, the code falls back to
`sub`. Any non-empty string is accepted, which makes this work seamlessly with
claims forwarded by [HTTP Headers Mode](#http-headers-mode-lemonldap-ng-handler)
such as `familyName` or `preferredUsername`.

`SESSION_SECRET` seals the session cookie, so anyone who knows it can forge a session for any user. There is no built-in default: when it is missing or shorter than 32 characters, the dashboard logs an error at startup and, in production (`NODE_ENV=production`, as in the Docker image), refuses OIDC sign-in: `/api/auth/login`, `/api/auth/callback` and the API routes answer HTTP 500 and `/login` shows a configuration error. Outside production, a random secret is generated for the process (with a warning), so sessions do not survive a restart.

Generate secrets with:

```bash
# Session secret
openssl rand -hex 32

# Client secret (if needed)
openssl rand -hex 32
```

### Basic Configuration

```bash
# Required
OIDC_ISSUER=https://auth.example.com/
OIDC_CLIENT_ID=crowdsieve-dashboard
OIDC_CLIENT_SECRET=your-client-secret
SESSION_SECRET=your-32-char-minimum-session-secret

# Optional
SESSION_COOKIE_SECURE=true  # Set to false for HTTP
NEXTAUTH_URL=https://crowdsieve.example.com
```

## Authentication Methods

### Client Secret (Default)

The default authentication method uses a shared secret between CrowdSieve and the OIDC provider.

```bash
OIDC_CLIENT_SECRET=your-client-secret
```

The provider must be configured with:

- Client authentication: `client_secret_post` or `client_secret_basic`

### Private Key JWT (JWS)

For stronger security, use `private_key_jwt` authentication (RFC 7523). CrowdSieve signs a JWT assertion with its private key instead of using a shared secret.

```bash
JWS_ENABLED=true
JWS_KEY_ALG=RS256  # Default, also supports ES256, ES384, ES512
JWE_KEYS_PATH=./data/jwks.json  # Persist keys across restarts
```

**Benefits:**

- No shared secret to manage
- Asymmetric cryptography (more secure)
- Required by some high-security providers

**Provider configuration:**

- Client authentication: `private_key_jwt`
- Import public keys from: `https://crowdsieve.example.com/api/jwks`

> **Note:** When `JWS_ENABLED=true`, `OIDC_CLIENT_SECRET` is **ignored**. A warning is logged if both are configured.

## Token Encryption (JWE)

Enable JWE to decrypt encrypted tokens from the OIDC provider. This provides an additional layer of security by encrypting the ID token and logout token contents.

```bash
JWE_ENABLED=true
JWE_KEY_ALG=RSA-OAEP-256  # Default
JWE_CONTENT_ALGS=A256GCM,A128GCM  # Content encryption algorithms
JWE_KEYS_PATH=./data/jwks.json  # Persist keys across restarts
JWE_KEY_ROTATION_DAYS=30  # Optional: auto-rotate keys
```

**Supported tokens:**

- ID tokens (from authorization code exchange)
- Back-channel logout tokens

**Provider configuration:**

- Enable "Encrypt ID token"
- Import public encryption key from: `https://crowdsieve.example.com/api/jwks`
- Key encryption algorithm: `RSA-OAEP-256`
- Content encryption algorithm: `A256GCM`

## Key Management

When JWS or JWE is enabled, CrowdSieve manages cryptographic keys automatically.

### Key Storage

```bash
JWE_KEYS_PATH=./data/jwks.json
```

**Important:** Always configure `JWE_KEYS_PATH` in production. Without it, keys are regenerated on each restart, invalidating encrypted sessions.

### Key Rotation

```bash
JWE_KEY_ROTATION_DAYS=30  # Rotate every 30 days
```

When rotation is enabled:

- **Signing keys (JWS):** 3 keys are published (next, current, previous) for seamless rotation
- **Encryption keys (JWE):** Current key is published, previous key is kept for decryption

### JWKS Endpoint

Public keys are published at:

```
GET /api/jwks
```

Response format:

```json
{
  "keys": [
    {
      "kty": "RSA",
      "kid": "crowdsieve-sig-...",
      "use": "sig",
      "alg": "RS256",
      "n": "...",
      "e": "AQAB"
    },
    {
      "kty": "RSA",
      "kid": "crowdsieve-enc-...",
      "use": "enc",
      "alg": "RSA-OAEP-256",
      "n": "...",
      "e": "AQAB"
    }
  ]
}
```

## Back-Channel Logout

CrowdSieve supports [OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html) for single sign-out. When a user logs out from the OIDC provider, the matching dashboard session is terminated.

> **IdP side:** to end a single session, the id_token and the logout token must carry the same `sid` claim. The dashboard stores `claims.sid` on the session cookie at callback time. A logout token with a `sub` but no `sid` ends all the sessions that this user opened before it, with or without `sid`. A logout token with a `sid` has no effect on a session whose id_token had none.

> **Limits:** revocations are kept in the memory of the dashboard process, for 14 days. They are lost when it restarts, and are **not shared between replicas**: with several replicas, only the one that received the logout token rejects the session, and the others accept it until it expires (the access token lifetime). The same applies to copies of the cookie after a sign-out from the dashboard. If you rely on back-channel logout, run a single replica, or keep the access token lifetime short.

> **Note:** this endpoint lives on the Next.js dashboard, not on the Fastify backend, so it does **not** appear in the generated `openapi.json` (which only covers the proxy/management API). The reference below is the canonical contract.

### Endpoint reference

| Item           | Value                                                                                                                                                                                          |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Method         | `POST`                                                                                                                                                                                         |
| Path           | `/api/auth/backchannel-logout`                                                                                                                                                                 |
| Public URL     | `https://crowdsieve.example.com/api/auth/backchannel-logout`                                                                                                                                   |
| Content-Type   | `application/x-www-form-urlencoded`                                                                                                                                                            |
| Authentication | None at the HTTP layer — the request is authenticated by the JWT signature on `logout_token`, verified against the provider's JWKS (fetched from `<issuer>/.well-known/openid-configuration`). |
| Caller         | Direct call from the OIDC provider (server-to-server, no browser involvement).                                                                                                                 |

#### Request body

A single form-encoded parameter:

| Field          | Type   | Required | Description                                                                                               |
| -------------- | ------ | -------- | --------------------------------------------------------------------------------------------------------- |
| `logout_token` | string | Yes      | A JWS or JWE token issued by the OIDC provider. Compact serialization (3 parts for JWS, 5 parts for JWE). |

##### `logout_token` claims

The token is decrypted (when JWE is enabled and the token has 5 segments) then signature-verified. Claims are validated per the spec:

| Claim    | Required                             | Validation                                                                                                       |
| -------- | ------------------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| `iss`    | Yes                                  | Must match the configured `OIDC_ISSUER`.                                                                         |
| `aud`    | Yes                                  | Must match the configured `OIDC_CLIENT_ID` (single audience or array containing it).                             |
| `iat`    | Yes                                  | Issued-at timestamp.                                                                                             |
| `jti`    | Yes                                  | Unique token id; tracked in memory for 5 minutes to reject replays. Tokens missing `jti` are rejected.           |
| `events` | Yes                                  | Must contain the key `http://schemas.openid.net/event/backchannel-logout` with an empty object value (per spec). |
| `sid`    | At least one of `sub`/`sid` per spec | Session identifier. Ends only the session whose id_token had the same `sid`.                                     |
| `sub`    | At least one of `sub`/`sid` per spec | Subject identifier. Without `sid`, ends all the sessions that this user opened before the logout.                |
| `nonce`  | Forbidden                            | Per spec a logout token MUST NOT carry a nonce; the request is rejected if it does.                              |

#### Responses

| Status                      | When                                                                                                                                                                                            | Body                                                       |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| `200 OK`                    | Token verified and (if applicable) matching session(s) revoked. Empty body, `Cache-Control: no-store` per spec. **A 200 is also returned when no session matched** — revocation is best-effort. | _(empty)_                                                  |
| `400 Bad Request`           | Missing/empty `logout_token`, JWE decryption failure, signature failure, claim validation failure (issuer / audience / event / nonce-forbidden / `sub`-or-`sid` missing), `jti` reuse (replay). | Plain-text error message (e.g. `Invalid logout_token: …`). |
| `404 Not Found`             | OIDC mode is not enabled on this dashboard.                                                                                                                                                     | `Not Found`                                                |
| `500 Internal Server Error` | OIDC is flagged as enabled but the runtime config is missing.                                                                                                                                   | `OIDC not configured`                                      |

### Features

- Per-session revocation, keyed on the `sid` stored in the session cookie at login time.
- Per-user revocation with a logout token that has no `sid`.
- Support for encrypted logout tokens (JWE), decrypted with the dashboard's private key from `JWE_KEYS_PATH`.
- Signature verification via the provider's JWKS (key rotation handled transparently by `jose`).
- Replay protection: each accepted `jti` is rejected for the next 5 minutes.

### Provider configuration

- Back-channel logout URL: `https://crowdsieve.example.com/api/auth/backchannel-logout`
- **Back-channel logout session required: `ON`** — this is what makes the IdP include `sid` in id_tokens and in logout tokens. Without it, a logout ends all the sessions of the user.

### Manual smoke test

```bash
# Build a logout token with your provider's signing key, then:
curl -i -X POST https://crowdsieve.example.com/api/auth/backchannel-logout \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "logout_token=$LOGOUT_TOKEN"
# Expected: HTTP/1.1 200 OK with `Cache-Control: no-store`.
```

## Supported Algorithms

| Type                   | Default        | Supported                                          |
| ---------------------- | -------------- | -------------------------------------------------- |
| JWS Signing            | `RS256`        | RS256, RS384, RS512, ES256, ES384, ES512, EdDSA    |
| JWE Key Encryption     | `RSA-OAEP-256` | RSA-OAEP, RSA-OAEP-256, RSA-OAEP-384, RSA-OAEP-512 |
| JWE Content Encryption | `A256GCM`      | A256GCM, A128GCM, A192GCM                          |

## CrowdSieve Endpoints

Configure these URLs in your OIDC provider:

| Endpoint             | URL                                                          | Description                 |
| -------------------- | ------------------------------------------------------------ | --------------------------- |
| Callback             | `https://crowdsieve.example.com/api/auth/callback/oidc`      | OAuth2 redirect after login |
| JWKS                 | `https://crowdsieve.example.com/api/jwks`                    | Public keys for JWE/JWS     |
| Back-channel Logout  | `https://crowdsieve.example.com/api/auth/backchannel-logout` | SSO logout notification     |
| Post-logout Redirect | `https://crowdsieve.example.com`                             | Redirect after logout       |

## Provider Setup Examples

### LemonLDAP::NG

1. **Create a new OpenID Connect Relying Party** in the Manager:
   - Go to `OpenID Connect Relying Parties` > `Add a new Relying Party`
   - Client ID: `crowdsieve-dashboard`

2. **Configure the Relying Party** in the `Options` tab:

   | Setting                                   | Value                                                   |
   | ----------------------------------------- | ------------------------------------------------------- |
   | Allowed redirection addresses             | `https://crowdsieve.example.com/api/auth/callback/oidc` |
   | Allowed post-logout redirection addresses | `https://crowdsieve.example.com`                        |

3. **Configure authentication** in the `Security` tab:
   - **With client_secret:** Set authentication method to `client_secret_post` or `client_secret_basic`, and set a client secret
   - **With private_key_jwt (JWS):** Set authentication method to `private_key_jwt`, and import public key from `https://crowdsieve.example.com/api/jwks`

4. **Enable Back-channel Logout** (optional):
   - In `Logout` tab, set Back-channel logout URL: `https://crowdsieve.example.com/api/auth/backchannel-logout`

5. **Enable ID Token Encryption** (optional, requires JWE):
   - In `Security` tab, enable "Encrypt ID token"
   - Set ID token encryption algorithm: `RSA-OAEP-256`
   - Set ID token encryption content algorithm: `A256GCM`
   - Import public key from: `https://crowdsieve.example.com/api/jwks`

6. **Issuer URL:** `https://auth.example.com` (your LemonLDAP::NG portal URL)

### Keycloak

1. **Create a new client** in your realm:
   - Client ID: `crowdsieve-dashboard`
   - Client Protocol: `openid-connect`
   - Access Type: `confidential`

2. **Configure URLs** in the client settings:

   | Setting                         | Value                                                   |
   | ------------------------------- | ------------------------------------------------------- |
   | Root URL                        | `https://crowdsieve.example.com`                        |
   | Valid Redirect URIs             | `https://crowdsieve.example.com/api/auth/callback/oidc` |
   | Valid Post Logout Redirect URIs | `https://crowdsieve.example.com`                        |
   | Web Origins                     | `https://crowdsieve.example.com`                        |

3. **Configure authentication** in the Credentials tab:
   - **With client_secret:** Use "Client Id and Secret" and copy the secret
   - **With private_key_jwt (JWS):** Use "Signed JWT", import JWKS from `https://crowdsieve.example.com/api/jwks`

4. **Enable Back-channel Logout** (optional):
   - Back-channel logout URL: `https://crowdsieve.example.com/api/auth/backchannel-logout`
   - Back-channel logout session required: `ON`

5. **Enable ID Token Encryption** (optional, requires JWE):
   - Go to client > Keys tab
   - Enable "Encrypt ID token"
   - Import keys from JWKS URL: `https://crowdsieve.example.com/api/jwks`

6. **Issuer URL:** `https://keycloak.example.com/realms/{realm}`

### Other Providers

| Provider      | Issuer URL Format                                 |
| ------------- | ------------------------------------------------- |
| LemonLDAP::NG | `https://auth.example.com`                        |
| Keycloak      | `https://keycloak.example.com/realms/{realm}`     |
| Auth0         | `https://{tenant}.auth0.com`                      |
| Okta          | `https://{domain}.okta.com`                       |
| Google        | `https://accounts.google.com`                     |
| Azure AD      | `https://login.microsoftonline.com/{tenant}/v2.0` |

## Helm Configuration

For Kubernetes deployments, see the [Helm chart documentation](../helm/crowdsieve/README.md#oidc-authentication).

Basic Helm values:

```yaml
crowdsieve:
  dashboard:
    oidc:
      enabled: true
      issuer: 'https://auth.example.com'
      clientId: 'crowdsieve-dashboard'
      clientSecret: 'your-client-secret'
      session:
        secret: '32-chars-minimum-secret-here!!'
        cookieSecure: true
```

With private_key_jwt (JWS):

```yaml
crowdsieve:
  dashboard:
    oidc:
      enabled: true
      issuer: 'https://auth.example.com'
      clientId: 'crowdsieve-dashboard'
      # No clientSecret - using private_key_jwt
      session:
        secret: '32-chars-minimum-secret-here!!'
      keys:
        jwsEnabled: true
        jwsAlgorithm: 'RS256'
        rotationDays: 30
```

## Troubleshooting

### Common Issues

**"OIDC not configured"**

- Ensure `OIDC_ISSUER`, `OIDC_CLIENT_ID`, and `SESSION_SECRET` are set
- Check that the issuer URL is reachable

**"SESSION_SECRET must be set to a random value of at least 32 characters"**

- Set `SESSION_SECRET` to the output of `openssl rand -hex 32` and restart the dashboard. All existing sessions are invalidated when the secret changes.

**"Invalid redirect URI"**

- Verify the callback URL is registered in your provider: `https://crowdsieve.example.com/api/auth/callback/oidc`

**"Failed to decrypt token"**

- Ensure `JWE_ENABLED=true` and `JWE_KEYS_PATH` is configured
- Verify the provider has imported the correct public key from `/api/jwks`
- Check that the encryption algorithms match

**"Invalid client authentication"**

- If using `private_key_jwt`, ensure `JWS_ENABLED=true`
- Verify the provider has imported the signing key from `/api/jwks`
- Check that the provider is configured for `private_key_jwt` authentication

**Sessions invalidated after restart**

- Configure `JWE_KEYS_PATH` to persist keys
- In Helm, keys are stored at `/app/data/jwks.json` on the PVC

### Debug Logging

Enable debug logging to troubleshoot authentication issues:

```bash
LOG_LEVEL=debug
```

Look for:

- `OIDC: Using private_key_jwt authentication` - JWS is active
- `JWE decryption enabled for OIDC responses` - JWE is active
- `Decrypted encrypted logout token` - JWE logout token processed
- `Back-channel logout: revoked session` - Logout notification received

## HTTP Headers Mode (LemonLDAP-NG handler)

Some deployments sit behind a "handler" reverse proxy (LemonLDAP-NG, NGINX `auth_request`, Apache `mod_auth_*`, Traefik ForwardAuth, etc.) that performs authentication upstream and forwards the user's identity to the protected app via HTTP headers. CrowdSieve supports this model via `AUTH_MODE=headers`.

> **Critical security requirement:** the dashboard must only accept `Auth-*` headers from the authenticating proxy. If a client can reach the dashboard directly, it can spoof any identity. Set `AUTH_PROXY_SECRET` and make the proxy send it in the `X-Auth-Proxy-Secret` header (see [Proxy shared secret](#proxy-shared-secret)), and keep the dashboard unreachable except via the proxy (Kubernetes NetworkPolicy, firewall rules, etc.). Listening on `127.0.0.1` is not enough without `AUTH_PROXY_SECRET`: a web page opened on that machine can reach the dashboard through DNS rebinding and send `Auth-*` headers itself. `TRUSTED_PROXY_IPS` does **not** protect against direct access (see [Trusted-proxy IP gating](#trusted-proxy-ip-gating)). Without `AUTH_PROXY_SECRET`, the dashboard logs a warning at startup.

### Quick start

```bash
AUTH_MODE=headers
# Recommended: shared secret that the proxy sends in X-Auth-Proxy-Secret.
# Requests without it are rejected with 403. Generate with: openssl rand -hex 32
AUTH_PROXY_SECRET=change-me-to-a-random-value
# Optional: only accept requests whose closest hop (right-most
# X-Forwarded-For entry) is one of these IPs / IPv4 CIDR ranges. This is NOT
# a protection against clients that reach the dashboard directly.
TRUSTED_PROXY_IPS=10.0.0.5,10.42.0.0/16
# Optional: where to send the user when they click "Sign out".
# When unset, the Sign-out link is hidden.
AUTH_LOGOUT_URL=https://portal.example.com/logout
# Optional: shown on the dashboard's 401 page as a "Go to login portal" button.
AUTH_LOGIN_URL=https://portal.example.com/
# Optional: which claim to use as the audit-log actor (defaults to "sub").
AUTH_ACTOR_CLAIM=preferredUsername
```

### Header convention

Identity is forwarded as `Auth-<Field>` headers. The dashboard maps each `Auth-Foo-Bar-Baz` header to a `fooBarBaz` claim on the SessionUser:

| Header                    | Claim               | Notes                                               |
| ------------------------- | ------------------- | --------------------------------------------------- |
| `Auth-Sub`                | `sub`               | **Required.** Stable, opaque user id.               |
| `Auth-Email`              | `email`             | Optional.                                           |
| `Auth-Name`               | `name`              | Optional, full display name.                        |
| `Auth-Family-Name`        | `familyName`        | Optional.                                           |
| `Auth-Given-Name`         | `givenName`         | Optional.                                           |
| `Auth-Picture`            | `picture`           | Optional. Only `http://` / `https://` accepted.     |
| `Auth-Preferred-Username` | `preferredUsername` | Optional, useful as `AUTH_ACTOR_CLAIM`.             |
| `Auth-<Anything>`         | `<camelCase>`       | Any custom field. `Auth-Foo-Bar-Baz` → `fooBarBaz`. |

Mapping rule: strip the `auth-` prefix (case-insensitive), then convert the remaining kebab-case suffix to camelCase. Header values are trimmed, stripped of CR/LF, and capped at 1024 characters as a defensive measure.

### Behavior

- A request **without** a non-empty `Auth-Sub` header is rejected with HTTP **401**.
- When `AUTH_PROXY_SECRET` is set, a request without the exact value in `X-Auth-Proxy-Secret` is rejected with HTTP **403** before the `Auth-*` headers are inspected.
- When `TRUSTED_PROXY_IPS` is set, a request whose right-most `X-Forwarded-For` entry is not in the list is rejected with HTTP **403** as well. See the [limits](#trusted-proxy-ip-gating) of this check.
- The login page (`/login`) renders a static "Authentication required" UI. The dashboard does **not** initiate a login flow — that is the upstream proxy's responsibility.
- The "Sign out" link in the user menu is hidden unless `AUTH_LOGOUT_URL` is configured. When it is, clicking the link redirects the user to that URL (typically the proxy's logout endpoint).
- Sessions are **stateless**: there is no iron-session cookie, no server-side session store. Every request re-validates against the headers it carries.
- The audit-log actor (`X-Crowdsieve-Actor` forwarded to the backend on bans/unbans) follows the configured `AUTH_ACTOR_CLAIM`. With headers mode you can use any claim you forward, e.g. `preferredUsername` or `email`.
- With `AUTH_OPERATOR_GROUPS` set, the role follows the `AUTH_GROUPS_HEADER` header (default `X-Forwarded-Groups`) on every request: see [Read-only users](#read-only-users-and-operator-groups). The proxy must set or remove that header on every request.

### Example: LemonLDAP-NG handler

In the LemonLDAP-NG manager, configure a "Virtual Host" pointing at the dashboard with a handler-style protection rule:

```
# Headers (Manager > Virtual Hosts > <crowdsieve.example.com> > Headers)
X-Auth-Proxy-Secret     = "<value of AUTH_PROXY_SECRET>"
Auth-Sub                = $uid
Auth-Email              = $mail
Auth-Name               = $cn
Auth-Family-Name        = $sn
Auth-Given-Name         = $givenName
Auth-Preferred-Username = $uid
# Only with AUTH_OPERATOR_GROUPS (read-only users)
X-Forwarded-Groups      = $groups
```

Then point your reverse proxy (NGINX, Apache, etc.) at the LemonLDAP-NG handler and forward to the CrowdSieve dashboard. See the [LemonLDAP-NG documentation](https://lemonldap-ng.org/documentation/latest/) for the canonical setup.

### Example: NGINX `auth_request`

```nginx
server {
  listen 443 ssl;
  server_name crowdsieve.example.com;

  # Forward auth to the upstream identity verifier.
  location = /_auth {
    internal;
    proxy_pass https://auth.example.com/check;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Original-URI $request_uri;
  }

  location / {
    auth_request /_auth;
    # Capture identity headers from the auth response.
    auth_request_set $auth_sub   $upstream_http_auth_sub;
    auth_request_set $auth_email $upstream_http_auth_email;
    auth_request_set $auth_name  $upstream_http_auth_name;

    # Forward them to the dashboard, with the shared secret.
    proxy_set_header Auth-Sub   $auth_sub;
    proxy_set_header Auth-Email $auth_email;
    proxy_set_header Auth-Name  $auth_name;
    proxy_set_header X-Auth-Proxy-Secret "<value of AUTH_PROXY_SECRET>";

    proxy_pass http://crowdsieve-dashboard:3000;
  }
}
```

### Proxy shared secret

`AUTH_PROXY_SECRET` is the recommended way to make sure that the `Auth-*` headers come from the authenticating proxy:

- Set `AUTH_PROXY_SECRET` on the dashboard to a random value (`openssl rand -hex 32`; a warning is logged when it is shorter than 32 characters).
- Configure the proxy to send the same value in the `X-Auth-Proxy-Secret` request header on every request it forwards to the dashboard, replacing any value sent by the client (`proxy_set_header` in NGINX, `RequestHeader set` in Apache, an exported header in LemonLDAP-NG).
- The dashboard compares it in constant time, in the middleware and again in every API route, and rejects any request without the exact value with HTTP **403**.

Keep the secret out of logs and of anything the browser can see: only the proxy and the dashboard should know it.

### Trusted-proxy IP gating

`TRUSTED_PROXY_IPS` is a comma-separated allowlist:

| Entry format      | Match semantics                                                                              |
| ----------------- | -------------------------------------------------------------------------------------------- |
| `10.0.0.5`        | Exact IPv4.                                                                                  |
| `10.0.0.0/16`     | IPv4 CIDR.                                                                                   |
| `2001:db8::1`     | Exact IPv6 (IPv6 CIDRs are matched as exact strings only in v1).                             |
| `::ffff:10.0.0.1` | IPv4-mapped IPv6, normalized to the IPv4 form for comparison against IPv4/IPv4-CIDR entries. |

The address checked is the **right-most** non-empty entry of `X-Forwarded-For`, i.e. the one added by the closest proxy. Entries on the left are written by the client or by earlier proxies and are ignored. `X-Real-IP` is not used.

> **Limitation:** the Next.js server does not expose the socket address to the middleware. It only sets `X-Forwarded-For` to the socket address when the request carries no such header, and does not append to a header sent by the client. A client that reaches the dashboard **directly** can therefore send `X-Forwarded-For: <trusted IP>` and pass this check. `TRUSTED_PROXY_IPS` is only useful to reject requests that arrive through some other proxy which appends to `X-Forwarded-For`; it is **not** a protection against direct access. Use `AUTH_PROXY_SECRET` and network isolation for that.

When `TRUSTED_PROXY_IPS` is unset, no IP check is performed.
