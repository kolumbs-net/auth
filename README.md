# auth

A small OAuth 2.1 sign-in server for MCP connectors. People sign in with an
outside identity provider (Google today; any OpenID Connect provider fits);
who may use which service, in which role, is decided here. Services check the
tokens offline with the `authcheck` crate.

- `authd/`: the server and its admin CLI.
- `authcheck/`: a library for services: verify an access token, and answer
  MCP clients with the metadata that points them here.

## How a client signs in

This is the flow the MCP authorization spec describes, so Claude (claude.ai
connectors, Claude Code) and other MCP clients work without setup:

1. The client calls a service's `/mcp` without a token. The service answers
   `401` with `WWW-Authenticate: Bearer resource_metadata="…"`; that metadata
   (RFC 9728) names this server.
2. The client reads `/.well-known/oauth-authorization-server` (RFC 8414) and
   registers itself at `/register` (RFC 7591).
3. The client opens `/authorize` in a browser with PKCE (S256) and the
   service's URL as `resource` (RFC 8707). The page shows which client wants
   which service, and a button per provider.
4. The provider sends the browser back to `/callback/<provider>`. authd checks
   the ID token and maps the account to a local user, who needs a grant for
   that service. The browser goes back to the client with a one-time code.
5. The client swaps the code at `/token` for an access token (EdDSA JWT,
   1 hour, audience = that one service) and a refresh token (30 days,
   rotated; reusing an old one revokes the whole line).

## Users and roles

- A provider account is linked to a user by its stable subject id on first
  sign-in, so a changed email keeps the account and a different account
  claiming the same email cannot take it over.
- Unknown people are refused and not recorded. `AUTH_ADMIN_EMAILS` bootstraps
  the first admin: their first sign-in creates the user with the most
  powerful role on every service.
- Each service lists its roles from least to most powerful. The token carries
  the user's role; the service decides what each role may do.

```sh
authd user add friend@example.com
authd grant friend@example.com voiceapi reader
authd users
authd ungrant friend@example.com voiceapi
authd user remove friend@example.com
```

Scripts and agents that cannot open a browser get a token from the host:
`authd token <email> <service> [days]` prints an access token with the user's
current role (default 30 days, at most 365). It cannot be revoked before it
expires, so keep it short.

Withdrawing access stops refresh at once; an access token already issued
stays valid until it expires (up to an hour).

## Configuration (environment)

| var | purpose | default |
|-----|---------|---------|
| `AUTH_ISSUER` | public base URL; must match what clients see | `http://localhost:9600` |
| `AUTH_ADDR` | listen address | `127.0.0.1:9600` |
| `AUTH_DB` | SQLite path (created 0600) | `./authd.db` |
| `AUTH_KEY_FILE` | Ed25519 signing key, created on first start (0600) | `./authd.key` |
| `AUTH_SERVICES` | services file (see `services.example.json`) | `./services.json` |
| `AUTH_ADMIN_EMAILS` | comma-separated bootstrap admins | — |
| `AUTH_GOOGLE_CLIENT_ID`, `AUTH_GOOGLE_CLIENT_SECRET` | Google OAuth client, type **Web application**, redirect URI `<issuer>/callback/google` | — |

## Run locally

```sh
cp services.example.json services.json
export AUTH_GOOGLE_CLIENT_ID=… AUTH_GOOGLE_CLIENT_SECRET=…
AUTH_ADMIN_EMAILS=you@example.com cargo run -p authd
```

Register `http://localhost:9600/callback/google` as a redirect URI of the
Google client. Then point an MCP client at a service that uses `authcheck`.

## Using authcheck in a service

```rust
let verifier = authcheck::Verifier::fetching("https://auth.example.org", "https://example.org/svc/mcp");
// per request:
let claims = authcheck::bearer(auth_header)
    .ok_or(())
    .and_then(|t| verifier.verify(t, now).map_err(|_| ()));
// no or bad token → 401 with
//   WWW-Authenticate: authcheck::www_authenticate(&metadata_url, Some("invalid_token"))
// and serve authcheck::resource_metadata(...) at metadata_url, usually
// authcheck::resource_metadata_url(resource)
```

`cargo test` runs the whole sign-in flow in process with a fake provider, and
checks the issued tokens with `authcheck`.
