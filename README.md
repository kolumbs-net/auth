# auth

A small OAuth 2.1 sign-in server for MCP connectors. People sign in with an
outside identity provider (Google today; any OpenID Connect provider fits);
who may use which service, in which role, is decided here. Services check the
tokens offline with this crate's `check` module.

One crate, `auth`:

- the `authd` binary: the server and its admin CLI (feature `server`, on by
  default);
- `auth::check`: the library part for services: verify an access token, and
  answer MCP clients with the metadata that points them here. A service turns
  default features off, so it builds without the server's SQLite, HTTP server
  and provider code.

```
src/lib.rs        modules; server ones behind the `server` feature
src/check.rs      token check for services
src/app.rs        OAuth endpoints: metadata, register, authorize, callback, token, revoke
src/provider.rs   outside identity providers (Google)
src/store.rs      SQLite: users, emails, identities, grants, clients, codes, refresh tokens
src/keys.rs       signing key and access tokens (EdDSA JWT)
src/http.rs       requests and responses as values; tiny_http glue
src/util.rs       randomness, hashing, PKCE, redirect URI rules
src/main.rs       the authd binary: environment, admin CLI, server loop
tests/flow.rs     the whole sign-in flow in process, with a fake provider
```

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

- A user has a permanent random UUID, the token's `sub`. Services store what
  belongs to a user under it, never under an email, which may change. The token
  also carries the user's name (from the provider, at the first sign-in that
  has one), main email (`email`) and every confirmed email (`emails`).
- One person may sign in with several accounts: `authd email add` lets a user
  also sign in with another email, and the first sign-in with it links that
  account. Only then do services see the email as theirs.
- A provider account is linked to a user by its stable subject id on first
  sign-in, so a changed email keeps the account and a different account
  claiming the same email cannot take it over.
- Unknown people are refused and not recorded. Users and their roles are
  added with the admin commands on the host, including the first admin; the
  user's first sign-in then links the provider account to that user.
- Each service lists its roles from least to most powerful. The token carries
  the user's role; the service decides what each role may do.

```sh
authd user add friend@example.com
authd grant friend@example.com voiceapi reader
authd email add friend@example.com friend@work.example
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
| `AUTH_GOOGLE_CLIENT_ID`, `AUTH_GOOGLE_CLIENT_SECRET` | Google OAuth client, type **Web application**, redirect URI `<issuer>/callback/google` | — |

## Run locally

```sh
cp services.example.json services.json
cargo run --release --bin authd -- user add you@example.com
cargo run --release --bin authd -- grant you@example.com voiceapi admin
export AUTH_GOOGLE_CLIENT_ID=… AUTH_GOOGLE_CLIENT_SECRET=…
cargo run --release --bin authd
```

Register `http://localhost:9600/callback/google` as a redirect URI of the
Google client. Then point an MCP client at a service that uses `auth::check`.

## Deploy

`.github/workflows/deploy.yml` deploys every push to `main` to a host service
slot (`/opt/authd`, see infra-orchestrator): a self-hosted runner builds on the
device (`deploy/build`) and switches `current` to the new release. The slot
gives the service `AUTHD_PORT` and `STATE_DIRECTORY`; `deploy/start` listens
on localhost, and Apache serves authd's own host name over https in front of
it. The database and the signing key live in `$STATE_DIRECTORY`.

Repository settings, written to the slot's `env` file and `services.json`
(readable only by the service); the deploy stops if one is missing:

| setting | kind | content |
|---------|------|---------|
| `AUTH_ISSUER` | variable | the public https URL, e.g. `https://auth.example.org` |
| `AUTH_SERVICES_JSON` | variable | the services file, as in `services.example.json`, with public resource URLs |
| `AUTH_GOOGLE_CLIENT_ID`, `AUTH_GOOGLE_CLIENT_SECRET` | secrets | the Google client (Web application), redirect URI `<issuer>/callback/google` |

Admin commands run on the host against the live database:

```sh
sudo -u authd /opt/authd/current/admin user add you@example.com     # the first admin too
sudo -u authd /opt/authd/current/admin grant you@example.com voiceapi admin
sudo -u authd /opt/authd/current/admin users
```

## Using auth::check in a service

```toml
[dependencies]
auth = { git = "https://github.com/kolumbs-net/auth", rev = "…", default-features = false, features = ["fetch"] }
```

```rust
use auth::check;

let verifier = check::Verifier::fetching("https://auth.example.org", "https://example.org/svc/mcp");
// per request:
let claims = check::bearer(auth_header)
    .ok_or(())
    .and_then(|t| verifier.verify(t, now).map_err(|_| ()));
// no or bad token → 401 with
//   WWW-Authenticate: check::www_authenticate(&metadata_url, Some("invalid_token"))
// and serve check::resource_metadata(...) at metadata_url, usually
// check::resource_metadata_url(resource)
```

`cargo test` runs the unit tests in each module and `tests/flow.rs`: the whole
sign-in flow in process with a fake provider, its tokens checked with
`auth::check`.
