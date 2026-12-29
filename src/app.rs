//! The OAuth 2.1 authorization server: metadata, client registration, the
//! browser sign-in through an outside provider, and the token endpoint.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::http::{Req, Resp};
use crate::keys::Signer;
use crate::provider::{Identity, Provider};
use crate::store::{Client, Code, Pending, Redeemed, Refresh, Store, User};
use crate::util::{
    constant_eq, hash, html_escape, now, pkce_ok, random_token, redirect_allowed,
    redirect_matches, with_query,
};

pub const ACCESS_TTL: i64 = 3600;
pub const REFRESH_TTL: i64 = 30 * 86400;
pub const CODE_TTL: i64 = 60;
pub const PENDING_TTL: i64 = 600;
const BROWSER_COOKIE: &str = "authd_browser";

/// A protected resource that may ask for tokens, e.g. one MCP connector.
#[derive(Clone, Debug, Deserialize)]
pub struct Service {
    pub name: String,
    /// The resource URL clients send (RFC 8707), and the tokens' audience.
    pub resource: String,
    /// Roles from least to most powerful; the last one is the admin role.
    pub roles: Vec<String>,
    #[serde(default)]
    pub label: Option<String>,
}

impl Service {
    pub fn label(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.name)
    }

    pub fn admin_role(&self) -> &str {
        self.roles.last().map(String::as_str).unwrap_or("admin")
    }
}

pub struct App {
    pub issuer: String,
    pub store: Store,
    pub signer: Signer,
    pub providers: Vec<Box<dyn Provider>>,
    pub services: Vec<Service>,
}

/// What an access token says: who the user is, and their role on the service.
pub fn access_claims(
    store: &Store,
    issuer: &str,
    user: &User,
    service: &Service,
    role: &str,
    client_id: &str,
    exp: i64,
) -> Result<Value, String> {
    let mut claims = json!({
        "iss": issuer,
        "sub": user.uuid,
        "aud": service.resource,
        "exp": exp,
        "iat": now(),
        "jti": random_token(),
        "email": user.email,
        "emails": store.confirmed_emails(user)?,
        "role": role,
        "client_id": client_id,
    });
    for (key, name) in [("given_name", &user.given_name), ("family_name", &user.family_name)] {
        if let Some(name) = name {
            claims[key] = name.as_str().into();
        }
    }
    Ok(claims)
}

fn norm(url: &str) -> &str {
    url.trim_end_matches('/')
}

fn cors(resp: Resp) -> Resp {
    resp.header("Access-Control-Allow-Origin", "*")
}

fn page(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{t}</title><style>\
         body{{font-family:system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem;line-height:1.5;color:#222}}\
         a.btn{{display:block;text-align:center;padding:.7rem;margin:.6rem 0;border:1px solid #888;border-radius:6px;color:#222;text-decoration:none}}\
         a.btn:hover{{background:#f2f2f2}} .muted{{color:#666;font-size:.9rem}}\
         </style></head><body><h1>{t}</h1>{body}</body></html>",
        t = html_escape(title)
    )
}

fn error_page(status: u16, message: &str) -> Resp {
    Resp::html(
        status,
        page(
            "Sign-in failed",
            &format!("<p>{}</p>", html_escape(message)),
        ),
    )
}

impl App {
    pub fn handle(&self, req: &Req) -> Resp {
        let path = req.path.as_str();
        if req.method == "OPTIONS" {
            return cors(Resp::new(204, "text/plain", ""))
                .header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                .header("Access-Control-Allow-Headers", "Authorization, Content-Type")
                .header("Access-Control-Max-Age", "86400");
        }
        let get = req.method == "GET" || req.method == "HEAD";
        let post = req.method == "POST";
        match path {
            "/.well-known/oauth-authorization-server" | "/.well-known/openid-configuration"
                if get =>
            {
                cors(Resp::json(200, &self.metadata()))
            }
            "/jwks" if get => cors(Resp::json(200, &self.signer.jwks())),
            "/register" if post => cors(self.register(req)),
            "/authorize" if get => self.authorize(req),
            "/token" if post => cors(self.token(req)),
            "/revoke" if post => cors(self.revoke(req)),
            "/health" if get => Resp::new(200, "text/plain", "ok"),
            "/" if get => Resp::new(200, "text/plain", "authd: sign-in server\n"),
            _ => {
                if get {
                    if let Some(p) = path.strip_prefix("/login/") {
                        return self.login(p, req);
                    }
                    if let Some(p) = path.strip_prefix("/callback/") {
                        return self.callback(p, req);
                    }
                }
                Resp::new(404, "text/plain", "not found\n")
            }
        }
    }

    pub fn metadata(&self) -> Value {
        let i = &self.issuer;
        json!({
            "issuer": i,
            "authorization_endpoint": format!("{i}/authorize"),
            "token_endpoint": format!("{i}/token"),
            "registration_endpoint": format!("{i}/register"),
            "revocation_endpoint": format!("{i}/revoke"),
            "jwks_uri": format!("{i}/jwks"),
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "revocation_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "scopes_supported": [],
            "authorization_response_iss_parameter_supported": true,
        })
    }

    fn service_for(&self, resource: Option<&str>) -> Option<&Service> {
        match resource.filter(|r| !r.is_empty()) {
            Some(r) => self.services.iter().find(|s| norm(&s.resource) == norm(r)),
            None if self.services.len() == 1 => self.services.first(),
            None => None,
        }
    }

    fn provider(&self, name: &str) -> Option<&dyn Provider> {
        self.providers
            .iter()
            .find(|p| p.name() == name)
            .map(|p| p.as_ref())
    }

    // --- dynamic client registration (RFC 7591)

    fn register(&self, req: &Req) -> Resp {
        let Some(body) = req.json() else {
            return Resp::oauth_error(400, "invalid_client_metadata", "body must be JSON");
        };
        let uris: Vec<String> = body["redirect_uris"]
            .as_array()
            .map(|a| a.iter().filter_map(|u| u.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        if uris.is_empty() || uris.len() > 10 {
            return Resp::oauth_error(400, "invalid_redirect_uri", "give 1 to 10 redirect_uris");
        }
        if let Some(bad) = uris.iter().find(|u| !redirect_allowed(u)) {
            return Resp::oauth_error(
                400,
                "invalid_redirect_uri",
                &format!("{bad}: use https, or http on localhost"),
            );
        }
        for (field, allowed) in [
            ("grant_types", &["authorization_code", "refresh_token"][..]),
            ("response_types", &["code"][..]),
        ] {
            if let Some(list) = body[field].as_array()
                && list.iter().any(|g| !g.as_str().is_some_and(|g| allowed.contains(&g))) {
                    return Resp::oauth_error(
                        400,
                        "invalid_client_metadata",
                        &format!("unsupported {field}"),
                    );
                }
        }
        let method = body["token_endpoint_auth_method"].as_str().unwrap_or("none");
        let secret = match method {
            "none" => None,
            "client_secret_post" | "client_secret_basic" => Some(random_token()),
            _ => {
                return Resp::oauth_error(
                    400,
                    "invalid_client_metadata",
                    "unsupported token_endpoint_auth_method",
                );
            }
        };
        let name: String = body["client_name"]
            .as_str()
            .unwrap_or("Unnamed client")
            .chars()
            .filter(|c| !c.is_control())
            .take(80)
            .collect();
        let client = Client {
            id: random_token(),
            secret_hash: secret.as_deref().map(hash),
            name: name.clone(),
            redirect_uris: uris.clone(),
        };
        if let Err(e) = self.store.add_client(&client) {
            return Resp::oauth_error(500, "server_error", &e);
        }
        let mut out = json!({
            "client_id": client.id,
            "client_id_issued_at": now(),
            "client_name": name,
            "redirect_uris": uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": method,
        });
        if let Some(s) = secret {
            out["client_secret"] = s.into();
            out["client_secret_expires_at"] = 0.into();
        }
        Resp::json(201, &out)
    }

    // --- browser sign-in

    fn authorize(&self, req: &Req) -> Resp {
        let q = &req.query;
        let p = |k: &str| q.get(k).map(String::as_str).filter(|v| !v.is_empty());

        // Until the client and its redirect URI are known good, errors go to
        // the browser, never to a redirect (RFC 6749 4.1.2.1).
        let Some(client_id) = p("client_id") else {
            return error_page(400, "The request names no client.");
        };
        let client = match self.store.client(client_id) {
            Ok(Some(c)) => c,
            Ok(None) => return error_page(400, "This client is not registered here."),
            Err(e) => return error_page(500, &e),
        };
        let redirect_uri = match p("redirect_uri") {
            Some(r) if client.redirect_uris.iter().any(|u| redirect_matches(u, r)) => r,
            Some(_) => return error_page(400, "The redirect address is not registered for this client."),
            None if client.redirect_uris.len() == 1 => client.redirect_uris[0].as_str(),
            None => return error_page(400, "The request names no redirect address."),
        };
        let state = p("state");
        let fail = |error: &str, description: &str| {
            let mut params = vec![("error", error), ("error_description", description)];
            if let Some(s) = state {
                params.push(("state", s));
            }
            params.push(("iss", &self.issuer));
            Resp::redirect(&with_query(redirect_uri, &params))
        };

        if p("response_type") != Some("code") {
            return fail("unsupported_response_type", "only response_type=code");
        }
        let Some(challenge) = p("code_challenge") else {
            return fail("invalid_request", "PKCE code_challenge is required");
        };
        if p("code_challenge_method") != Some("S256") {
            return fail("invalid_request", "code_challenge_method must be S256");
        }
        let Some(service) = self.service_for(p("resource")) else {
            return fail("invalid_target", "unknown resource");
        };

        // Always a fresh value: a cookie planted by someone else (e.g. from a
        // sibling subdomain) must not be able to tie their sign-in to this browser.
        let browser = random_token();
        let pending = Pending {
            id: random_token(),
            browser: browser.clone(),
            client_id: client.id.clone(),
            redirect_uri: redirect_uri.to_string(),
            challenge: challenge.to_string(),
            state: state.map(str::to_string),
            resource: service.resource.clone(),
            nonce: random_token(),
        };
        if let Err(e) = self.store.add_pending(&pending, PENDING_TTL) {
            return error_page(500, &e);
        }

        let buttons: String = self
            .providers
            .iter()
            .map(|pr| {
                format!(
                    "<a class=\"btn\" href=\"/login/{}?req={}\">{}</a>",
                    html_escape(pr.name()),
                    html_escape(&pending.id),
                    html_escape(pr.label())
                )
            })
            .collect();
        let host = crate::util::split_url(redirect_uri)
            .map(|(_, h, _, _)| h)
            .unwrap_or("");
        let body = format!(
            "<p><b>{client}</b> wants to use <b>{service}</b> in your name.</p>\
             {buttons}\
             <p class=\"muted\">After you sign in you go back to {host}. \
             If you did not start this, close the page.</p>",
            client = html_escape(&client.name),
            service = html_escape(service.label()),
            host = html_escape(host),
        );
        let secure = if self.issuer.starts_with("https://") { "; Secure" } else { "" };
        Resp::html(200, page("Sign in", &body)).header(
            "Set-Cookie",
            &format!("{BROWSER_COOKIE}={browser}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400{secure}"),
        )
    }

    fn login(&self, provider: &str, req: &Req) -> Resp {
        let Some(pr) = self.provider(provider) else {
            return error_page(404, "Unknown sign-in provider.");
        };
        let id = req.query.get("req").map(String::as_str).unwrap_or("");
        let pending = match self.store.pending(id) {
            Ok(Some(p)) => p,
            Ok(None) => return error_page(400, "This sign-in has expired. Start again from your app."),
            Err(e) => return error_page(500, &e),
        };
        if req.cookie(BROWSER_COOKIE) != Some(pending.browser.as_str()) {
            return error_page(400, "This sign-in was started in another browser.");
        }
        let callback = format!("{}/callback/{}", self.issuer, pr.name());
        Resp::redirect(&pr.authorize_url(&callback, &pending.id, &pending.nonce))
    }

    fn callback(&self, provider: &str, req: &Req) -> Resp {
        let Some(pr) = self.provider(provider) else {
            return error_page(404, "Unknown sign-in provider.");
        };
        let state = req.query.get("state").map(String::as_str).unwrap_or("");
        let pending = match self.store.take_pending(state) {
            Ok(Some(p)) => p,
            Ok(None) => return error_page(400, "This sign-in has expired. Start again from your app."),
            Err(e) => return error_page(500, &e),
        };
        if req.cookie(BROWSER_COOKIE) != Some(pending.browser.as_str()) {
            return error_page(400, "This sign-in was started in another browser.");
        }
        let back = |error: &str, description: &str| {
            let mut params = vec![("error", error), ("error_description", description)];
            if let Some(s) = &pending.state {
                params.push(("state", s));
            }
            params.push(("iss", &self.issuer));
            Resp::redirect(&with_query(&pending.redirect_uri, &params))
        };
        if let Some(err) = req.query.get("error") {
            return back("access_denied", &format!("{}: {err}", pr.name()));
        }
        let Some(code) = req.query.get("code") else {
            return error_page(400, "The provider sent no code.");
        };
        let callback = format!("{}/callback/{}", self.issuer, pr.name());
        let identity = match pr.exchange(code, &callback, &pending.nonce) {
            Ok(i) => i,
            Err(e) => return error_page(502, &e),
        };
        let Some(service) = self.service_for(Some(&pending.resource)) else {
            return error_page(400, "This service is no longer configured.");
        };
        let user = match self.authorize_user(&identity) {
            Ok(u) => u,
            Err(e) => return error_page(403, &e),
        };
        match self.store.role(user.id, &service.name) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return error_page(
                    403,
                    &format!(
                        "{} has no access to {}. Ask an admin to grant it.",
                        user.email,
                        service.label()
                    ),
                );
            }
            Err(e) => return error_page(500, &e),
        }
        let code = random_token();
        let stored = Code {
            client_id: pending.client_id.clone(),
            redirect_uri: pending.redirect_uri.clone(),
            challenge: pending.challenge.clone(),
            resource: service.resource.clone(),
            user_id: user.id,
        };
        if let Err(e) = self.store.add_code(&hash(&code), &stored, CODE_TTL) {
            return back("server_error", &e);
        }
        let mut params = vec![("code", code.as_str())];
        if let Some(s) = &pending.state {
            params.push(("state", s));
        }
        params.push(("iss", &self.issuer));
        Resp::redirect(&with_query(&pending.redirect_uri, &params))
    }

    /// Map a signed-in identity to a local user. A known identity is its user.
    /// An unknown one is bound to the user an admin added its email to. Anyone
    /// else is refused and not recorded.
    pub fn authorize_user(&self, id: &Identity) -> Result<User, String> {
        let user = match self.store.user_by_identity(&id.issuer, &id.subject)? {
            Some(user) => user,
            None => {
                let Some(user) = self.store.user_by_email(&id.email)? else {
                    return Err(format!(
                        "{} is not a user here. Ask an admin to add you.",
                        id.email
                    ));
                };
                // A user may link several accounts, each through its own email;
                // a second account claiming the same email is someone else.
                if self.store.email_is_linked(&id.email, &id.issuer)? {
                    return Err(format!(
                        "{} is already linked to another account at {}.",
                        id.email, id.issuer
                    ));
                }
                self.store
                    .bind_identity(user.id, &id.issuer, &id.subject, &id.email)?;
                user
            }
        };
        self.store
            .name_if_unnamed(user.id, id.given_name.as_deref(), id.family_name.as_deref())?;
        Ok(user)
    }

    // --- token endpoint

    fn client_auth(&self, req: &Req, form: &HashMap<String, String>) -> Result<Client, Resp> {
        let basic = req
            .header("authorization")
            .and_then(|h| h.strip_prefix("Basic ").or_else(|| h.strip_prefix("basic ")))
            .and_then(|b| STANDARD.decode(b.trim()).ok())
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| {
                let (id, secret) = s.split_once(':')?;
                let dec = |v: &str| form_urlencoded::parse(format!("v={v}").as_bytes())
                    .next()
                    .map(|(_, v)| v.into_owned());
                Some((dec(id)?, dec(secret)?))
            });
        let (id, secret) = match &basic {
            Some((id, secret)) => (Some(id.as_str()), Some(secret.as_str())),
            None => (
                form.get("client_id").map(String::as_str),
                form.get("client_secret").map(String::as_str),
            ),
        };
        let unknown = || Resp::oauth_error(401, "invalid_client", "unknown client or bad secret");
        let client = match id.map(|id| self.store.client(id)) {
            Some(Ok(Some(c))) => c,
            Some(Err(e)) => return Err(Resp::oauth_error(500, "server_error", &e)),
            _ => return Err(unknown()),
        };
        if let Some(expected) = &client.secret_hash {
            let ok = secret.is_some_and(|s| constant_eq(hash(s).as_bytes(), expected.as_bytes()));
            if !ok {
                return Err(unknown());
            }
        }
        Ok(client)
    }

    fn token(&self, req: &Req) -> Resp {
        let form = req.form();
        let client = match self.client_auth(req, &form) {
            Ok(c) => c,
            Err(r) => return r,
        };
        match form.get("grant_type").map(String::as_str) {
            Some("authorization_code") => self.grant_code(&client, &form),
            Some("refresh_token") => self.grant_refresh(&client, &form),
            _ => Resp::oauth_error(400, "unsupported_grant_type", "authorization_code or refresh_token"),
        }
    }

    fn grant_code(&self, client: &Client, form: &HashMap<String, String>) -> Resp {
        let bad = |d: &str| Resp::oauth_error(400, "invalid_grant", d);
        let Some(code) = form.get("code") else {
            return Resp::oauth_error(400, "invalid_request", "code is required");
        };
        let family = random_token();
        let stored = match self.store.redeem_code(&hash(code), &family) {
            Ok(Redeemed::Valid(c)) => c,
            Ok(Redeemed::Replayed(first)) => {
                // Someone else may hold the code: end what its first use started.
                if let Some(f) = first {
                    let _ = self.store.revoke_family(&f);
                }
                return bad("the code was already used");
            }
            Ok(Redeemed::Invalid) => return bad("the code is unknown or expired"),
            Err(e) => return Resp::oauth_error(500, "server_error", &e),
        };
        if stored.client_id != client.id {
            return bad("the code was issued to another client");
        }
        if form.get("redirect_uri").is_some_and(|r| r != &stored.redirect_uri) {
            return bad("redirect_uri differs from the authorization request");
        }
        let verifier = form.get("code_verifier").map(String::as_str).unwrap_or("");
        if !pkce_ok(verifier, &stored.challenge) {
            return bad("PKCE verification failed");
        }
        if let Some(r) = form.get("resource").filter(|r| !r.is_empty())
            && norm(r) != norm(&stored.resource) {
                return Resp::oauth_error(400, "invalid_target", "resource differs from the authorization request");
            }
        self.issue(client, stored.user_id, &stored.resource, &family)
    }

    fn grant_refresh(&self, client: &Client, form: &HashMap<String, String>) -> Resp {
        let bad = |d: &str| Resp::oauth_error(400, "invalid_grant", d);
        let Some(token) = form.get("refresh_token") else {
            return Resp::oauth_error(400, "invalid_request", "refresh_token is required");
        };
        let h = hash(token);
        let r = match self.store.refresh(&h) {
            Ok(Some(r)) => r,
            Ok(None) => return bad("unknown refresh token"),
            Err(e) => return Resp::oauth_error(500, "server_error", &e),
        };
        if r.client_id != client.id {
            return bad("the refresh token was issued to another client");
        }
        if r.used {
            // Reuse of a rotated token: someone else may hold it. End the whole line.
            let _ = self.store.revoke_family(&r.family);
            return bad("refresh token already used; sign in again");
        }
        if r.revoked || r.expires < now() {
            return bad("refresh token expired or revoked; sign in again");
        }
        if let Some(res) = form.get("resource").filter(|x| !x.is_empty())
            && norm(res) != norm(&r.resource) {
                return Resp::oauth_error(400, "invalid_target", "resource differs from the original grant");
            }
        if let Err(e) = self.store.mark_refresh_used(&h) {
            return Resp::oauth_error(500, "server_error", &e);
        }
        self.issue(client, r.user_id, &r.resource, &r.family)
    }

    /// An access token with the user's current role, and a new refresh token.
    fn issue(&self, client: &Client, user_id: i64, resource: &str, family: &str) -> Resp {
        let Some(service) = self.service_for(Some(resource)) else {
            return Resp::oauth_error(400, "invalid_target", "this service is no longer configured");
        };
        let user = match self.store.user_by_id(user_id) {
            Ok(Some(u)) => u,
            Ok(None) => return Resp::oauth_error(400, "invalid_grant", "the user no longer exists"),
            Err(e) => return Resp::oauth_error(500, "server_error", &e),
        };
        let role = match self.store.role(user.id, &service.name) {
            Ok(Some(r)) => r,
            Ok(None) => {
                let _ = self.store.revoke_family(family);
                return Resp::oauth_error(400, "invalid_grant", "access to this service was withdrawn");
            }
            Err(e) => return Resp::oauth_error(500, "server_error", &e),
        };
        let t = now();
        let access = match access_claims(&self.store, &self.issuer, &user, service, &role, &client.id, t + ACCESS_TTL) {
            Ok(claims) => self.signer.sign(&claims),
            Err(e) => return Resp::oauth_error(500, "server_error", &e),
        };
        let refresh = random_token();
        let stored = Refresh {
            family: family.to_string(),
            client_id: client.id.clone(),
            resource: service.resource.clone(),
            user_id: user.id,
            expires: t + REFRESH_TTL,
            used: false,
            revoked: false,
        };
        if let Err(e) = self.store.add_refresh(&hash(&refresh), &stored) {
            return Resp::oauth_error(500, "server_error", &e);
        }
        Resp::json(
            200,
            &json!({
                "access_token": access,
                "token_type": "Bearer",
                "expires_in": ACCESS_TTL,
                "refresh_token": refresh,
            }),
        )
        .header("Pragma", "no-cache")
    }

    fn revoke(&self, req: &Req) -> Resp {
        let form = req.form();
        let client = match self.client_auth(req, &form) {
            Ok(c) => c,
            Err(r) => return r,
        };
        if let Some(token) = form.get("token")
            && let Ok(Some(r)) = self.store.refresh(&hash(token))
                && r.client_id == client.id {
                    let _ = self.store.revoke_family(&r.family);
                }
        // RFC 7009: unknown tokens are not an error.
        Resp::new(200, "text/plain", "")
    }
}
