//! The whole flow in process, with a fake identity provider: register,
//! authorize, provider callback, token, refresh, and the token checked by
//! auth::check as a service would.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use auth::app::{App, Service};
use auth::check::Verifier;
use auth::http::{Req, Resp, parse_query};
use auth::keys::Signer;
use auth::provider::{Identity, Provider};
use auth::store::Store;
use auth::util::{hash, now, with_query};

const ISSUER: &str = "https://auth.example";
const RESOURCE: &str = "https://svc.example/mcp";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const REDIRECT: &str = "http://localhost:4321/callback";

struct Fake {
    /// Who signs in next.
    who: Arc<Mutex<Identity>>,
}

impl Provider for Fake {
    fn name(&self) -> &str {
        "fake"
    }
    fn label(&self) -> &str {
        "Sign in with Fake"
    }
    fn authorize_url(&self, redirect_uri: &str, state: &str, nonce: &str) -> String {
        with_query(
            "https://idp.example/auth",
            &[("redirect_uri", redirect_uri), ("state", state), ("nonce", nonce)],
        )
    }
    fn exchange(&self, code: &str, _: &str, _: &str) -> Result<Identity, String> {
        if code == "good" {
            Ok(self.who.lock().unwrap().clone())
        } else {
            Err("bad code".into())
        }
    }
}

fn identity(sub: &str, email: &str) -> Identity {
    Identity {
        issuer: "https://idp.example".into(),
        subject: sub.into(),
        email: email.into(),
        given_name: Some("Anna".into()),
        family_name: Some("Berzina".into()),
    }
}

fn app() -> App {
    app_with(Arc::new(Mutex::new(identity("1", "boss@example.com"))))
}

/// An app where an admin already added boss@example.com with the most powerful
/// role on every service, as `authd user add` and `authd grant` do.
fn app_with_admin() -> App {
    let app = app();
    let boss = app.store.add_user("boss@example.com").unwrap();
    for s in &app.services {
        app.store.grant(boss.id, &s.name, s.admin_role()).unwrap();
    }
    app
}

fn app_with(who: Arc<Mutex<Identity>>) -> App {
    App {
        issuer: ISSUER.into(),
        store: Store::open_in_memory().unwrap(),
        signer: Signer::generate(),
        providers: vec![Box::new(Fake { who })],
        services: vec![
            Service {
                name: "svc".into(),
                resource: RESOURCE.into(),
                roles: vec!["reader".into(), "admin".into()],
                label: Some("The Service".into()),
            },
            Service {
                name: "other".into(),
                resource: "https://other.example/mcp".into(),
                roles: vec!["reader".into()],
                label: None,
            },
        ],
    }
}

fn get(app: &App, path_and_query: &str, cookie: Option<&str>) -> Resp {
    let (path, q) = path_and_query.split_once('?').unwrap_or((path_and_query, ""));
    let mut headers = HashMap::new();
    if let Some(c) = cookie {
        headers.insert("cookie".into(), c.into());
    }
    app.handle(&Req {
        method: "GET".into(),
        path: path.into(),
        query: parse_query(q),
        headers,
        body: vec![],
    })
}

fn post(app: &App, path: &str, content_type: &str, body: &str) -> Resp {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), content_type.into());
    app.handle(&Req {
        method: "POST".into(),
        path: path.into(),
        query: HashMap::new(),
        headers,
        body: body.as_bytes().to_vec(),
    })
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut s = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

fn body(r: &Resp) -> Value {
    serde_json::from_slice(&r.body).unwrap_or(Value::Null)
}

fn location_params(r: &Resp) -> HashMap<String, String> {
    let loc = r.get_header("location").expect("a redirect");
    parse_query(loc.split_once('?').map(|x| x.1).unwrap_or(""))
}

fn register(app: &App) -> String {
    let r = post(
        app,
        "/register",
        "application/json",
        &json!({"client_name": "Claude", "redirect_uris": [REDIRECT]}).to_string(),
    );
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    body(&r)["client_id"].as_str().unwrap().to_string()
}

/// Runs authorize → login → callback; returns the client's redirect.
fn sign_in(app: &App, client: &str, resource: &str) -> Resp {
    let auth = get(
        app,
        &format!(
            "/authorize?{}",
            form(&[
                ("response_type", "code"),
                ("client_id", client),
                ("redirect_uri", "http://localhost:5555/callback"),
                ("code_challenge", &hash(VERIFIER)),
                ("code_challenge_method", "S256"),
                ("state", "s-1"),
                ("resource", resource),
            ])
        ),
        None,
    );
    assert_eq!(auth.status, 200, "{}", String::from_utf8_lossy(&auth.body));
    let cookie = auth.get_header("set-cookie").unwrap().split(';').next().unwrap().to_string();
    let html = String::from_utf8_lossy(&auth.body).to_string();
    assert!(html.contains("Claude") && html.contains("The Service"));
    let req_id = html.split("req=").nth(1).unwrap().split('"').next().unwrap().to_string();

    let login = get(app, &format!("/login/fake?req={req_id}"), Some(&cookie));
    assert_eq!(login.status, 302);
    let to_idp = location_params(&login);
    assert_eq!(to_idp["redirect_uri"], format!("{ISSUER}/callback/fake"));

    get(
        app,
        &format!("/callback/fake?{}", form(&[("code", "good"), ("state", &to_idp["state"])])),
        Some(&cookie),
    )
}

fn exchange(app: &App, client: &str, code: &str) -> Resp {
    post(
        app,
        "/token",
        "application/x-www-form-urlencoded",
        &form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", client),
            ("redirect_uri", "http://localhost:5555/callback"),
            ("code_verifier", VERIFIER),
            ("resource", RESOURCE),
        ]),
    )
}

fn verifier(app: &App) -> Verifier {
    Verifier::with_jwks(ISSUER, RESOURCE, &app.signer.jwks().to_string()).unwrap()
}

#[test]
fn metadata_names_every_endpoint() {
    let app = app();
    let m = body(&get(&app, "/.well-known/oauth-authorization-server", None));
    assert_eq!(m["issuer"], ISSUER);
    assert_eq!(m["token_endpoint"], format!("{ISSUER}/token"));
    assert_eq!(m["registration_endpoint"], format!("{ISSUER}/register"));
    assert_eq!(m["code_challenge_methods_supported"], json!(["S256"]));
}

#[test]
fn full_flow_for_an_admin() {
    let app = app_with_admin();
    let client = register(&app);
    let back = sign_in(&app, &client, RESOURCE);
    assert_eq!(back.status, 302);
    let p = location_params(&back);
    assert!(back.get_header("location").unwrap().starts_with("http://localhost:5555/callback?"));
    assert_eq!(p["state"], "s-1");
    assert_eq!(p["iss"], ISSUER);

    let tok = exchange(&app, &client, &p["code"]);
    assert_eq!(tok.status, 200, "{}", String::from_utf8_lossy(&tok.body));
    let t = body(&tok);
    let claims = verifier(&app).verify(t["access_token"].as_str().unwrap(), now()).unwrap();
    assert_eq!(claims.email, "boss@example.com");
    assert_eq!(claims.role, "admin");
    assert_eq!(claims.aud, RESOURCE);

    // Another service refuses the token.
    let other = Verifier::with_jwks(ISSUER, "https://other.example/mcp", &app.signer.jwks().to_string()).unwrap();
    assert!(other.verify(t["access_token"].as_str().unwrap(), now()).is_err());

    // Refresh rotates; reusing the old one ends the line.
    let refresh = |rt: &str| {
        post(
            &app,
            "/token",
            "application/x-www-form-urlencoded",
            &form(&[("grant_type", "refresh_token"), ("refresh_token", rt), ("client_id", &client)]),
        )
    };
    let first = t["refresh_token"].as_str().unwrap();
    let r2 = refresh(first);
    assert_eq!(r2.status, 200);
    let second = body(&r2)["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(refresh(first).status, 400);
    assert_eq!(refresh(&second).status, 400, "the family was revoked by the reuse");
}

#[test]
fn strangers_and_ungranted_users_are_refused() {
    let who = Arc::new(Mutex::new(identity("9", "stranger@example.com")));
    let app = app_with(who.clone());
    let client = register(&app);
    let r = sign_in(&app, &client, RESOURCE);
    assert_eq!(r.status, 403);
    assert!(app.store.user_by_email("stranger@example.com").unwrap().is_none());

    // Known but without a grant for this service.
    let u = app.store.add_user("friend@example.com").unwrap();
    app.store.grant(u.id, "other", "reader").unwrap();
    *who.lock().unwrap() = identity("7", "friend@example.com");
    assert_eq!(sign_in(&app, &client, RESOURCE).status, 403);

    app.store.grant(u.id, "svc", "reader").unwrap();
    let back = sign_in(&app, &client, RESOURCE);
    assert_eq!(back.status, 302);
    let t = body(&exchange(&app, &client, &location_params(&back)["code"]));
    let c = verifier(&app).verify(t["access_token"].as_str().unwrap(), now()).unwrap();
    assert_eq!(c.role, "reader");
}

#[test]
fn wrong_pkce_and_wrong_client_fail() {
    let app = app_with_admin();
    let client = register(&app);
    let intruder = register(&app);
    let code = location_params(&sign_in(&app, &client, RESOURCE))["code"].clone();
    assert_eq!(body(&exchange(&app, &intruder, &code))["error"], "invalid_grant");

    let code = location_params(&sign_in(&app, &client, RESOURCE))["code"].clone();
    let r = post(
        &app,
        "/token",
        "application/x-www-form-urlencoded",
        &form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", &client),
            ("code_verifier", "x".repeat(43).as_str()),
        ]),
    );
    assert_eq!(body(&r)["error"], "invalid_grant");
}

#[test]
fn authorize_rejects_bad_requests_safely() {
    let app = app();
    let client = register(&app);
    // Unknown client and unregistered redirect: an error page, no redirect.
    let r = get(&app, "/authorize?client_id=nope&response_type=code", None);
    assert_eq!(r.status, 400);
    assert!(r.get_header("location").is_none());
    let r = get(
        &app,
        &format!("/authorize?{}", form(&[("client_id", &client), ("redirect_uri", "https://evil.example/cb")])),
        None,
    );
    assert_eq!(r.status, 400);
    assert!(r.get_header("location").is_none());
    // Good client, missing PKCE: error back to the client.
    let r = get(
        &app,
        &format!("/authorize?{}", form(&[("client_id", &client), ("response_type", "code"), ("redirect_uri", REDIRECT)])),
        None,
    );
    assert_eq!(r.status, 302);
    assert_eq!(location_params(&r)["error"], "invalid_request");
}

#[test]
fn callback_needs_the_same_browser() {
    let app = app_with_admin();
    let client = register(&app);
    let auth = get(
        &app,
        &format!(
            "/authorize?{}",
            form(&[
                ("response_type", "code"),
                ("client_id", &client),
                ("redirect_uri", REDIRECT),
                ("code_challenge", &hash(VERIFIER)),
                ("code_challenge_method", "S256"),
                ("resource", RESOURCE),
            ])
        ),
        None,
    );
    let html = String::from_utf8_lossy(&auth.body).to_string();
    let req_id = html.split("req=").nth(1).unwrap().split('"').next().unwrap().to_string();
    let r = get(&app, &format!("/callback/fake?code=good&state={req_id}"), Some("authd_browser=someone-else-entirely-0123456789-abcdefghij"));
    assert_eq!(r.status, 400);
}

#[test]
fn registration_rules() {
    let app = app();
    let r = post(&app, "/register", "application/json", r#"{"redirect_uris":["http://evil.example/cb"]}"#);
    assert_eq!(body(&r)["error"], "invalid_redirect_uri");
    let r = post(&app, "/register", "application/json", r#"{"redirect_uris":[]}"#);
    assert_eq!(r.status, 400);
    let r = post(
        &app,
        "/register",
        "application/json",
        r#"{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"client_secret_post"}"#,
    );
    assert_eq!(r.status, 201);
    let b = body(&r);
    assert!(b["client_secret"].as_str().is_some());

    // A confidential client must send its secret.
    let id = b["client_id"].as_str().unwrap();
    let t = post(&app, "/token", "application/x-www-form-urlencoded", &form(&[("grant_type", "refresh_token"), ("client_id", id), ("refresh_token", "x")]));
    assert_eq!(t.status, 401);
    let t = post(
        &app,
        "/token",
        "application/x-www-form-urlencoded",
        &form(&[("grant_type", "refresh_token"), ("client_id", id), ("client_secret", b["client_secret"].as_str().unwrap()), ("refresh_token", "x")]),
    );
    assert_eq!(body(&t)["error"], "invalid_grant");
}

#[test]
fn a_replayed_code_ends_what_its_first_use_started() {
    let app = app_with_admin();
    let client = register(&app);
    let code = location_params(&sign_in(&app, &client, RESOURCE))["code"].clone();
    let first = body(&exchange(&app, &client, &code));
    let refresh_token = first["refresh_token"].as_str().unwrap().to_string();

    let replay = exchange(&app, &client, &code);
    assert_eq!(replay.status, 400);
    assert_eq!(body(&replay)["error"], "invalid_grant");

    let r = post(
        &app,
        "/token",
        "application/x-www-form-urlencoded",
        &form(&[("grant_type", "refresh_token"), ("refresh_token", &refresh_token), ("client_id", &client)]),
    );
    assert_eq!(r.status, 400, "the refresh token from the first use is revoked");
}

#[test]
fn a_planted_browser_cookie_is_replaced() {
    let app = app();
    let client = register(&app);
    let planted = "planted-by-someone-else-0123456789-abcdefghijklmnop";
    let auth = get(
        &app,
        &format!(
            "/authorize?{}",
            form(&[
                ("response_type", "code"),
                ("client_id", &client),
                ("redirect_uri", REDIRECT),
                ("code_challenge", &hash(VERIFIER)),
                ("code_challenge_method", "S256"),
                ("resource", RESOURCE),
            ])
        ),
        Some(&format!("authd_browser={planted}")),
    );
    assert_eq!(auth.status, 200);
    let set = auth.get_header("set-cookie").unwrap();
    assert!(!set.contains(planted), "{set}");

    // With only the planted cookie, the sign-in cannot continue.
    let html = String::from_utf8_lossy(&auth.body).to_string();
    let req_id = html.split("req=").nth(1).unwrap().split('"').next().unwrap().to_string();
    let r = get(&app, &format!("/login/fake?req={req_id}"), Some(&format!("authd_browser={planted}")));
    assert_eq!(r.status, 400);
}

#[test]
fn a_removed_users_id_is_never_reused() {
    let store = Store::open_in_memory().unwrap();
    let first = store.add_user("first@example.com").unwrap();
    assert!(store.remove_user(first.id).unwrap());
    let second = store.add_user("second@example.com").unwrap();
    assert_ne!(first.id, second.id);
    assert_ne!(first.uuid, second.uuid);
}

#[test]
fn two_accounts_of_one_person_are_one_user() {
    let who = Arc::new(Mutex::new(identity("1", "main@example.com")));
    let app = app_with(who.clone());
    let client = register(&app);
    let user = app.store.add_user("main@example.com").unwrap();
    app.store.grant(user.id, "svc", "reader").unwrap();
    let claims = || {
        let back = sign_in(&app, &client, RESOURCE);
        assert_eq!(back.status, 302, "{}", String::from_utf8_lossy(&back.body));
        let t = body(&exchange(&app, &client, &location_params(&back)["code"]));
        verifier(&app).verify(t["access_token"].as_str().unwrap(), now()).unwrap()
    };
    let first = claims();
    assert_eq!(first.sub, user.uuid);
    assert_eq!(first.given_name.as_deref(), Some("Anna"));
    assert_eq!(first.family_name.as_deref(), Some("Berzina"));

    // Another account of theirs is a stranger until an admin adds its email,
    // and that email is not passed on until they have signed in with it.
    *who.lock().unwrap() = identity("2", "other@example.com");
    assert_eq!(sign_in(&app, &client, RESOURCE).status, 403);
    app.store.add_email(&user, "other@example.com").unwrap();
    *who.lock().unwrap() = identity("1", "main@example.com");
    assert_eq!(claims().emails, ["main@example.com"]);

    *who.lock().unwrap() = identity("2", "other@example.com");
    let second = claims();
    assert_eq!(second.sub, first.sub);
    assert_eq!(second.email, "main@example.com");
    assert_eq!(second.emails, ["main@example.com", "other@example.com"]);

    // A different account claiming either email cannot take the user over.
    for email in ["main@example.com", "other@example.com"] {
        *who.lock().unwrap() = identity("3", email);
        assert_eq!(sign_in(&app, &client, RESOURCE).status, 403);
    }

    // Taken back, the second account no longer signs in.
    app.store.remove_email("other@example.com").unwrap();
    *who.lock().unwrap() = identity("2", "other@example.com");
    assert_eq!(sign_in(&app, &client, RESOURCE).status, 403);
}
