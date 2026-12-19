mod app;
mod http;
mod keys;
mod provider;
mod store;
mod util;

#[cfg(test)]
mod tests;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use app::{App, Service};
use keys::Signer;
use provider::{Oidc, Provider};
use store::Store;

const USAGE: &str = "\
authd: OAuth 2.1 sign-in server for MCP connectors

usage:
  authd                                 run the server
  authd users                           list users, their grants and providers
  authd user add <email>                add a user (no access until granted)
  authd user remove <email>             remove a user and end their refresh tokens
  authd grant <email> <service> <role>  give a user a role on a service
  authd ungrant <email> <service>       withdraw it
  authd services                        list configured services and roles
  authd token <email> <service> [days]  print a long-lived access token for a script or
                                        agent (default 30 days, at most 365; cannot be
                                        revoked before it expires)

environment:
  AUTH_ISSUER         public base URL, e.g. https://auth.example.org (default http://localhost:9600)
  AUTH_ADDR           listen address (default 127.0.0.1:9600)
  AUTH_DB             SQLite path (default ./authd.db)
  AUTH_KEY_FILE       signing key, created on first start (default ./authd.key)
  AUTH_SERVICES       services file, JSON (default ./services.json)
  AUTH_ADMIN_EMAILS   comma-separated; their first sign-in gets the admin role everywhere
  AUTH_GOOGLE_CLIENT_ID, AUTH_GOOGLE_CLIENT_SECRET   Google OAuth client (Web application)
";

fn var(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.trim().is_empty())
}

fn var_or(k: &str, default: &str) -> String {
    var(k).unwrap_or_else(|| default.to_string())
}

fn load_services() -> Result<Vec<Service>, String> {
    let path = var_or("AUTH_SERVICES", "./services.json");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {path}: {e}"))?;
    #[derive(serde::Deserialize)]
    struct File {
        services: Vec<Service>,
    }
    let f: File = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    for s in &f.services {
        if s.roles.is_empty() {
            return Err(format!("{path}: service {} has no roles", s.name));
        }
    }
    Ok(f.services)
}

fn open_store() -> Result<Store, String> {
    Store::open(&PathBuf::from(var_or("AUTH_DB", "./authd.db")))
}

fn admin(args: &[String]) -> Result<(), String> {
    let services = load_services()?;
    let store = open_store()?;
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let service = |name: &str| {
        services
            .iter()
            .find(|s| s.name == name)
            .ok_or_else(|| format!("unknown service {name}; see `authd services`"))
    };
    let user = |email: &str| {
        store
            .user_by_email(email)?
            .ok_or_else(|| format!("no user {email}"))
    };
    match a.as_slice() {
        ["users"] => {
            for (email, grants, providers) in store.list_users()? {
                println!(
                    "{email}\tgrants: {}\tproviders: {}",
                    if grants.is_empty() { "-".into() } else { grants.join(" ") },
                    if providers.is_empty() { "-".into() } else { providers.join(" ") },
                );
            }
        }
        ["services"] => {
            for s in &services {
                println!("{}\t{}\troles: {}", s.name, s.resource, s.roles.join(" < "));
            }
        }
        ["user", "add", email] => {
            let u = store.add_user(email)?;
            println!("added {}", u.email);
        }
        ["user", "remove", email] => {
            let u = user(email)?;
            store.revoke_user(u.id)?;
            store.remove_user(email)?;
            println!("removed {} (access tokens already issued stay valid up to an hour)", u.email);
        }
        ["grant", email, svc, role] => {
            let s = service(svc)?;
            if !s.roles.iter().any(|r| r == role) {
                return Err(format!("{svc} has roles: {}", s.roles.join(", ")));
            }
            let u = user(email)?;
            store.grant(u.id, &s.name, role)?;
            println!("{} is {role} on {}", u.email, s.name);
        }
        ["token", email, svc, rest @ ..] if rest.len() <= 1 => {
            let days: i64 = match rest.first() {
                Some(d) => d.parse().ok().filter(|d| (1..=365).contains(d)).ok_or("days: 1 to 365")?,
                None => 30,
            };
            let s = service(svc)?;
            let u = user(email)?;
            let role = store
                .role(u.id, &s.name)?
                .ok_or_else(|| format!("{} has no access to {}; grant it first", u.email, s.name))?;
            let signer = Signer::load_or_create(&PathBuf::from(var_or("AUTH_KEY_FILE", "./authd.key")))?;
            let t = util::now();
            println!(
                "{}",
                signer.sign(&serde_json::json!({
                    "iss": issuer(),
                    "sub": u.id.to_string(),
                    "aud": s.resource,
                    "exp": t + days * 86400,
                    "iat": t,
                    "jti": util::random_token(),
                    "email": u.email,
                    "role": role,
                    "client_id": "authd-cli",
                }))
            );
            eprintln!("{} as {role} on {}, valid {days} days", u.email, s.name);
        }
        ["ungrant", email, svc] => {
            let s = service(svc)?;
            let u = user(email)?;
            store.ungrant(u.id, &s.name)?;
            println!("{} has no access to {}", u.email, s.name);
        }
        _ => return Err(USAGE.trim_end().to_string()),
    }
    Ok(())
}

fn issuer() -> String {
    var_or("AUTH_ISSUER", "http://localhost:9600")
        .trim_end_matches('/')
        .to_string()
}

fn serve() -> Result<(), String> {
    let issuer = issuer();
    let addr = var_or("AUTH_ADDR", "127.0.0.1:9600");
    let services = load_services()?;
    let signer = Signer::load_or_create(&PathBuf::from(var_or("AUTH_KEY_FILE", "./authd.key")))?;
    let mut providers: Vec<Box<dyn Provider>> = Vec::new();
    if let (Some(id), Some(secret)) = (var("AUTH_GOOGLE_CLIENT_ID"), var("AUTH_GOOGLE_CLIENT_SECRET")) {
        providers.push(Box::new(Oidc::google(id, secret)));
    }
    if providers.is_empty() {
        return Err("no sign-in provider configured (AUTH_GOOGLE_CLIENT_ID/SECRET)".into());
    }
    let admin_emails = var("AUTH_ADMIN_EMAILS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let app = Arc::new(App {
        issuer,
        store: open_store()?,
        signer,
        providers,
        services,
        admin_emails,
    });
    let server = Arc::new(tiny_http::Server::http(&addr).map_err(|e| format!("cannot listen on {addr}: {e}"))?);

    let (done, ended) = std::sync::mpsc::channel::<()>();
    for _ in 0..4 {
        let (server, app, done) = (server.clone(), app.clone(), done.clone());
        thread::spawn(move || {
                for mut request in server.incoming_requests() {
                    let resp = match http::from_tiny(&mut request) {
                        Ok(req) => catch_unwind(AssertUnwindSafe(|| app.handle(&req)))
                            .unwrap_or_else(|_| http::Resp::new(500, "text/plain", "internal error\n")),
                        Err(e) => http::Resp::new(400, "text/plain", format!("{e}\n")),
                    };
                    let _ = request.respond(http::to_tiny(resp));
                }
                let _ = done.send(());
        });
    }
    // A worker only returns when the listener has failed; then the whole
    // process ends so the service manager restarts it.
    let _ = ended.recv();
    Err("the listener stopped".into())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        None => serve(),
        Some("-h" | "--help" | "help") => {
            print!("{USAGE}");
            Ok(())
        }
        Some(_) => admin(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("authd: {e}");
            ExitCode::FAILURE
        }
    }
}
