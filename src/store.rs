//! SQLite: users, their provider identities and per-service grants, the
//! registered clients, and the short-lived state of sign-ins in progress.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

use crate::util::now;

const SCHEMA: &str = "
-- AUTOINCREMENT: a removed user's id (the tokens' `sub`) is never given to
-- someone else, so a token that outlives its user cannot name a newcomer.
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS identities (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    email TEXT NOT NULL,
    PRIMARY KEY (issuer, subject)
);
CREATE TABLE IF NOT EXISTS grants (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    service TEXT NOT NULL,
    role TEXT NOT NULL,
    PRIMARY KEY (user_id, service)
);
CREATE TABLE IF NOT EXISTS clients (
    id TEXT PRIMARY KEY,
    secret_hash TEXT,
    name TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,
    created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pending (
    id TEXT PRIMARY KEY,
    browser TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    challenge TEXT NOT NULL,
    state TEXT,
    resource TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS codes (
    hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    challenge TEXT NOT NULL,
    resource TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    family TEXT
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    hash TEXT PRIMARY KEY,
    family TEXT NOT NULL,
    client_id TEXT NOT NULL,
    resource TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS refresh_family ON refresh_tokens(family);
";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub id: i64,
    pub email: String,
}

#[derive(Clone, Debug)]
pub struct Client {
    pub id: String,
    pub secret_hash: Option<String>,
    pub name: String,
    pub redirect_uris: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Pending {
    pub id: String,
    pub browser: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub challenge: String,
    pub state: Option<String>,
    pub resource: String,
    pub nonce: String,
}

#[derive(Clone, Debug)]
pub struct Code {
    pub client_id: String,
    pub redirect_uri: String,
    pub challenge: String,
    pub resource: String,
    pub user_id: i64,
}

/// The outcome of redeeming an authorization code.
#[derive(Debug)]
pub enum Redeemed {
    Valid(Code),
    /// A second attempt at a used code, with the refresh-token family the
    /// first redemption started (RFC 9700 4.5: revoke what it produced).
    Replayed(Option<String>),
    /// Unknown or expired.
    Invalid,
}

#[derive(Clone, Debug)]
pub struct Refresh {
    pub family: String,
    pub client_id: String,
    pub resource: String,
    pub user_id: i64,
    pub expires: i64,
    pub used: bool,
    pub revoked: bool,
}

pub struct Store {
    conn: Mutex<Connection>,
}

type R<T> = Result<T, String>;

/// A user's email, grants (`service:role`) and provider issuers.
pub type UserRow = (String, Vec<String>, Vec<String>);

fn e(err: rusqlite::Error) -> String {
    format!("database: {err}")
}

impl Store {
    pub fn open(path: &Path) -> R<Self> {
        let fresh = !path.exists();
        let conn = Connection::open(path).map_err(e)?;
        if fresh {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
        }
        Self::init(conn)
    }

    pub fn open_in_memory() -> R<Self> {
        Self::init(Connection::open_in_memory().map_err(e)?)
    }

    fn init(conn: Connection) -> R<Self> {
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")
            .map_err(e)?;
        conn.execute_batch(SCHEMA).map_err(e)?;
        // Databases from before codes remembered their refresh-token family.
        let has_family = conn
            .prepare("SELECT 1 FROM pragma_table_info('codes') WHERE name = 'family'")
            .and_then(|mut st| st.exists([]))
            .map_err(e)?;
        if !has_family {
            conn.execute_batch("ALTER TABLE codes ADD COLUMN family TEXT")
                .map_err(e)?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> R<T> {
        let conn = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        f(&conn).map_err(e)
    }

    // --- users, identities, grants

    pub fn user_by_email(&self, email: &str) -> R<Option<User>> {
        self.with(|c| {
            c.query_row(
                "SELECT id, email FROM users WHERE email = ?1",
                [email.to_lowercase()],
                |r| Ok(User { id: r.get(0)?, email: r.get(1)? }),
            )
            .optional()
        })
    }

    pub fn user_by_id(&self, id: i64) -> R<Option<User>> {
        self.with(|c| {
            c.query_row("SELECT id, email FROM users WHERE id = ?1", [id], |r| {
                Ok(User { id: r.get(0)?, email: r.get(1)? })
            })
            .optional()
        })
    }

    pub fn user_by_identity(&self, issuer: &str, subject: &str) -> R<Option<User>> {
        self.with(|c| {
            c.query_row(
                "SELECT u.id, u.email FROM users u JOIN identities i ON i.user_id = u.id
                 WHERE i.issuer = ?1 AND i.subject = ?2",
                [issuer, subject],
                |r| Ok(User { id: r.get(0)?, email: r.get(1)? }),
            )
            .optional()
        })
    }

    pub fn user_has_identity(&self, user_id: i64, issuer: &str) -> R<bool> {
        self.with(|c| {
            c.query_row(
                "SELECT 1 FROM identities WHERE user_id = ?1 AND issuer = ?2",
                params![user_id, issuer],
                |_| Ok(()),
            )
            .optional()
            .map(|o| o.is_some())
        })
    }

    pub fn add_user(&self, email: &str) -> R<User> {
        let email = email.trim().to_lowercase();
        self.with(|c| {
            c.execute(
                "INSERT INTO users (email, created) VALUES (?1, ?2) ON CONFLICT(email) DO NOTHING",
                params![email, now()],
            )?;
            c.query_row("SELECT id, email FROM users WHERE email = ?1", [&email], |r| {
                Ok(User { id: r.get(0)?, email: r.get(1)? })
            })
        })
    }

    pub fn remove_user(&self, email: &str) -> R<bool> {
        self.with(|c| c.execute("DELETE FROM users WHERE email = ?1", [email.to_lowercase()]))
            .map(|n| n > 0)
    }

    pub fn bind_identity(&self, user_id: i64, issuer: &str, subject: &str, email: &str) -> R<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO identities (user_id, issuer, subject, email) VALUES (?1, ?2, ?3, ?4)",
                params![user_id, issuer, subject, email],
            )
            .map(|_| ())
        })
    }

    pub fn grant(&self, user_id: i64, service: &str, role: &str) -> R<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO grants (user_id, service, role) VALUES (?1, ?2, ?3)
                 ON CONFLICT(user_id, service) DO UPDATE SET role = excluded.role",
                params![user_id, service, role],
            )
            .map(|_| ())
        })
    }

    pub fn ungrant(&self, user_id: i64, service: &str) -> R<bool> {
        self.with(|c| {
            c.execute(
                "DELETE FROM grants WHERE user_id = ?1 AND service = ?2",
                params![user_id, service],
            )
        })
        .map(|n| n > 0)
    }

    pub fn role(&self, user_id: i64, service: &str) -> R<Option<String>> {
        self.with(|c| {
            c.query_row(
                "SELECT role FROM grants WHERE user_id = ?1 AND service = ?2",
                params![user_id, service],
                |r| r.get(0),
            )
            .optional()
        })
    }

    /// Every user with their grants (`service:role`) and providers.
    pub fn list_users(&self) -> R<Vec<UserRow>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT u.email,
                    (SELECT group_concat(service || ':' || role, ',') FROM grants g WHERE g.user_id = u.id),
                    (SELECT group_concat(issuer, ',') FROM identities i WHERE i.user_id = u.id)
                 FROM users u ORDER BY u.email",
            )?;
            let split = |s: Option<String>| -> Vec<String> {
                s.map(|s| s.split(',').map(str::to_string).collect()).unwrap_or_default()
            };
            stmt.query_map([], |r| Ok((r.get(0)?, split(r.get(1)?), split(r.get(2)?))))?
                .collect()
        })
    }

    // --- clients

    pub fn add_client(&self, client: &Client) -> R<()> {
        let uris = serde_json::to_string(&client.redirect_uris).unwrap_or_default();
        self.with(|c| {
            c.execute(
                "INSERT INTO clients (id, secret_hash, name, redirect_uris, created) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![client.id, client.secret_hash, client.name, uris, now()],
            )
            .map(|_| ())
        })
    }

    pub fn client(&self, id: &str) -> R<Option<Client>> {
        self.with(|c| {
            c.query_row(
                "SELECT id, secret_hash, name, redirect_uris FROM clients WHERE id = ?1",
                [id],
                |r| {
                    let uris: String = r.get(3)?;
                    Ok(Client {
                        id: r.get(0)?,
                        secret_hash: r.get(1)?,
                        name: r.get(2)?,
                        redirect_uris: serde_json::from_str(&uris).unwrap_or_default(),
                    })
                },
            )
            .optional()
        })
    }

    // --- sign-ins in progress

    pub fn add_pending(&self, p: &Pending, ttl: i64) -> R<()> {
        let t = now();
        self.with(|c| {
            c.execute("DELETE FROM pending WHERE expires < ?1", [t])?;
            c.execute(
                "INSERT INTO pending (id, browser, client_id, redirect_uri, challenge, state, resource, nonce, expires)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![p.id, p.browser, p.client_id, p.redirect_uri, p.challenge, p.state, p.resource, p.nonce, t + ttl],
            )
            .map(|_| ())
        })
    }

    pub fn pending(&self, id: &str) -> R<Option<Pending>> {
        self.with(|c| {
            c.query_row(
                "SELECT id, browser, client_id, redirect_uri, challenge, state, resource, nonce
                 FROM pending WHERE id = ?1 AND expires >= ?2",
                params![id, now()],
                |r| {
                    Ok(Pending {
                        id: r.get(0)?,
                        browser: r.get(1)?,
                        client_id: r.get(2)?,
                        redirect_uri: r.get(3)?,
                        challenge: r.get(4)?,
                        state: r.get(5)?,
                        resource: r.get(6)?,
                        nonce: r.get(7)?,
                    })
                },
            )
            .optional()
        })
    }

    pub fn take_pending(&self, id: &str) -> R<Option<Pending>> {
        let p = self.pending(id)?;
        self.with(|c| c.execute("DELETE FROM pending WHERE id = ?1", [id]))?;
        Ok(p)
    }

    pub fn add_code(&self, hash: &str, code: &Code, ttl: i64) -> R<()> {
        let t = now();
        self.with(|c| {
            c.execute("DELETE FROM codes WHERE expires < ?1", [t - 3600])?;
            c.execute(
                "INSERT INTO codes (hash, client_id, redirect_uri, challenge, resource, user_id, expires)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![hash, code.client_id, code.redirect_uri, code.challenge, code.resource, code.user_id, t + ttl],
            )
            .map(|_| ())
        })
    }

    /// Redeem a code once. The refresh-token `family` the redemption may start
    /// is recorded with the code, so a replay can end it.
    pub fn redeem_code(&self, hash: &str, family: &str) -> R<Redeemed> {
        self.with(|c| {
            let row = c
                .query_row(
                    "SELECT client_id, redirect_uri, challenge, resource, user_id, expires, used, family
                     FROM codes WHERE hash = ?1",
                    [hash],
                    |r| {
                        Ok((
                            Code {
                                client_id: r.get(0)?,
                                redirect_uri: r.get(1)?,
                                challenge: r.get(2)?,
                                resource: r.get(3)?,
                                user_id: r.get(4)?,
                            },
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)? != 0,
                            r.get::<_, Option<String>>(7)?,
                        ))
                    },
                )
                .optional()?;
            match row {
                None => Ok(Redeemed::Invalid),
                Some((_, _, true, family)) => Ok(Redeemed::Replayed(family)),
                Some((_, expires, false, _)) if expires < now() => Ok(Redeemed::Invalid),
                Some((code, _, false, _)) => {
                    c.execute(
                        "UPDATE codes SET used = 1, family = ?2 WHERE hash = ?1",
                        params![hash, family],
                    )?;
                    Ok(Redeemed::Valid(code))
                }
            }
        })
    }

    // --- refresh tokens

    pub fn add_refresh(&self, hash: &str, r: &Refresh) -> R<()> {
        self.with(|c| {
            c.execute(
                "DELETE FROM refresh_tokens WHERE expires < ?1",
                [now() - 86400],
            )?;
            c.execute(
                "INSERT INTO refresh_tokens (hash, family, client_id, resource, user_id, expires)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![hash, r.family, r.client_id, r.resource, r.user_id, r.expires],
            )
            .map(|_| ())
        })
    }

    pub fn refresh(&self, hash: &str) -> R<Option<Refresh>> {
        self.with(|c| {
            c.query_row(
                "SELECT family, client_id, resource, user_id, expires, used, revoked
                 FROM refresh_tokens WHERE hash = ?1",
                [hash],
                |r| {
                    Ok(Refresh {
                        family: r.get(0)?,
                        client_id: r.get(1)?,
                        resource: r.get(2)?,
                        user_id: r.get(3)?,
                        expires: r.get(4)?,
                        used: r.get::<_, i64>(5)? != 0,
                        revoked: r.get::<_, i64>(6)? != 0,
                    })
                },
            )
            .optional()
        })
    }

    pub fn mark_refresh_used(&self, hash: &str) -> R<()> {
        self.with(|c| {
            c.execute("UPDATE refresh_tokens SET used = 1 WHERE hash = ?1", [hash])
                .map(|_| ())
        })
    }

    pub fn revoke_family(&self, family: &str) -> R<()> {
        self.with(|c| {
            c.execute(
                "UPDATE refresh_tokens SET revoked = 1 WHERE family = ?1",
                [family],
            )
            .map(|_| ())
        })
    }

    pub fn revoke_user(&self, user_id: i64) -> R<()> {
        self.with(|c| {
            c.execute(
                "UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?1",
                [user_id],
            )
            .map(|_| ())
        })
    }
}
