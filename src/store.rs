//! SQLite: users, their provider identities and per-service grants, the
//! registered clients, and the short-lived state of sign-ins in progress.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};

use crate::util::{now, random_uuid};

const SCHEMA: &str = "
-- `uuid` is who the user is to the services (the tokens' `sub`); `id` only
-- joins these tables. `email` is the main one, also listed in `emails`.
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    created INTEGER NOT NULL,
    uuid TEXT,
    given_name TEXT,
    family_name TEXT
);
-- The emails a user may sign in with; an email belongs to one user.
CREATE TABLE IF NOT EXISTS emails (
    email TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE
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
    /// Joins this server's own tables; never leaves it.
    pub id: i64,
    /// The permanent id services know the user by.
    pub uuid: String,
    pub email: String,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
}

const USER: &str = "SELECT u.id, u.uuid, u.email, u.given_name, u.family_name FROM users u";

fn user(r: &Row) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        uuid: r.get(1)?,
        email: r.get(2)?,
        given_name: r.get(3)?,
        family_name: r.get(4)?,
    })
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

/// A user with every email they may sign in with, their grants
/// (`service:role`) and provider issuers.
pub struct UserRow {
    pub user: User,
    pub emails: Vec<String>,
    pub grants: Vec<String>,
    pub providers: Vec<String>,
}

/// Bring a database from an earlier version up to date.
fn upgrade(conn: &mut Connection) -> rusqlite::Result<()> {
    // Taken at once, so a server and an admin command never both upgrade.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (table, column) in [
        ("codes", "family"),
        ("users", "uuid"),
        ("users", "given_name"),
        ("users", "family_name"),
    ] {
        let there = tx
            .prepare("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2")?
            .exists([table, column])?;
        if !there {
            tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} TEXT"))?;
        }
    }
    let without: Vec<i64> = tx
        .prepare("SELECT id FROM users WHERE uuid IS NULL")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for id in without {
        tx.execute("UPDATE users SET uuid = ?2 WHERE id = ?1", params![id, random_uuid()])?;
    }
    tx.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS users_uuid ON users(uuid);
         INSERT OR IGNORE INTO emails (email, user_id) SELECT email, id FROM users;",
    )?;
    tx.commit()
}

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

    fn init(mut conn: Connection) -> R<Self> {
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")
            .map_err(e)?;
        conn.execute_batch(SCHEMA).map_err(e)?;
        upgrade(&mut conn).map_err(e)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> R<T> {
        let conn = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        f(&conn).map_err(e)
    }

    // --- users, identities, grants

    /// The user who may sign in with this email, main or not.
    pub fn user_by_email(&self, email: &str) -> R<Option<User>> {
        self.with(|c| {
            c.query_row(
                &format!("{USER} JOIN emails e ON e.user_id = u.id WHERE e.email = ?1"),
                [email.trim().to_lowercase()],
                user,
            )
            .optional()
        })
    }

    pub fn user_by_id(&self, id: i64) -> R<Option<User>> {
        self.with(|c| c.query_row(&format!("{USER} WHERE u.id = ?1"), [id], user).optional())
    }

    pub fn user_by_identity(&self, issuer: &str, subject: &str) -> R<Option<User>> {
        self.with(|c| {
            c.query_row(
                &format!(
                    "{USER} JOIN identities i ON i.user_id = u.id
                     WHERE i.issuer = ?1 AND i.subject = ?2"
                ),
                [issuer, subject],
                user,
            )
            .optional()
        })
    }

    /// Has an account at this provider already signed in with this email?
    pub fn email_is_linked(&self, email: &str, issuer: &str) -> R<bool> {
        self.with(|c| {
            c.prepare("SELECT 1 FROM identities WHERE email = ?1 AND issuer = ?2")?
                .exists([email, issuer])
        })
    }

    pub fn add_user(&self, email: &str) -> R<User> {
        if let Some(known) = self.user_by_email(email)? {
            return Ok(known);
        }
        let email = email.trim().to_lowercase();
        self.with(|c| {
            let tx = c.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO users (email, created, uuid) VALUES (?1, ?2, ?3)",
                params![email, now(), random_uuid()],
            )?;
            tx.execute(
                "INSERT INTO emails (email, user_id) VALUES (?1, ?2)",
                params![email, tx.last_insert_rowid()],
            )?;
            tx.commit()
        })?;
        self.user_by_email(&email)?
            .ok_or_else(|| format!("{email} was not added"))
    }

    pub fn remove_user(&self, user_id: i64) -> R<bool> {
        self.with(|c| c.execute("DELETE FROM users WHERE id = ?1", [user_id]))
            .map(|n| n > 0)
    }

    /// Let a user also sign in with this email.
    pub fn add_email(&self, user: &User, email: &str) -> R<()> {
        let email = email.trim().to_lowercase();
        match self.user_by_email(&email)? {
            Some(u) if u.id == user.id => Ok(()),
            Some(u) => Err(format!("{email} already belongs to the user {}", u.email)),
            None => self.with(|c| {
                c.execute(
                    "INSERT INTO emails (email, user_id) VALUES (?1, ?2)",
                    params![email, user.id],
                )
                .map(|_| ())
            }),
        }
    }

    /// Take back an email that is not the main one, with the provider accounts
    /// linked through it, and end the user's refresh tokens.
    pub fn remove_email(&self, email: &str) -> R<User> {
        let email = email.trim().to_lowercase();
        let user = self
            .user_by_email(&email)?
            .ok_or_else(|| format!("no user has {email}"))?;
        if user.email == email {
            return Err(format!("{email} is the user's main email"));
        }
        self.with(|c| {
            let tx = c.unchecked_transaction()?;
            tx.execute("DELETE FROM identities WHERE user_id = ?1 AND email = ?2", params![user.id, email])?;
            tx.execute("DELETE FROM emails WHERE email = ?1", [&email])?;
            tx.commit()
        })?;
        self.revoke_user(user.id)?;
        Ok(user)
    }

    /// The emails services may trust as the user's: the main one first, then
    /// the others a provider account has signed in with. An added email that
    /// nobody has signed in with yet could be a typo, so it is left out.
    pub fn confirmed_emails(&self, user: &User) -> R<Vec<String>> {
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT email FROM emails e WHERE user_id = ?1 AND (email = ?2 OR EXISTS
                     (SELECT 1 FROM identities i WHERE i.user_id = e.user_id AND i.email = e.email))
                 ORDER BY email <> ?2, email",
            )?;
            stmt.query_map(params![user.id, user.email], |r| r.get(0))?.collect()
        })
    }

    /// Fill in the name a provider gives, if the user has none yet.
    pub fn name_if_unnamed(&self, user_id: i64, given: Option<&str>, family: Option<&str>) -> R<()> {
        self.with(|c| {
            c.execute(
                "UPDATE users SET given_name = ?2, family_name = ?3
                 WHERE id = ?1 AND given_name IS NULL AND family_name IS NULL",
                params![user_id, given, family],
            )
            .map(|_| ())
        })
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

    /// Every user, by main email.
    pub fn list_users(&self) -> R<Vec<UserRow>> {
        self.with(|c| {
            let list = |sql: &str, id: i64| -> rusqlite::Result<Vec<String>> {
                c.prepare_cached(sql)?.query_map([id], |r| r.get(0))?.collect()
            };
            let users: Vec<User> = c
                .prepare(&format!("{USER} ORDER BY u.email"))?
                .query_map([], user)?
                .collect::<rusqlite::Result<_>>()?;
            users
                .into_iter()
                .map(|user| {
                    Ok(UserRow {
                        emails: list("SELECT email FROM emails WHERE user_id = ?1 ORDER BY email", user.id)?,
                        grants: list("SELECT service || ':' || role FROM grants WHERE user_id = ?1 ORDER BY 1", user.id)?,
                        providers: list("SELECT DISTINCT issuer FROM identities WHERE user_id = ?1 ORDER BY 1", user.id)?,
                        user,
                    })
                })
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

#[cfg(test)]
mod tests {
    use super::*;

    /// The tables as they were before users had a UUID, with people in them.
    const BEFORE: &str = "
        CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, created INTEGER NOT NULL);
        CREATE TABLE identities (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            issuer TEXT NOT NULL, subject TEXT NOT NULL, email TEXT NOT NULL, PRIMARY KEY (issuer, subject));
        CREATE TABLE grants (user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            service TEXT NOT NULL, role TEXT NOT NULL, PRIMARY KEY (user_id, service));
        INSERT INTO users (email, created) VALUES ('a@example.com', 1), ('b@example.com', 2);
        INSERT INTO identities VALUES (1, 'idp', 's1', 'a@example.com');
        INSERT INTO grants VALUES (1, 'svc', 'admin');";

    #[test]
    fn an_older_database_keeps_its_users_and_gives_each_one_lasting_id() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(BEFORE).unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        upgrade(&mut conn).unwrap();
        // Every later start runs it again.
        let ids = |c: &Connection| -> Vec<String> {
            c.prepare("SELECT uuid FROM users ORDER BY id").unwrap()
                .query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
        };
        let first = ids(&conn);
        let store = Store::init(conn).unwrap();
        assert_eq!(store.with(|c| Ok(ids(c))).unwrap(), first);
        assert_ne!(first[0], first[1]);
        assert_eq!(first[0].len(), 36);

        let a = store.user_by_identity("idp", "s1").unwrap().unwrap();
        assert_eq!((a.uuid.as_str(), a.email.as_str()), (first[0].as_str(), "a@example.com"));
        assert_eq!(store.user_by_email("A@example.com").unwrap(), Some(a.clone()));
        assert_eq!(store.role(a.id, "svc").unwrap().as_deref(), Some("admin"));
        assert_eq!(store.confirmed_emails(&a).unwrap(), ["a@example.com"]);
    }

    #[test]
    fn an_email_belongs_to_one_user() {
        let store = Store::open_in_memory().unwrap();
        let a = store.add_user("a@example.com").unwrap();
        let b = store.add_user("b@example.com").unwrap();
        store.add_email(&a, "Second@example.com").unwrap();
        assert!(store.add_email(&b, "second@example.com").is_err());
        assert!(store.add_email(&a, "b@example.com").is_err());
        assert_eq!(store.add_user("second@example.com").unwrap(), a);
        assert!(store.remove_email("a@example.com").is_err(), "the main one stays");
        store.remove_email("second@example.com").unwrap();
        assert_eq!(store.user_by_email("second@example.com").unwrap(), None);
    }
}
