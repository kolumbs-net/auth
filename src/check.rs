//! Check access tokens issued by an `authd` sign-in server.
//!
//! A service (an OAuth "protected resource", such as an MCP server) creates one
//! [`Verifier`] with the issuer it trusts and its own resource URL, then calls
//! [`Verifier::verify`] with the bearer token of each request. Tokens are
//! EdDSA-signed JWTs, checked offline against the issuer's published keys.
//!
//! The helpers [`resource_metadata`] and [`www_authenticate`] produce what an
//! MCP client needs to find the sign-in server (RFC 9728).

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
#[cfg(feature = "fetch")]
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::{Value, json};

/// Clock skew allowed on `exp` and `iat`, in seconds.
pub const LEEWAY: i64 = 60;

/// What a valid token says about its holder.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Claims {
    pub iss: String,
    /// The user's permanent id, a random UUID. Store what belongs to a user
    /// under this, never under an email.
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
    /// The user's main email.
    pub email: String,
    /// Every email confirmed as the user's, the main one first. Empty in
    /// tokens from an authd that did not send it.
    #[serde(default)]
    pub emails: Vec<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
    pub role: String,
    pub client_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The token is malformed, forged, expired or meant for someone else.
    Invalid(String),
    /// The issuer's keys could not be loaded.
    Keys(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(m) => write!(f, "invalid token: {m}"),
            Error::Keys(m) => write!(f, "cannot load the issuer's keys: {m}"),
        }
    }
}

impl std::error::Error for Error {}

fn invalid(m: &str) -> Error {
    Error::Invalid(m.to_string())
}

/// Public keys by key id, parsed from a JWKS document.
pub fn parse_jwks(jwks: &str) -> Result<HashMap<String, Vec<u8>>, Error> {
    let doc: Value = serde_json::from_str(jwks).map_err(|e| Error::Keys(e.to_string()))?;
    let mut keys = HashMap::new();
    for k in doc["keys"].as_array().into_iter().flatten() {
        if k["kty"] != "OKP" || k["crv"] != "Ed25519" {
            continue;
        }
        let (Some(kid), Some(x)) = (k["kid"].as_str(), k["x"].as_str()) else {
            continue;
        };
        if let Ok(bytes) = URL_SAFE_NO_PAD.decode(x) {
            keys.insert(kid.to_string(), bytes);
        }
    }
    if keys.is_empty() {
        return Err(Error::Keys("no Ed25519 keys in the JWKS".into()));
    }
    Ok(keys)
}

struct Keys {
    by_kid: HashMap<String, Vec<u8>>,
    #[cfg(feature = "fetch")]
    fetched: Option<Instant>,
}

/// Checks tokens for one resource.
pub struct Verifier {
    issuer: String,
    audience: String,
    keys: Mutex<Keys>,
    #[cfg(feature = "fetch")]
    fetch: bool,
}

impl Verifier {
    /// A verifier with fixed keys (a JWKS document).
    pub fn with_jwks(issuer: &str, audience: &str, jwks: &str) -> Result<Self, Error> {
        Ok(Self {
            issuer: issuer.trim_end_matches('/').to_string(),
            audience: normalize(audience),
            keys: Mutex::new(Keys {
                by_kid: parse_jwks(jwks)?,
                #[cfg(feature = "fetch")]
                fetched: None,
            }),
            #[cfg(feature = "fetch")]
            fetch: false,
        })
    }

    /// A verifier that loads the issuer's keys from its metadata on first use,
    /// and again (at most every five minutes) when a token names an unknown key.
    #[cfg(feature = "fetch")]
    pub fn fetching(issuer: &str, audience: &str) -> Self {
        Self {
            issuer: issuer.trim_end_matches('/').to_string(),
            audience: normalize(audience),
            keys: Mutex::new(Keys {
                by_kid: HashMap::new(),
                fetched: None,
            }),
            fetch: true,
        }
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Check a token at time `now` (Unix seconds).
    pub fn verify(&self, token: &str, now: i64) -> Result<Claims, Error> {
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid("not a JWT"));
        };
        let header: Value = decode_json(h)?;
        if header["alg"] != "EdDSA" {
            return Err(invalid("unexpected algorithm"));
        }
        let kid = header["kid"].as_str().ok_or_else(|| invalid("no key id"))?;
        let sig = URL_SAFE_NO_PAD.decode(s).map_err(|_| invalid("bad signature encoding"))?;
        let key = self.key(kid)?;
        UnparsedPublicKey::new(&ED25519, &key)
            .verify(format!("{h}.{p}").as_bytes(), &sig)
            .map_err(|_| invalid("bad signature"))?;

        let c: Claims = decode_json(p)?;
        if c.iss != self.issuer {
            return Err(invalid("issued by someone else"));
        }
        if normalize(&c.aud) != self.audience {
            return Err(invalid("meant for another resource"));
        }
        if c.exp + LEEWAY <= now {
            return Err(invalid("expired"));
        }
        if c.iat - LEEWAY > now {
            return Err(invalid("issued in the future"));
        }
        Ok(c)
    }

    fn key(&self, kid: &str) -> Result<Vec<u8>, Error> {
        let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = keys.by_kid.get(kid) {
            return Ok(k.clone());
        }
        #[cfg(feature = "fetch")]
        if self.fetch {
            let recent = keys
                .fetched
                .is_some_and(|t| t.elapsed() < Duration::from_secs(300));
            if !recent {
                keys.fetched = Some(Instant::now());
                keys.by_kid = fetch_jwks(&self.issuer)?;
                if let Some(k) = keys.by_kid.get(kid) {
                    return Ok(k.clone());
                }
            }
        }
        Err(invalid("unknown key"))
    }
}

fn decode_json<T: serde::de::DeserializeOwned>(part: &str) -> Result<T, Error> {
    let bytes = URL_SAFE_NO_PAD.decode(part).map_err(|_| invalid("bad encoding"))?;
    serde_json::from_slice(&bytes).map_err(|_| invalid("bad claims"))
}

fn normalize(url: &str) -> String {
    url.trim_end_matches('/').to_string()
}

/// The token from an `Authorization: Bearer <token>` header value.
pub fn bearer(header: &str) -> Option<&str> {
    let (scheme, token) = header.trim().split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|t| !t.is_empty())
}

/// Protected-resource metadata (RFC 9728) for `resource`, served at
/// [`resource_metadata_url`].
pub fn resource_metadata(resource: &str, issuer: &str, name: &str) -> String {
    json!({
        "resource": resource,
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
        "resource_name": name,
    })
    .to_string()
}

/// Where a client looks for the metadata of `resource`: the well-known path
/// inserted between host and path (RFC 9728 section 3.1).
pub fn resource_metadata_url(resource: &str) -> String {
    let (scheme, rest) = resource.split_once("://").unwrap_or(("https", resource));
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
        None => (rest, ""),
    };
    format!("{scheme}://{host}/.well-known/oauth-protected-resource{path}")
}

/// The `WWW-Authenticate` value for a 401 answer, pointing at the metadata.
/// `metadata_url` is usually [`resource_metadata_url`] of the resource; a
/// service behind a path-prefixing proxy may serve it under its own prefix.
pub fn www_authenticate(metadata_url: &str, error: Option<&str>) -> String {
    let mut v = format!("Bearer resource_metadata=\"{metadata_url}\"");
    if let Some(e) = error {
        v.push_str(&format!(", error=\"{e}\""));
    }
    v
}

#[cfg(feature = "fetch")]
#[allow(deprecated)]
fn fetch_jwks(issuer: &str) -> Result<HashMap<String, Vec<u8>>, Error> {
    use std::sync::Arc;
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .tls_config(tls)
        .build()
        .into();
    let get = |url: &str| -> Result<String, Error> {
        agent
            .get(url)
            .call()
            .and_then(|mut r| r.body_mut().read_to_string())
            .map_err(|e| Error::Keys(format!("{url}: {e}")))
    };
    let meta: Value = serde_json::from_str(&get(&format!(
        "{issuer}/.well-known/oauth-authorization-server"
    ))?)
    .map_err(|e| Error::Keys(e.to_string()))?;
    let uri = meta["jwks_uri"]
        .as_str()
        .ok_or_else(|| Error::Keys("issuer metadata has no jwks_uri".into()))?;
    parse_jwks(&get(uri)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_url_inserts_the_well_known_path() {
        assert_eq!(
            resource_metadata_url("https://example.org/api/svc/mcp"),
            "https://example.org/.well-known/oauth-protected-resource/api/svc/mcp"
        );
        assert_eq!(
            resource_metadata_url("http://localhost:9500/"),
            "http://localhost:9500/.well-known/oauth-protected-resource"
        );
    }

    #[test]
    fn bearer_header() {
        assert_eq!(bearer("Bearer abc"), Some("abc"));
        assert_eq!(bearer("bearer  abc "), Some("abc"));
        assert_eq!(bearer("Basic abc"), None);
        assert_eq!(bearer("Bearer "), None);
    }

    #[test]
    fn rejects_garbage() {
        let jwks = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#;
        let v = Verifier::with_jwks("https://auth.example", "https://svc.example/mcp", jwks).unwrap();
        assert!(v.verify("nope", 0).is_err());
        assert!(v.verify("a.b.c", 0).is_err());
        assert!(v.verify("a.b.c.d", 0).is_err());
    }
}
