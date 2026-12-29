//! Outside identity providers (OpenID Connect, authorization-code flow).
//! authd sends the browser to the provider, gets a code back on its callback,
//! swaps it for an ID token and checks the claims.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;

use crate::util::with_query;

/// A signed-in identity as the provider vouches for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
    pub email: String,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
}

pub trait Provider: Send + Sync {
    /// Short name used in URLs (`/login/<name>`, `/callback/<name>`).
    fn name(&self) -> &str;
    /// Button label on the sign-in page.
    fn label(&self) -> &str;
    /// Where to send the browser.
    fn authorize_url(&self, redirect_uri: &str, state: &str, nonce: &str) -> String;
    /// Swap the callback's code for a checked identity.
    fn exchange(&self, code: &str, redirect_uri: &str, nonce: &str) -> Result<Identity, String>;
}

/// An OpenID Connect provider with a confidential client.
pub struct Oidc {
    name: &'static str,
    label: &'static str,
    issuers: &'static [&'static str],
    authorization_endpoint: &'static str,
    token_endpoint: &'static str,
    client_id: String,
    client_secret: String,
}

impl Oidc {
    pub fn google(client_id: String, client_secret: String) -> Self {
        Self {
            name: "google",
            label: "Sign in with Google",
            issuers: &["https://accounts.google.com", "accounts.google.com"],
            authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
            token_endpoint: "https://oauth2.googleapis.com/token",
            client_id,
            client_secret,
        }
    }

    /// Check an ID token's claims. Its signature is not checked: the token
    /// comes straight from the provider's token endpoint over TLS, which OpenID
    /// Connect Core 3.1.3.7 accepts in its place.
    pub fn check_id_token(&self, jwt: &str, nonce: &str, now: i64) -> Result<Identity, String> {
        #[derive(Deserialize)]
        struct Claims {
            iss: String,
            aud: Value,
            exp: i64,
            sub: String,
            nonce: Option<String>,
            email: Option<String>,
            #[serde(default)]
            email_verified: Value,
            given_name: Option<String>,
            family_name: Option<String>,
        }
        let payload = jwt.split('.').nth(1).ok_or("malformed ID token")?;
        let bytes = URL_SAFE_NO_PAD
            .decode(payload.trim_end_matches('='))
            .map_err(|_| "malformed ID token")?;
        let c: Claims = serde_json::from_slice(&bytes).map_err(|_| "malformed ID token")?;

        if !self.issuers.contains(&c.iss.as_str()) {
            return Err("ID token is from another issuer".into());
        }
        let audience_ok = match &c.aud {
            Value::String(a) => *a == self.client_id,
            Value::Array(list) => list.iter().any(|a| a.as_str() == Some(&self.client_id)),
            _ => false,
        };
        if !audience_ok {
            return Err("ID token is for another client".into());
        }
        if c.exp <= now {
            return Err("ID token has expired".into());
        }
        if c.nonce.as_deref() != Some(nonce) {
            return Err("ID token is for another sign-in".into());
        }
        let verified = matches!(&c.email_verified, Value::Bool(true))
            || matches!(&c.email_verified, Value::String(s) if s == "true");
        let email = c
            .email
            .filter(|_| verified)
            .ok_or("the account has no verified email")?;
        Ok(Identity {
            issuer: self.issuers[0].to_string(),
            subject: c.sub,
            email: email.to_lowercase(),
            given_name: c.given_name,
            family_name: c.family_name,
        })
    }
}

impl Provider for Oidc {
    fn name(&self) -> &str {
        self.name
    }

    fn label(&self) -> &str {
        self.label
    }

    fn authorize_url(&self, redirect_uri: &str, state: &str, nonce: &str) -> String {
        with_query(
            self.authorization_endpoint,
            &[
                ("client_id", &self.client_id),
                ("redirect_uri", redirect_uri),
                ("response_type", "code"),
                ("scope", "openid email profile"),
                ("state", state),
                ("nonce", nonce),
                ("prompt", "select_account"),
            ],
        )
    }

    fn exchange(&self, code: &str, redirect_uri: &str, nonce: &str) -> Result<Identity, String> {
        #[derive(Deserialize)]
        struct Resp {
            id_token: Option<String>,
            error: Option<String>,
            error_description: Option<String>,
        }
        let mut resp = http()
            .post(self.token_endpoint)
            .send_form([
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("grant_type", "authorization_code"),
            ])
            .map_err(|e| format!("{}: {e}", self.name))?;
        let r: Resp = resp
            .body_mut()
            .read_json()
            .map_err(|e| format!("{}: unexpected token response: {e}", self.name))?;
        if let Some(err) = r.error {
            return Err(format!(
                "{}: {err}: {}",
                self.name,
                r.error_description.unwrap_or_default()
            ));
        }
        let token = r.id_token.ok_or_else(|| format!("{}: no ID token", self.name))?;
        self.check_id_token(&token, nonce, crate::util::now())
    }
}

// ring rather than rustls' default aws-lc-rs, which is slow and heavy to build
// on a Raspberry Pi.
#[allow(deprecated)]
fn http() -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .tls_config(tls)
        .build()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn jwt(claims: Value) -> String {
        format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    fn google() -> Oidc {
        Oidc::google("client-1".into(), "secret".into())
    }

    fn claims() -> Value {
        json!({
            "iss": "https://accounts.google.com",
            "aud": "client-1",
            "exp": 2000,
            "sub": "1234567890",
            "nonce": "n1",
            "email": "Someone@Example.com",
            "email_verified": true,
            "given_name": "Some",
            "family_name": "One"
        })
    }

    #[test]
    fn accepts_a_valid_id_token() {
        let id = google().check_id_token(&jwt(claims()), "n1", 1000).unwrap();
        assert_eq!(
            id,
            Identity {
                issuer: "https://accounts.google.com".into(),
                subject: "1234567890".into(),
                email: "someone@example.com".into(),
                given_name: Some("Some".into()),
                family_name: Some("One".into()),
            }
        );
    }

    #[test]
    fn accepts_the_short_issuer_and_an_audience_list() {
        let mut c = claims();
        c["iss"] = "accounts.google.com".into();
        c["aud"] = json!(["other", "client-1"]);
        let id = google().check_id_token(&jwt(c), "n1", 1000).unwrap();
        assert_eq!(id.issuer, "https://accounts.google.com");
    }

    #[test]
    fn an_account_without_a_name_is_fine() {
        let mut c = claims();
        c.as_object_mut().unwrap().remove("family_name");
        let id = google().check_id_token(&jwt(c), "n1", 1000).unwrap();
        assert_eq!((id.given_name.as_deref(), id.family_name), (Some("Some"), None));
    }

    #[test]
    fn rejects_bad_id_tokens() {
        let p = google();
        for (field, value) in [
            ("iss", Value::from("https://evil.example")),
            ("aud", Value::from("client-2")),
            ("exp", Value::from(999)),
            ("nonce", Value::from("other")),
            ("email_verified", Value::from(false)),
        ] {
            let mut c = claims();
            c[field] = value;
            assert!(p.check_id_token(&jwt(c), "n1", 1000).is_err(), "{field}");
        }
        assert!(p.check_id_token("not-a-jwt", "n1", 1000).is_err());
    }
}
