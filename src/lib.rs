//! A small OAuth 2.1 sign-in server for MCP connectors, and the token check
//! its services use.
//!
//! - [`check`]: for services (OAuth "protected resources", such as an MCP
//!   server): verify an access token and point clients at the sign-in server.
//!   Needs only default features off and, to load keys over HTTPS, `fetch`.
//! - The other modules make up the `authd` server (feature `server`, on by
//!   default): sign-in through an outside identity provider, users and roles
//!   per service, client registration and the token endpoint.

pub mod check;

#[cfg(feature = "server")]
pub mod app;
#[cfg(feature = "server")]
pub mod http;
#[cfg(feature = "server")]
pub mod keys;
#[cfg(feature = "server")]
pub mod provider;
#[cfg(feature = "server")]
pub mod store;
#[cfg(feature = "server")]
pub mod util;
