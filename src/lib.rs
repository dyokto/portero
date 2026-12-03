//! portero: a policy enforcement point that lets a proxy ask an OpenID
//! AuthZEN 1.0 policy decision point, with a decision cache.
//!
//! A request reaches portero from Envoy's ext_authz filter
//! ([`extauthz`]) or from a forward-auth hop in Traefik, nginx or Caddy
//! ([`forward`]). portero verifies the caller's bearer JWT ([`jwt`],
//! [`jwks`]), maps the HTTP request to an AuthZEN access evaluation request
//! ([`mapping`]), answers from its cache ([`cache`]) or asks the PDP
//! ([`pdp`]), and returns allow or deny ([`enforcer`]).
//!
//! Everything that cannot be parsed, verified or resolved is a deny.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod bounded;
pub mod cache;
pub mod config;
pub mod enforcer;
pub mod extauthz;
pub mod forward;
pub mod jwks;
pub mod jwt;
pub mod mapping;
pub mod path;
pub mod pdp;
pub mod route;
pub mod server;
pub mod telemetry;
