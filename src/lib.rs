//! DGP directory storage, validation, and HTTP API.
//!
//! Tunnelbana owns the HTTP/TLS runtime. DGP owns its PostgreSQL schema and
//! directory operations; no protocol or example authentication code is copied.

pub mod api;
pub mod auth;
pub(crate) mod auth_rate;
pub mod config;
pub mod domain;
pub mod entity;
pub mod error;
pub mod groups;
pub mod migration;
pub mod policy;
pub mod service;

pub mod branding;
pub mod credentials;
pub mod login;
pub mod maintenance;
/// Shared, expiring replay markers backed by Valkey.
pub mod replay;
pub mod schema;
pub mod security;
pub mod services;
pub mod sql;
pub mod system;

pub mod unix;

pub mod mail;
pub mod oidc;

pub mod applications;
pub mod ldap;

pub mod radius;

pub mod certificates;

pub mod sync;

pub mod declarative;

pub mod observability;

pub mod identify;

pub mod attestation;

/// Verified, bounded HTTPS for relying-party integrations.
pub mod outbound;

/// Explicit inbound OpenID provider trust and subject-bound credentials.
pub mod federation;

/// Typed auxiliary fields and live attribute-scoped access profiles.
pub mod extensions;
