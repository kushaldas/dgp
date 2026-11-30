//! DGP directory storage, validation, and HTTP API.
//!
//! Tunnelbana owns the HTTP/TLS runtime. DGP owns its PostgreSQL schema and
//! directory operations; no protocol or example authentication code is copied.

pub mod api;
pub mod auth;
pub mod config;
pub mod domain;
pub mod entity;
pub mod error;
pub mod migration;
pub mod service;
