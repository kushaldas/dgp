//! Temporary operator authentication for the first directory milestone.
//!
//! This credential is not a user session or a service-account API token. It is
//! an explicit bootstrap boundary until named principals and roles are built.

use crate::{api::AppState, error::ApiError};
use std::future::{Ready, ready};
use subtle::ConstantTimeEq;
use tunnelbana_runtime::actix_web::{FromRequest, HttpRequest, dev::Payload, web};

/// An opaque, 256-bit bootstrap secret; intentionally does not implement Debug.
pub struct BootstrapToken(String);

impl BootstrapToken {
    /// Accept exactly 64 hexadecimal characters, optionally followed by whitespace.
    pub fn parse(value: &str) -> anyhow::Result<Self> {
        let value = value.trim();
        anyhow::ensure!(
            value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "bootstrap token must be 64 hexadecimal characters"
        );
        Ok(Self(value.to_owned()))
    }

    /// Compare a presented bearer token without content-dependent early exits.
    fn matches(&self, value: &str) -> bool {
        bool::from(self.0.as_bytes().ct_eq(value.as_bytes()))
    }
}

/// Extractor required by every directory handler, including all read operations.
pub struct Operator;

impl FromRequest for Operator {
    type Error = ApiError;
    type Future = Ready<Result<Self, Self::Error>>;

    fn from_request(request: &HttpRequest, _: &mut Payload) -> Self::Future {
        let accepted = request
            .app_data::<web::Data<AppState>>()
            .is_some_and(|state| {
                let mut headers = request.headers().get_all("authorization");
                let first = headers.next();
                // Ambiguous credentials must not be interpreted differently by peers.
                headers.next().is_none()
                    && first
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.strip_prefix("Bearer "))
                        .is_some_and(|value| state.token.matches(value))
            });
        ready(if accepted {
            Ok(Self)
        } else {
            Err(ApiError::Unauthorized)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reject weak or malformed provisioning inputs and different credentials.
    #[test]
    fn bootstrap_secret_validation() {
        assert!(BootstrapToken::parse("").is_err());
        assert!(BootstrapToken::parse(&"x".repeat(64)).is_err());
        let token = BootstrapToken::parse(&format!("{}\n", "a".repeat(64))).unwrap();
        assert!(token.matches(&"a".repeat(64)));
        assert!(!token.matches(&"b".repeat(64)));
        assert!(!token.matches("a"));
    }
}
