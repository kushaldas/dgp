//! Validated group policy and conservative composition across ancestor groups.

use crate::error::ApiError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A group's explicit restrictions. Missing settings do not weaken another group.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Session lifetime in seconds.
    pub auth_expiry: Option<u32>,
    /// Maximum write window, never longer than one hour.
    pub privilege_expiry: Option<u32>,
    /// Password character floor, in addition to the credential-specific floor.
    pub password_minimum_length: Option<u32>,
    /// Required credential strength.
    pub credential_type_minimum: Option<CredentialClass>,
    /// Approved attestation trust profile names; empty means no passkeys permitted.
    pub webauthn_attestation_ca_list: Option<BTreeSet<String>>,
    /// Maximum entries returned by a directory search.
    pub limit_search_max_results: Option<u32>,
    /// Maximum candidate entries examined by a filter.
    pub limit_search_max_filter_test: Option<u32>,
    /// Explicit opt-in to a primary credential on a scoped legacy path.
    pub allow_primary_cred_fallback: Option<bool>,
}

/// Credential strengths in increasing order; no string comparison controls policy.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum CredentialClass {
    /// Any valid credential appropriate to the requested authentication path.
    #[default]
    Any,
    /// At least two factors.
    Mfa,
    /// A user-verified WebAuthn passkey.
    Passkey,
    /// A passkey with verified and allowed attestation.
    AttestedPasskey,
}

impl Policy {
    /// Materialize platform defaults on the automatic people-policy group.
    /// Other groups contribute only explicit restrictions and cannot weaken it.
    pub fn with_account_defaults(mut self) -> Self {
        self.auth_expiry.get_or_insert(86400);
        self.privilege_expiry.get_or_insert(600);
        self.password_minimum_length.get_or_insert(10);
        self.credential_type_minimum
            .get_or_insert(CredentialClass::Any);
        self.limit_search_max_results.get_or_insert(1024);
        self.limit_search_max_filter_test.get_or_insert(2048);
        self
    }

    /// Bound all resource and time knobs before accepting a persisted policy.
    pub fn validate(&self) -> Result<(), ApiError> {
        for (value, max) in [
            (self.auth_expiry, 31_536_000),
            (self.privilege_expiry, 3600),
            (self.password_minimum_length, 128),
            (self.limit_search_max_results, 100_000),
            (self.limit_search_max_filter_test, 1_000_000),
        ] {
            if value.is_some_and(|v| v == 0 || v > max) {
                return Err(ApiError::Invalid(
                    "policy value is outside its supported range",
                ));
            }
        }
        if self
            .webauthn_attestation_ca_list
            .as_ref()
            .is_some_and(|values| {
                values.len() > 128 || values.iter().any(|v| v.is_empty() || v.len() > 128)
            })
        {
            return Err(ApiError::Invalid("invalid attestation allowlist"));
        }
        Ok(())
    }
}

/// Fully resolved policy consumed by authentication and directory queries.
#[derive(Clone, Debug, Serialize)]
pub struct EffectivePolicy {
    /// Session lifetime in seconds.
    pub auth_expiry: u32,
    /// Write privilege lifetime in seconds.
    pub privilege_expiry: u32,
    /// Password floor; authentication adds its single-factor/MFA minimum.
    pub password_minimum_length: u32,
    /// Minimum accepted credential class.
    pub credential_type_minimum: CredentialClass,
    /// Intersection of configured attestation allowlists.
    pub webauthn_attestation_ca_list: Option<BTreeSet<String>>,
    /// Result limit for searches.
    pub limit_search_max_results: u32,
    /// Candidate scan limit for searches.
    pub limit_search_max_filter_test: u32,
    /// Legacy primary-password fallback, explicit opt-in.
    pub allow_primary_cred_fallback: bool,
}

/// Compose explicitly configured restrictions; defaults apply only to unset fields.
pub fn resolve(policies: &[Policy]) -> EffectivePolicy {
    let min = |get: fn(&Policy) -> Option<u32>, default| {
        policies.iter().filter_map(get).min().unwrap_or(default)
    };
    let mut attestation: Option<BTreeSet<String>> = None;
    for next in policies
        .iter()
        .filter_map(|p| p.webauthn_attestation_ca_list.as_ref())
    {
        attestation = Some(match attestation {
            None => next.clone(),
            Some(current) => current.intersection(next).cloned().collect(),
        });
    }
    // Explicit false is a restriction; an opt-in is effective only if no group denies it.
    let fallback = policies
        .iter()
        .filter_map(|p| p.allow_primary_cred_fallback)
        .collect::<Vec<_>>();
    EffectivePolicy {
        auth_expiry: min(|p| p.auth_expiry, 86400),
        privilege_expiry: min(|p| p.privilege_expiry, 600),
        password_minimum_length: policies
            .iter()
            .filter_map(|p| p.password_minimum_length)
            .max()
            .unwrap_or(0),
        credential_type_minimum: policies
            .iter()
            .filter_map(|p| p.credential_type_minimum)
            .max()
            .unwrap_or_default(),
        webauthn_attestation_ca_list: attestation,
        limit_search_max_results: min(|p| p.limit_search_max_results, 1024),
        limit_search_max_filter_test: min(|p| p.limit_search_max_filter_test, 2048),
        allow_primary_cred_fallback: !fallback.is_empty() && fallback.iter().all(|v| *v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Restrictive components combine independently, including empty intersections.
    #[test]
    fn strictest_policy_wins() {
        let a: Policy = serde_json::from_value(serde_json::json!({"auth_expiry":86400,"privilege_expiry":600,"password_minimum_length":10,"webauthn_attestation_ca_list":["a","b"]})).unwrap();
        let b: Policy = serde_json::from_value(serde_json::json!({"auth_expiry":3600,"privilege_expiry":3600,"password_minimum_length":15,"webauthn_attestation_ca_list":["b","c"],"credential_type_minimum":"passkey"})).unwrap();
        let effective = resolve(&[a, b]);
        assert_eq!(effective.auth_expiry, 3600);
        assert_eq!(effective.privilege_expiry, 600);
        assert_eq!(effective.password_minimum_length, 15);
        assert_eq!(effective.credential_type_minimum, CredentialClass::Passkey);
        assert_eq!(
            effective.webauthn_attestation_ca_list,
            Some(BTreeSet::from(["b".into()]))
        );
    }
}
