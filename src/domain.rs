//! Input validation and time-dependent account lifecycle rules.

use crate::error::ApiError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Full editable person representation; absent optional fields are cleared on PUT.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonInput {
    /// Case-insensitive login name, normalized to lowercase ASCII.
    pub name: String,
    /// Human-readable name, never used as an identity key.
    pub display_name: String,
    /// Restricted personal data, visible only on the protected API.
    pub legal_name: Option<String>,
    /// Ordered mail addresses: primary first, then aliases.
    #[serde(default)]
    pub mail: Vec<String>,
    /// Inclusive start of the authentication window.
    pub valid_from: Option<DateTime<Utc>>,
    /// Exclusive end of the authentication window; expiry takes precedence.
    pub expires_at: Option<DateTime<Utc>>,
}

impl PersonInput {
    /// Normalize names and reject malformed, excessive, or reserved input.
    pub fn validate(self) -> Result<Self, ApiError> {
        self.validate_for(None)
    }

    /// Permit a reserved built-in name only for an existing, matching stable UUID.
    /// Creating people, groups and services must continue to call `validate`.
    pub(crate) fn validate_for(mut self, existing: Option<uuid::Uuid>) -> Result<Self, ApiError> {
        self.name.make_ascii_lowercase();
        let builtin = existing.and_then(builtin_person_name);
        if builtin.is_some_and(|name| name != self.name) {
            return Err(ApiError::Forbidden);
        }
        if !(1..=64).contains(&self.name.len())
            || !self.name.starts_with(|c: char| c.is_ascii_lowercase())
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
        {
            return Err(ApiError::Invalid(
                "name must start with a letter and contain 1-64 ASCII letters, digits, dots, underscores or hyphens",
            ));
        }
        if builtin.is_none()
            && (["admin", "idm_admin", "anonymous", "root", "token"].contains(&self.name.as_str())
                || self.name.starts_with("idm_"))
        {
            return Err(ApiError::Invalid("name is reserved"));
        }
        validate_text(&self.display_name)?;
        if let Some(name) = &self.legal_name {
            validate_text(name)?;
        }
        if self.mail.len() > 16 {
            return Err(ApiError::Invalid("at most 16 mail addresses are allowed"));
        }
        let mut seen = std::collections::HashSet::new();
        for mail in &self.mail {
            // Intentionally accept a bounded ASCII addr-spec subset. Do not silently
            // rewrite local parts: their case handling belongs to the mail system.
            let Some((local, domain)) = mail.split_once('@') else {
                return Err(ApiError::Invalid("mail must be an ASCII email address"));
            };
            let local_ok = !local.is_empty()
                && local.len() <= 64
                && !local.starts_with('.')
                && !local.ends_with('.')
                && !local.contains("..")
                && local
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&b));
            let domain_ok = !domain.is_empty()
                && domain.len() <= 253
                && domain.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if mail.len() > 254
                || !local_ok
                || !domain_ok
                || !seen.insert(mail.to_ascii_lowercase())
            {
                return Err(ApiError::Invalid(
                    "mail addresses must be valid, distinct ASCII addresses",
                ));
            }
        }
        Ok(self)
    }
}

/// Resolve an emergency account from its fixed identity, never from a caller's name.
pub fn builtin_person_name(id: uuid::Uuid) -> Option<&'static str> {
    match id.as_u128() {
        0x42e2a4e5bff77c3ccf31a7020c481105 => Some("admin"),
        0x417eba521fbc823c81ca4d90980afd54 => Some("idm_admin"),
        _ => None,
    }
}

/// Validate displayable names without stripping user-significant whitespace.
fn validate_text(value: &str) -> Result<(), ApiError> {
    if value.trim().is_empty() || value.chars().count() > 256 || value.chars().any(char::is_control)
    {
        return Err(ApiError::Invalid(
            "display and legal names must contain 1-256 printable characters",
        ));
    }
    Ok(())
}

/// Current lifecycle state; authentication must consult this on every path.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountStatus {
    /// The validity window includes the current instant.
    Active,
    /// The start date is in the future.
    Pending,
    /// The end date has been reached.
    Expired,
    /// The entry is in the recycle bin.
    Recycled,
}

/// Apply deletion and expiry before start-date checks, with explicit boundaries.
pub fn account_status(
    valid_from: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    deleted_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> AccountStatus {
    if deleted_at.is_some() {
        AccountStatus::Recycled
    } else if expires_at.is_some_and(|end| now >= end) {
        AccountStatus::Expired
    } else if valid_from.is_some_and(|start| now < start) {
        AccountStatus::Pending
    } else {
        AccountStatus::Active
    }
}

/// Overlay only explicitly supplied editable fields, preserving omitted private data.
///
/// Callers construct the allowlist from internal metadata and bind both this read
/// and the final mutation to the same optimistic revision. This is a flat partial
/// object, not JSON Patch or a recursive merge of arbitrary directory attributes.
pub fn overlay_metadata(
    mut current: serde_json::Value,
    patch: serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    let changes = patch
        .as_object()
        .filter(|values| !values.is_empty())
        .ok_or(ApiError::Invalid(
            "provide a nonempty object of editable fields",
        ))?;
    let fields = current.as_object_mut().ok_or(ApiError::Unavailable)?;
    if changes.keys().any(|key| !fields.contains_key(key)) {
        return Err(ApiError::Invalid("unknown or protected metadata field"));
    }
    for (key, value) in changes {
        fields.insert(key.clone(), value.clone());
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    /// Expiry wins even for inverted windows and the exact boundary is expired.
    #[test]
    fn validity_boundaries() {
        let now = Utc::now();
        assert_eq!(
            account_status(Some(now), None, None, now),
            AccountStatus::Active
        );
        assert_eq!(
            account_status(Some(now + Duration::seconds(1)), None, None, now),
            AccountStatus::Pending
        );
        assert_eq!(
            account_status(Some(now + Duration::seconds(1)), Some(now), None, now),
            AccountStatus::Expired
        );
        assert_eq!(
            account_status(None, None, Some(now), now),
            AccountStatus::Recycled
        );
    }

    /// Reject reserved and ambiguous names before database writes.
    #[test]
    fn input_validation() {
        for name in [
            "root",
            "IDM_admin",
            "anonymous",
            "a/b",
            "1user",
            " user",
            "",
            "u\n",
        ] {
            let input: PersonInput =
                serde_json::from_value(serde_json::json!({"name": name, "display_name": "Test"}))
                    .unwrap();
            assert!(input.validate().is_err(), "{name:?}");
        }
        let input: PersonInput = serde_json::from_value(serde_json::json!({"name": "Demo_User", "display_name": "Demo", "mail": ["demo@example.com"]})).unwrap();
        assert_eq!(input.validate().unwrap().name, "demo_user");
    }
}
