//! Bounded verification of portable legacy hashes, exclusively for migration.
//!
//! This module never generates legacy hashes. Parse all costs and lengths before
//! invoking a KDF, and never include imported material in diagnostics or Debug.

use crate::error::ApiError;
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::{digest, pbkdf2};
use std::num::NonZeroU32;
use subtle::ConstantTimeEq;

const INVALID: ApiError =
    ApiError::Invalid("unsupported, malformed or excessive legacy password hash");

/// Validated input whose allocation and work limits are independent of its source.
pub(super) enum Parsed {
    Argon2 {
        memory: u32,
        rounds: u32,
        lanes: u32,
        version: argon2::Version,
        salt: Vec<u8>,
        expected: Vec<u8>,
    },
    Pbkdf2 {
        algorithm: pbkdf2::Algorithm,
        rounds: NonZeroU32,
        salt: Vec<u8>,
        expected: Vec<u8>,
    },
    Sha {
        algorithm: &'static digest::Algorithm,
        salt: Vec<u8>,
        expected: Vec<u8>,
    },
    Nt(Vec<u8>),
    Md5Crypt {
        salt: String,
        encoded: String,
    },
    ShaCrypt(String),
}

/// Decode LDAP, PHC, passlib and URL-safe IPA base64 without unbounded input.
fn base64(value: &str) -> Result<Vec<u8>, ApiError> {
    if value.len() > 256 || value.chars().any(char::is_whitespace) {
        return Err(INVALID);
    }
    let mut value = value.replace(['.', '-'], "+").replace('_', "/");
    while !value.len().is_multiple_of(4) {
        value.push('=');
    }
    STANDARD.decode(value).map_err(|_| INVALID)
}

/// Accept decimal work factors only; signs, whitespace and overflows are invalid.
fn number(value: &str) -> Result<u32, ApiError> {
    if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
        return Err(INVALID);
    }
    value.parse().map_err(|_| INVALID)
}

/// Validate decoded PBKDF2 lengths and total PRF work, including multi-block keys.
fn pbkdf2_hash(kind: &str, values: &[&str], raw_salt: bool) -> Result<Parsed, ApiError> {
    if values.len() != 3 {
        return Err(INVALID);
    }
    let (algorithm, block) = match kind {
        "SHA1" => (pbkdf2::PBKDF2_HMAC_SHA1, 20),
        "SHA256" => (pbkdf2::PBKDF2_HMAC_SHA256, 32),
        "SHA512" => (pbkdf2::PBKDF2_HMAC_SHA512, 64),
        _ => return Err(INVALID),
    };
    let rounds = NonZeroU32::new(number(values[0])?).ok_or(INVALID)?;
    let salt = if raw_salt {
        values[1].as_bytes().to_vec()
    } else {
        base64(values[1])?
    };
    let expected = base64(values[2])?;
    if !(1..=64).contains(&salt.len())
        || !(16..=64).contains(&expected.len())
        || u64::from(rounds.get()) * expected.len().div_ceil(block) as u64 > 2_000_000
    {
        return Err(INVALID);
    }
    Ok(Parsed::Pbkdf2 {
        algorithm,
        rounds,
        salt,
        expected,
    })
}

/// Validate modular crypt before a library is permitted to interpret its rounds.
fn crypt(value: &str) -> Result<Parsed, ApiError> {
    let parts: Vec<_> = value.split('$').collect();
    if parts.len() < 4 || !parts[0].is_empty() {
        return Err(INVALID);
    }
    let (salt, expected, length) = match parts[1] {
        "1" if parts.len() == 4 && parts[2].len() <= 8 => (parts[2], parts[3], 22),
        "5" | "6" => {
            let (salt, expected) = match parts.as_slice() {
                [_, _, salt, expected] => (*salt, *expected),
                [_, _, rounds, salt, expected] => {
                    let rounds = number(rounds.strip_prefix("rounds=").ok_or(INVALID)?)?;
                    if !(1_000..=200_000).contains(&rounds) {
                        return Err(INVALID);
                    }
                    (*salt, *expected)
                }
                _ => return Err(INVALID),
            };
            if salt.len() > 16 {
                return Err(INVALID);
            }
            (salt, expected, if parts[1] == "5" { 43 } else { 86 })
        }
        _ => return Err(INVALID),
    };
    if expected.len() != length
        || !salt
            .bytes()
            .chain(expected.bytes())
            .all(|c| c.is_ascii_alphanumeric() || b"./".contains(&c))
    {
        return Err(INVALID);
    }
    Ok(if parts[1] == "1" {
        Parsed::Md5Crypt {
            salt: salt.into(),
            encoded: value.into(),
        }
    } else {
        Parsed::ShaCrypt(value.into())
    })
}

/// Parse supported import syntax without executing the potentially expensive KDF.
pub(super) fn parse(value: &str) -> Result<Parsed, ApiError> {
    if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
        return Err(INVALID);
    }
    if value.starts_with("$argon2id$") {
        let fields: Vec<_> = value.split('$').collect();
        if fields.len() != 6 {
            return Err(INVALID);
        }
        let version = match fields[2] {
            "v=16" => argon2::Version::V0x10,
            "v=19" => argon2::Version::V0x13,
            _ => return Err(INVALID),
        };
        let mut memory = None;
        let mut rounds = None;
        let mut lanes = None;
        for parameter in fields[3].split(',') {
            let (key, value) = parameter.split_once('=').ok_or(INVALID)?;
            let target = match key {
                "m" => &mut memory,
                "t" => &mut rounds,
                "p" => &mut lanes,
                _ => return Err(INVALID),
            };
            if target.replace(number(value)?).is_some() {
                return Err(INVALID);
            }
        }
        let (memory, rounds, lanes) = (
            memory.ok_or(INVALID)?,
            rounds.ok_or(INVALID)?,
            lanes.ok_or(INVALID)?,
        );
        let salt = base64(fields[4])?;
        let expected = base64(fields[5])?;
        if !(1..=16).contains(&lanes)
            || memory < 8 * lanes
            || memory > 131_072
            || !(1..=8).contains(&rounds)
            || u64::from(memory) * u64::from(rounds) > 524_288
            || !(8..=64).contains(&salt.len())
            || !(16..=64).contains(&expected.len())
        {
            return Err(INVALID);
        }
        return Ok(Parsed::Argon2 {
            memory,
            rounds,
            lanes,
            version,
            salt,
            expected,
        });
    }
    if let Some(value) = value.strip_prefix("pbkdf2_sha256$") {
        return pbkdf2_hash("SHA256", &value.split('$').collect::<Vec<_>>(), true);
    }
    for (prefix, algorithm) in [
        ("$pbkdf2$", "SHA1"),
        ("$pbkdf2-sha256$", "SHA256"),
        ("$pbkdf2-sha512$", "SHA512"),
    ] {
        if let Some(value) = value.strip_prefix(prefix) {
            return pbkdf2_hash(algorithm, &value.split('$').collect::<Vec<_>>(), false);
        }
    }
    if let Some(value) = value.strip_prefix("ipaNTHash: ") {
        let hash = base64(value)?;
        return if hash.len() == 16 {
            Ok(Parsed::Nt(hash))
        } else {
            Err(INVALID)
        };
    }
    if let Some(value) = value.strip_prefix("sambaNTPassword: ") {
        if value.len() != 32 || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(INVALID);
        }
        let hash = (0..32)
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| INVALID))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Parsed::Nt(hash));
    }
    if value.starts_with('$') {
        return crypt(value);
    }
    let (kind, encoded) = value
        .strip_prefix('{')
        .and_then(|v| v.split_once('}'))
        .ok_or(INVALID)?;
    match kind.to_ascii_uppercase().as_str() {
        "ARGON2" if encoded.starts_with("$argon2id$") => parse(encoded),
        "CRYPT" => crypt(encoded),
        "PBKDF2" | "PBKDF2-SHA1" => {
            pbkdf2_hash("SHA1", &encoded.split('$').collect::<Vec<_>>(), false)
        }
        "PBKDF2-SHA256" => pbkdf2_hash("SHA256", &encoded.split('$').collect::<Vec<_>>(), false),
        "PBKDF2-SHA512" => pbkdf2_hash("SHA512", &encoded.split('$').collect::<Vec<_>>(), false),
        kind @ ("SHA" | "SSHA" | "SHA256" | "SSHA256" | "SHA512" | "SSHA512") => {
            let (algorithm, length) = if kind.ends_with("256") {
                (&digest::SHA256, 32)
            } else if kind.ends_with("512") {
                (&digest::SHA512, 64)
            } else {
                (&digest::SHA1_FOR_LEGACY_USE_ONLY, 20)
            };
            let bytes = base64(encoded)?;
            let salted = kind.starts_with("SSHA");
            if (salted && !(length + 1..=length + 64).contains(&bytes.len()))
                || (!salted && bytes.len() != length)
            {
                return Err(INVALID);
            }
            Ok(Parsed::Sha {
                algorithm,
                expected: bytes[..length].into(),
                salt: bytes[length..].into(),
            })
        }
        _ => Err(INVALID),
    }
}

impl Parsed {
    /// Execute only previously bounded work and compare digest material in constant time.
    pub(super) fn verify(self, password: &str) -> Result<bool, ApiError> {
        match self {
            Self::Argon2 {
                memory,
                rounds,
                lanes,
                version,
                salt,
                expected,
            } => {
                let params = argon2::Params::new(memory, rounds, lanes, Some(expected.len()))
                    .map_err(|_| INVALID)?;
                let mut actual = vec![0; expected.len()];
                argon2::Argon2::new(argon2::Algorithm::Argon2id, version, params)
                    .hash_password_into(password.as_bytes(), &salt, &mut actual)
                    .map_err(|_| INVALID)?;
                Ok(bool::from(actual.ct_eq(&expected)))
            }
            Self::Pbkdf2 {
                algorithm,
                rounds,
                salt,
                expected,
            } => {
                let mut actual = vec![0; expected.len()];
                pbkdf2::derive(algorithm, rounds, &salt, password.as_bytes(), &mut actual);
                Ok(bool::from(actual.ct_eq(&expected)))
            }
            Self::Sha {
                algorithm,
                salt,
                expected,
            } => {
                let mut context = digest::Context::new(algorithm);
                context.update(password.as_bytes());
                context.update(&salt);
                Ok(bool::from(context.finish().as_ref().ct_eq(&expected)))
            }
            Self::Nt(expected) => {
                use md4::{Digest, Md4};
                let bytes: Vec<_> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
                Ok(bool::from(Md4::digest(bytes).as_slice().ct_eq(&expected)))
            }
            Self::Md5Crypt { salt, encoded } => Ok(bool::from(
                md5crypt::md5crypt(password.as_bytes(), salt.as_bytes()).ct_eq(encoded.as_bytes()),
            )),
            Self::ShaCrypt(encoded) => {
                use sha_crypt::PasswordVerifier;
                let algorithm = if encoded.starts_with("$5$") {
                    sha_crypt::ShaCrypt::SHA256
                } else {
                    sha_crypt::ShaCrypt::SHA512
                };
                Ok(algorithm
                    .verify_password(password.as_bytes(), encoded.as_str())
                    .is_ok())
            }
        }
    }
}
