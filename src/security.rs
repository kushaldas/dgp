//! Cryptographic primitives shared by credentials, challenges and opaque tokens.
//!
//! Random values use the operating system CSPRNG. Database lookups store only a
//! SHA-256 digest of bearer secrets. Recoverable credential material is encrypted
//! under a domain-separated key from the mounted instance secret.

mod legacy;

use crate::error::ApiError;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead, digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Serialize, de::DeserializeOwned};

/// Separate encryption and token-signing keys; never serialized or logged.
pub struct Secrets {
    encryption: aead::LessSafeKey,
    signing: hmac::Key,
    names: hmac::Key,
    pairwise: hmac::Key,
}

impl Secrets {
    /// Derive independent keys from the provisioned, high-entropy instance key.
    pub fn new(secret: &[u8]) -> anyhow::Result<Self> {
        anyhow::ensure!(secret.len() >= 32, "instance key is too short");
        let derive = |purpose: &[u8]| {
            let root = hmac::Key::new(hmac::HMAC_SHA256, secret);
            hmac::sign(&root, purpose).as_ref().to_vec()
        };
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &derive(b"dgp:credentials:v1"))
            .map_err(|_| anyhow::anyhow!("cannot initialize credential encryption"))?;
        Ok(Self {
            encryption: aead::LessSafeKey::new(key),
            signing: hmac::Key::new(hmac::HMAC_SHA256, &derive(b"dgp:sessions:v1")),
            names: hmac::Key::new(hmac::HMAC_SHA256, &derive(b"dgp:name-memorial:v1")),
            pairwise: hmac::Key::new(hmac::HMAC_SHA256, &derive(b"dgp:oidc-pairwise:v1")),
        })
    }

    /// Keyed name digest prevents offline dictionary recovery of memorial records.
    pub fn name_hash(&self, name: &str) -> String {
        URL_SAFE_NO_PAD.encode(hmac::sign(&self.names, name.as_bytes()).as_ref())
    }

    /// Derive an opaque subject bound to one OP issuer, RP sector, and person.
    ///
    /// Length-prefixing prevents different component boundaries from producing
    /// the same HMAC input. The domain-specific key keeps these identifiers
    /// independent from memorial names, sessions, and encrypted credentials.
    pub fn pairwise_subject(&self, issuer: &str, sector: &str, person: &str) -> String {
        let mut input = Vec::new();
        for value in [issuer, sector, person] {
            input.extend_from_slice(&(value.len() as u64).to_be_bytes());
            input.extend_from_slice(value.as_bytes());
        }
        URL_SAFE_NO_PAD.encode(hmac::sign(&self.pairwise, &input).as_ref())
    }

    /// Encrypt JSON with a new nonce and an explicit purpose binding.
    pub fn seal<T: Serialize>(&self, purpose: &str, value: &T) -> Result<String, ApiError> {
        let nonce = random::<12>()?;
        let mut bytes = serde_json::to_vec(value).map_err(|_| ApiError::Unavailable)?;
        self.encryption
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(purpose),
                &mut bytes,
            )
            .map_err(|_| ApiError::Unavailable)?;
        Ok(URL_SAFE_NO_PAD.encode([nonce.as_slice(), &bytes].concat()))
    }

    /// Authenticate purpose and ciphertext before deserializing secret material.
    pub fn open<T: DeserializeOwned>(&self, purpose: &str, value: &str) -> Result<T, ApiError> {
        let mut bytes = URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| ApiError::Unavailable)?;
        if bytes.len() < 28 {
            return Err(ApiError::Unavailable);
        }
        let nonce: [u8; 12] = bytes[..12].try_into().map_err(|_| ApiError::Unavailable)?;
        let plaintext = self
            .encryption
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(purpose),
                &mut bytes[12..],
            )
            .map_err(|_| ApiError::Unavailable)?;
        serde_json::from_slice(plaintext).map_err(|_| ApiError::Unavailable)
    }

    /// Sign a random identifier. The database supplies revocation and expiry.
    pub fn session_token(&self) -> Result<String, ApiError> {
        let random = token()?;
        let tag = hmac::sign(&self.signing, random.as_bytes());
        Ok(format!("{random}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref())))
    }

    /// Reject altered session tokens before looking up their opaque digest.
    pub fn verify_session(&self, token: &str) -> bool {
        let Some((random, signature)) = token.split_once('.') else {
            return false;
        };
        let Ok(signature) = URL_SAFE_NO_PAD.decode(signature) else {
            return false;
        };
        random.len() == 43 && hmac::verify(&self.signing, random.as_bytes(), &signature).is_ok()
    }
}

/// Obtain a fixed-size random value without a fallible fallback or weak seed.
pub fn random<const N: usize>() -> Result<[u8; N], ApiError> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::Unavailable)?;
    Ok(bytes)
}

/// An unpredictable 256-bit capability for one narrowly scoped purpose.
pub fn token() -> Result<String, ApiError> {
    Ok(URL_SAFE_NO_PAD.encode(random::<32>()?))
}

/// One-way identifier for random, high-entropy bearer capabilities.
pub fn token_hash(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, token.as_bytes()).as_ref())
}

/// Stored Argon2id parameters and unique salt; never part of API responses.
#[derive(Serialize, serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum PasswordHash {
    /// Existing fixed-parameter representation, preserved for stored credentials.
    Native {
        /// URL-safe random salt, internal encrypted storage only.
        salt: String,
        /// URL-safe Argon2id digest, internal encrypted storage only.
        hash: String,
    },
    /// Validated migration input; never generated for a new password.
    Imported {
        /// Original encoded hash, encrypted with its account/purpose binding.
        legacy: String,
    },
}

impl PasswordHash {
    /// Bound imported parameters before any material reaches persistent storage.
    pub fn import(encoded: String) -> Result<Self, ApiError> {
        legacy::parse(&encoded)?;
        Ok(Self::Imported { legacy: encoded })
    }

    /// Successful legacy verification must replace this material with native Argon2id.
    pub fn needs_upgrade(&self) -> bool {
        matches!(self, Self::Imported { .. })
    }
}

/// Hash an already strength-checked password on a bounded blocking worker.
pub async fn hash_password(password: String) -> Result<PasswordHash, ApiError> {
    tokio::task::spawn_blocking(move || {
        let salt = random::<16>()?;
        let mut output = [0; 32];
        password_hasher()?
            .hash_password_into(password.as_bytes(), &salt, &mut output)
            .map_err(|_| ApiError::Unavailable)?;
        Ok(PasswordHash::Native {
            salt: URL_SAFE_NO_PAD.encode(salt),
            hash: URL_SAFE_NO_PAD.encode(output),
        })
    })
    .await
    .map_err(|_| ApiError::Unavailable)?
}

/// Verify with the same Argon2id work factor and a constant-time comparison.
pub async fn verify_password(password: String, hash: PasswordHash) -> Result<bool, ApiError> {
    tokio::task::spawn_blocking(move || {
        use subtle::ConstantTimeEq;
        let (salt, expected) = match hash {
            PasswordHash::Native { salt, hash } => (salt, hash),
            PasswordHash::Imported { legacy: encoded } => {
                return legacy::parse(&encoded)
                    .and_then(|hash| hash.verify(&password))
                    .map_err(|_| ApiError::Unavailable);
            }
        };
        let salt = URL_SAFE_NO_PAD
            .decode(salt)
            .map_err(|_| ApiError::Unavailable)?;
        let expected = URL_SAFE_NO_PAD
            .decode(expected)
            .map_err(|_| ApiError::Unavailable)?;
        if salt.len() != 16 || expected.len() != 32 {
            return Err(ApiError::Unavailable);
        }
        let mut output = [0; 32];
        password_hasher()?
            .hash_password_into(password.as_bytes(), &salt, &mut output)
            .map_err(|_| ApiError::Unavailable)?;
        Ok(bool::from(output.as_slice().ct_eq(&expected)))
    })
    .await
    .map_err(|_| ApiError::Unavailable)?
}

/// Versioned, fixed Argon2id parameters remain stable across dependency upgrades.
fn password_hasher() -> Result<argon2::Argon2<'static>, ApiError> {
    let params = argon2::Params::new(19456, 2, 1, Some(32)).map_err(|_| ApiError::Unavailable)?;
    Ok(argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairwise_subject_is_stable_and_separates_every_component() {
        let secrets = Secrets::new(&[7; 32]).unwrap();
        let subject = secrets.pairwise_subject("https://op.example", "rp.example", "person-1");
        assert_eq!(
            subject,
            secrets.pairwise_subject("https://op.example", "rp.example", "person-1")
        );
        assert_ne!(
            subject,
            secrets.pairwise_subject("https://other-op.example", "rp.example", "person-1")
        );
        assert_ne!(
            subject,
            secrets.pairwise_subject("https://op.example", "other-rp.example", "person-1")
        );
        assert_ne!(
            subject,
            secrets.pairwise_subject("https://op.example", "rp.example", "person-2")
        );
    }
}
