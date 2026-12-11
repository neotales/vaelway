//! Argon2id password utilities shared by the dashboard and CLI.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use vaelway_core::error::VaelwayError;
use zeroize::Zeroizing;

/// Hashes a non-empty password using Argon2id v19 and a fresh OS salt.
pub fn hash_password(password: &str) -> Result<String, VaelwayError> {
    if password.is_empty() {
        return Err(VaelwayError::Auth("password must not be empty".to_owned()));
    }
    let mut salt = [0_u8; 16];
    getrandom::fill(&mut salt).map_err(|e| VaelwayError::Auth(e.to_string()))?;
    let salt = SaltString::encode_b64(&salt).map_err(|e| VaelwayError::Auth(e.to_string()))?;
    let params = Params::new(19_456, 2, 1, None).map_err(|e| VaelwayError::Auth(e.to_string()))?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| VaelwayError::Auth(e.to_string()))
}

/// Verifies an Argon2id PHC hash; malformed or unsupported hashes fail closed.
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    is_valid_argon2id_phc(phc_hash)
        && PasswordHash::new(phc_hash).is_ok_and(|hash| {
            Argon2::default()
                .verify_password(password.as_bytes(), &hash)
                .is_ok()
        })
}

/// Parses an Argon2id PHC hash and its supported parameters.
pub fn is_valid_argon2id_phc(phc_hash: &str) -> bool {
    vaelway_core::config::is_argon2id_phc(phc_hash)
        && PasswordHash::new(phc_hash).is_ok_and(|hash| {
            hash.version == Some(19)
                && hash.salt.is_some()
                && hash.hash.is_some()
                && Params::try_from(&hash).is_ok()
        })
}

/// Generates an unbiased cryptographically random alphanumeric password.
pub fn generate_random_password(len: usize) -> Result<Zeroizing<String>, VaelwayError> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    if len < 16 {
        return Err(VaelwayError::Auth(
            "password length must be at least 16".to_owned(),
        ));
    }
    let mut result = Zeroizing::new(String::with_capacity(len));
    let mut bytes = Zeroizing::new([0_u8; 64]);
    while result.len() < len {
        getrandom::fill(bytes.as_mut()).map_err(|e| VaelwayError::Auth(e.to_string()))?;
        for byte in bytes.iter().copied().filter(|b| *b < 248) {
            result.push(char::from(ALPHABET[usize::from(byte) % ALPHABET.len()]));
            if result.len() == len {
                break;
            }
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip_and_malformed_hashes() {
        assert!(hash_password("").is_err());
        let hash = hash_password("correct horse").unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(is_valid_argon2id_phc(&hash));
        assert!(verify_password("correct horse", &hash));
        assert!(!verify_password("wrong", &hash));
        for bad in [
            "plaintext",
            "$argon2i$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA",
            "[REDACTED]",
        ] {
            assert!(!verify_password("anything", bad));
        }
        assert!(generate_random_password(15).is_err());
        let password = generate_random_password(64).unwrap();
        assert_eq!(password.len(), 64);
        assert!(password.bytes().all(|b| b.is_ascii_alphanumeric()));
    }
}
