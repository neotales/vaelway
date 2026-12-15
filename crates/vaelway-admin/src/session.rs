//! Signed sessions and bounded, process-local revocation and login limits.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Mutex;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vaelway_core::{config::AdminConfig, error::VaelwayError};
use zeroize::Zeroizing;

const CAPACITY: usize = 4096;
pub(crate) const COOKIE: &str = "vaelway_session";

fn default_auth_source() -> String {
    "local".to_owned()
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Claims {
    pub sub: String,
    pub roles: Vec<String>,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    pub cred: String,
    /// Session origin: `"local"` (admin.users password) or `"oidc"` (SSO).
    /// OIDC sessions carry a distinct credential tag and never require a
    /// matching `admin.users` entry, keeping local password-change
    /// invalidation intact for password sessions.
    #[serde(default = "default_auth_source")]
    pub auth_source: String,
}

/// SHA-256 hex tag binding an OIDC session to `(issuer, client_id, groups_claim)`.
pub(crate) fn oidc_credential_tag(oidc: &vaelway_core::config::OidcConfig) -> String {
    let mut hasher = Sha256::new();
    hasher.update(oidc.issuer.as_bytes());
    hasher.update(b"\0");
    hasher.update(oidc.client_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(oidc.groups_claim.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in hasher.finalize() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) struct Sessions {
    key: Zeroizing<[u8; 32]>,
    pub dummy_hash: String,
    revoked: Mutex<HashMap<String, i64>>,
    attempts: Mutex<HashMap<Option<IpAddr>, (i64, u8)>>,
}

impl Sessions {
    pub(crate) fn new(config: &AdminConfig) -> Result<Self, VaelwayError> {
        let mut key = Zeroizing::new([0; 32]);
        if let Some(secret) = &config.session_secret {
            key.copy_from_slice(&Sha256::digest(secret.expose().as_bytes()));
        } else {
            getrandom::fill(key.as_mut()).map_err(|e| VaelwayError::Auth(e.to_string()))?;
        }
        Ok(Self {
            key,
            dummy_hash: crate::password::hash_password(
                &crate::password::generate_random_password(32)?,
            )?,
            revoked: Mutex::new(HashMap::new()),
            attempts: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn issue(
        &self,
        sub: String,
        roles: Vec<String>,
        ttl: i64,
        password_hash: &str,
    ) -> Result<(String, Claims), VaelwayError> {
        self.issue_with_source(sub, roles, ttl, password_hash, "local")
    }

    /// Issues an OIDC-backed session tagged `auth_source = "oidc"` with a
    /// distinct credential binding derived from the `oidc` marker.
    pub(crate) fn issue_oidc(
        &self,
        sub: String,
        roles: Vec<String>,
        ttl: i64,
        cred_tag: &str,
    ) -> Result<(String, Claims), VaelwayError> {
        self.issue_with_source(sub, roles, ttl, cred_tag, "oidc")
    }

    fn issue_with_source(
        &self,
        sub: String,
        roles: Vec<String>,
        ttl: i64,
        password_hash: &str,
        auth_source: &str,
    ) -> Result<(String, Claims), VaelwayError> {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).map_err(|e| VaelwayError::Auth(e.to_string()))?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut jti = String::with_capacity(32);
        for byte in random {
            let _ = write!(jti, "{byte:02x}");
        }
        let claims = Claims {
            sub,
            roles,
            iat: now,
            exp: now + ttl,
            jti,
            cred: self.credential_binding(password_hash),
            auth_source: auth_source.to_owned(),
        };
        let json = serde_json::to_vec(&claims).map_err(|e| VaelwayError::Auth(e.to_string()))?;
        let payload = URL_SAFE_NO_PAD.encode(json);
        let mut mac =
            Hmac::<Sha256>::new_from_slice(self.key.as_ref()).expect("HMAC accepts any key");
        mac.update(payload.as_bytes());
        Ok((
            format!(
                "{payload}.{}",
                URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
            ),
            claims,
        ))
    }

    fn credential_binding(&self, password_hash: &str) -> String {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(self.key.as_ref()).expect("HMAC accepts any key");
        mac.update(b"vaelway-session-credential\0");
        mac.update(password_hash.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }

    pub(crate) fn credentials_match(&self, claims: &Claims, password_hash: &str) -> bool {
        bool::from(
            self.credential_binding(password_hash)
                .as_bytes()
                .ct_eq(claims.cred.as_bytes()),
        )
    }

    pub(crate) fn verify(&self, token: &str) -> Option<Claims> {
        if token.len() > 16_384 {
            return None;
        }
        let (payload, signature) = token.split_once('.')?;
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_ref()).ok()?;
        mac.update(payload.as_bytes());
        if !bool::from(mac.finalize().into_bytes().as_slice().ct_eq(&signature)) {
            return None;
        }
        let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if claims.exp <= now || claims.iat > now || claims.exp <= claims.iat {
            return None;
        }
        let mut revoked = self.revoked.lock().ok()?;
        revoked.retain(|_, exp| *exp > now);
        (!revoked.contains_key(&claims.jti)).then_some(claims)
    }

    // Never evict an unexpired revocation: fail closed when capacity is reached.
    pub(crate) fn revoke(&self, claims: &Claims) -> bool {
        let Ok(mut revoked) = self.revoked.lock() else {
            return false;
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        revoked.retain(|_, exp| *exp > now);
        if revoked.len() >= CAPACITY && !revoked.contains_key(&claims.jti) {
            return false;
        }
        revoked.insert(claims.jti.clone(), claims.exp);
        true
    }

    pub(crate) fn allow_login(&self, peer: Option<IpAddr>) -> bool {
        let Ok(mut attempts) = self.attempts.lock() else {
            return false;
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        attempts.retain(|_, (start, _)| now - *start < 60);
        if !attempts.contains_key(&peer) && attempts.len() >= CAPACITY {
            // Evict the oldest window instead of globally denying new peers.
            if let Some(oldest) = attempts
                .iter()
                .min_by_key(|(_, (start, _))| *start)
                .map(|(key, _)| *key)
            {
                attempts.remove(&oldest);
            } else {
                return false;
            }
        }
        let (_, count) = attempts.entry(peer).or_insert((now, 0));
        if *count >= 10 {
            return false;
        }
        *count += 1;
        true
    }
}

pub(crate) fn cookie(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .find_map(|(name, value)| (name == COOKIE).then_some(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_enforce_signatures_expiry_revocation_and_key_lifetime() {
        let config = AdminConfig {
            session_secret: Some("persistent-session-secret".into()),
            ..AdminConfig::default()
        };
        let sessions = Sessions::new(&config).unwrap();
        let restarted = Sessions::new(&config).unwrap();
        let ephemeral = Sessions::new(&AdminConfig::default()).unwrap();
        let (token, claims) = sessions
            .issue("admin".into(), vec!["admin".into()], 60, "hash")
            .unwrap();
        assert_eq!(claims.jti.len(), 32);
        assert_eq!(restarted.verify(&token).unwrap().roles, ["admin"]);
        assert!(ephemeral.verify(&token).is_none());
        for malformed in [
            "",
            "a.b",
            "no-dot",
            &format!("{token}x"),
            &"x".repeat(16_385),
        ] {
            assert!(sessions.verify(malformed).is_none());
        }
        let (expired, _) = sessions.issue("admin".into(), vec![], -1, "hash").unwrap();
        assert!(sessions.verify(&expired).is_none());
        assert!(sessions.revoke(&claims));
        assert!(sessions.verify(&token).is_none());
        // Revocation is deliberately process-local, even with a persistent signing key.
        assert!(restarted.verify(&token).is_some());

        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        {
            let mut revoked = sessions.revoked.lock().unwrap();
            revoked.clear();
            revoked.extend((0..CAPACITY).map(|i| (i.to_string(), now + 60)));
        }
        assert!(!sessions.revoke(&claims));
        assert!(sessions.verify(&token).is_some());
        sessions
            .revoked
            .lock()
            .unwrap()
            .insert("expired".into(), now - 1);
        sessions.verify(&token);
        assert!(!sessions.revoked.lock().unwrap().contains_key("expired"));
    }

    #[test]
    fn oidc_credential_tag_binds_issuer_client_and_groups_claim() {
        use vaelway_core::config::OidcConfig;
        let base = OidcConfig {
            issuer: "https://issuer-a.example".into(),
            client_id: "client-a".into(),
            groups_claim: "groups".into(),
            ..OidcConfig::default()
        };
        let tag = oidc_credential_tag(&base);
        assert_eq!(tag.len(), 64);
        for mutated in [
            OidcConfig {
                issuer: "https://issuer-b.example".into(),
                ..base.clone()
            },
            OidcConfig {
                client_id: "client-b".into(),
                ..base.clone()
            },
            OidcConfig {
                groups_claim: "roles".into(),
                ..base.clone()
            },
        ] {
            assert_ne!(oidc_credential_tag(&mutated), tag);
        }
        let sessions = Sessions::new(&AdminConfig::default()).unwrap();
        let (_token, claims) = sessions
            .issue_oidc("user@example.com".into(), vec![], 60, &tag)
            .unwrap();
        assert!(sessions.credentials_match(&claims, &tag));
        assert!(!sessions.credentials_match(
            &claims,
            &oidc_credential_tag(&OidcConfig {
                client_id: "other".into(),
                ..base
            })
        ));
        assert!(!sessions.credentials_match(&claims, "oidc"));
    }

    #[test]
    fn login_limiter_is_per_peer_bounded_and_prunes_old_windows() {
        let sessions = Sessions::new(&AdminConfig::default()).unwrap();
        let peer = Some("127.0.0.1".parse().unwrap());
        for _ in 0..10 {
            assert!(sessions.allow_login(peer));
        }
        assert!(!sessions.allow_login(peer));
        assert!(sessions.allow_login(Some("127.0.0.2".parse().unwrap())));
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        sessions
            .attempts
            .lock()
            .unwrap()
            .insert(peer, (now - 60, 10));
        assert!(sessions.allow_login(peer));
        {
            let mut attempts = sessions.attempts.lock().unwrap();
            attempts.clear();
            for i in 0..CAPACITY {
                let ip = std::net::Ipv6Addr::from(u128::try_from(i).unwrap());
                attempts.insert(Some(IpAddr::V6(ip)), (now, 1));
            }
        }
        assert!(sessions.allow_login(peer));
        assert_eq!(sessions.attempts.lock().unwrap().len(), CAPACITY);
    }
}
