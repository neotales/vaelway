//! Local development Certificate Authority and self-signed certificate generation via `neotales-x509`.

use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use neotales_x509::{
    Certificate, CertificateBuilder, DistinguishedName, ExtendedKeyUsage, Issuer, KeyUsage,
    PrivateKey, SubjectAltName, Validity, pem,
};
use time::{Duration, OffsetDateTime};
use vaelway_core::config::DevCaConfig;
use vaelway_core::error::VaelwayError;
use vaelway_core::traits::{CertSource, StoredCertificate};
use zeroize::Zeroizing;

use crate::store::{parse_cert_metadata, write_atomic_file};

/// Local development Root Certificate Authority backed by `neotales-x509`.
#[derive(Clone)]
pub struct DevCa {
    ca_cert_pem: String,
    ca_cert_der: Vec<u8>,
    ca_key_der: Zeroizing<Vec<u8>>,
    ca_not_after: OffsetDateTime,
    config: DevCaConfig,
}

impl fmt::Debug for DevCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevCa")
            .field("common_name", &self.config.common_name)
            .field("ca_not_after", &self.ca_not_after)
            .field("ca_key_der", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl DevCa {
    /// Generates a fresh in-memory P-256 Root CA from `config`.
    pub fn generate(config: &DevCaConfig) -> Result<Self, VaelwayError> {
        if config.validity_days == 0 {
            return Err(VaelwayError::Tls(
                "dev_ca.validity_days must be greater than zero".to_owned(),
            ));
        }

        let now = OffsetDateTime::now_utc();
        let not_before = now - Duration::minutes(5);
        let not_after = now + Duration::days(i64::from(config.validity_days));

        let key = PrivateKey::generate_p256()
            .map_err(|err| VaelwayError::Tls(format!("failed to generate Dev CA key: {err}")))?;
        let certificate = CertificateBuilder::new(
            DistinguishedName::new()
                .common_name(&config.common_name)
                .organization("Vaelway Local Dev CA"),
            Validity::new(not_before, not_after).map_err(tls_builder_error)?,
        )
        .ca_with_path_len(Some(0))
        .key_usage(KeyUsage::KEY_CERT_SIGN | KeyUsage::CRL_SIGN | KeyUsage::DIGITAL_SIGNATURE)
        .self_sign(&key)
        .map_err(|err| VaelwayError::Tls(format!("failed to build Dev CA cert: {err}")))?;

        Ok(Self {
            ca_cert_pem: certificate.to_pem().map_err(tls_builder_error)?,
            ca_cert_der: certificate.into_der(),
            ca_key_der: key.to_pkcs8_der().map_err(tls_builder_error)?,
            ca_not_after: not_after,
            config: config.clone(),
        })
    }

    /// Loads an existing Dev CA from `dir/dev-ca.{crt,key}.pem` or generates and persists a new one.
    pub fn load_or_create(
        dir: impl AsRef<Path>,
        config: &DevCaConfig,
    ) -> Result<Self, VaelwayError> {
        let dir = dir.as_ref();
        let cert_path = dir.join("dev-ca.crt.pem");
        let key_path = dir.join("dev-ca.key.pem");

        if cert_path.exists() && key_path.exists() {
            let cert_pem = fs::read_to_string(&cert_path)?;
            let key_pem = Zeroizing::new(fs::read_to_string(&key_path)?);
            return Self::from_pem(&cert_pem, &key_pem, config);
        }

        fs::create_dir_all(dir)?;
        let ca = Self::generate(config)?;
        let key_pem = pem::encode("PRIVATE KEY", &ca.ca_key_der)
            .map(Zeroizing::new)
            .map_err(|err| VaelwayError::Tls(format!("failed to encode Dev CA key PEM: {err}")))?;
        write_atomic_file(&cert_path, ca.ca_cert_pem.as_bytes(), false)?;
        write_atomic_file(&key_path, key_pem.as_bytes(), true)?;
        Ok(ca)
    }

    /// Reconstructs a [`DevCa`] from existing PEM-encoded CA certificate and PKCS#8 private key.
    pub fn from_pem(
        ca_cert_pem: &str,
        ca_key_pem: &str,
        config: &DevCaConfig,
    ) -> Result<Self, VaelwayError> {
        let ca_cert_der = pem::decode_der(ca_cert_pem, "CERTIFICATE")
            .map_err(|err| VaelwayError::Tls(format!("invalid Dev CA certificate PEM: {err}")))?;
        let ca_key_der =
            Zeroizing::new(pem::decode(ca_key_pem, "PRIVATE KEY").map_err(|err| {
                VaelwayError::Tls(format!("invalid Dev CA private key PEM: {err}"))
            })?);
        let (_, parsed) = x509_parser::parse_x509_certificate(&ca_cert_der)
            .map_err(|err| VaelwayError::Tls(format!("failed to parse Dev CA X.509: {err}")))?;
        if !parsed.is_ca() {
            return Err(VaelwayError::Tls(
                "loaded Dev CA certificate is not marked as a CA".to_owned(),
            ));
        }
        let ca_not_after =
            OffsetDateTime::from_unix_timestamp(parsed.validity().not_after.timestamp())
                .map_err(|err| VaelwayError::Tls(format!("invalid Dev CA not_after: {err}")))?;

        Ok(Self {
            ca_cert_pem: ca_cert_pem.to_owned(),
            ca_cert_der,
            ca_key_der,
            ca_not_after,
            config: config.clone(),
        })
    }

    /// Returns the PEM-encoded Root CA certificate.
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Returns the DER-encoded Root CA certificate.
    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    /// Signs a leaf certificate for `domains` (supporting DNS hostnames, wildcards, and IP addresses).
    ///
    /// Returns a [`StoredCertificate`] containing the leaf + Root CA PEM chain, PKCS#8 private key,
    /// and parsed [`vaelway_core::traits::CertMetadata`] with [`CertSource::LocalCa`].
    pub fn sign_leaf(
        &self,
        domains: &[String],
        validity_days: Option<u32>,
    ) -> Result<StoredCertificate, VaelwayError> {
        let sans = build_sans(domains)?;
        let primary = domains[0].clone();

        let days = validity_days
            .unwrap_or(self.config.leaf_validity_days)
            .max(1);
        let now = OffsetDateTime::now_utc();
        let not_before = now - Duration::minutes(5);
        let requested_end = now + Duration::days(i64::from(days));
        let not_after = if requested_end > self.ca_not_after {
            self.ca_not_after
        } else {
            requested_end
        };

        let issuer = Issuer::new(
            Certificate::from_der(&self.ca_cert_der).map_err(tls_builder_error)?,
            PrivateKey::from_pkcs8_der(&self.ca_key_der).map_err(tls_builder_error)?,
        )
        .map_err(tls_builder_error)?;
        let key = PrivateKey::generate_p256().map_err(tls_builder_error)?;
        let builder = CertificateBuilder::new(
            DistinguishedName::new().common_name(&primary),
            Validity::new(not_before, not_after).map_err(tls_builder_error)?,
        )
        .not_ca()
        .key_usage(KeyUsage::DIGITAL_SIGNATURE)
        .extended_key_usage(vec![ExtendedKeyUsage::ServerAuth])
        .san(sans);
        let certificate = issuer
            .issue(&builder, &key.public_key())
            .map_err(|err| VaelwayError::Tls(format!("failed to sign leaf cert: {err}")))?;

        let mut cert_chain_pem = certificate.to_pem().map_err(tls_builder_error)?;
        if !cert_chain_pem.ends_with('\n') {
            cert_chain_pem.push('\n');
        }
        cert_chain_pem.push_str(&self.ca_cert_pem);

        let metadata = parse_cert_metadata(primary, &cert_chain_pem, CertSource::LocalCa, false)?;
        Ok(StoredCertificate {
            metadata,
            cert_chain_pem,
            private_key_pem: key.to_pkcs8_pem().map_err(tls_builder_error)?,
        })
    }

    /// Generates a standalone self-signed leaf certificate for `domains` valid for `days`.
    pub fn generate_self_signed(
        domains: &[String],
        days: u32,
    ) -> Result<StoredCertificate, VaelwayError> {
        let sans = build_sans(domains)?;
        let primary = domains[0].clone();

        let now = OffsetDateTime::now_utc();
        let not_before = now - Duration::minutes(5);
        let not_after = now + Duration::days(i64::from(days.max(1)));

        let key = PrivateKey::generate_p256().map_err(tls_builder_error)?;
        let certificate = CertificateBuilder::new(
            DistinguishedName::new().common_name(&primary),
            Validity::new(not_before, not_after).map_err(tls_builder_error)?,
        )
        .not_ca()
        .key_usage(KeyUsage::DIGITAL_SIGNATURE)
        .extended_key_usage(vec![ExtendedKeyUsage::ServerAuth])
        .san(sans)
        .self_sign(&key)
        .map_err(|err| VaelwayError::Tls(format!("failed to build self-signed cert: {err}")))?;

        let cert_chain_pem = certificate.to_pem().map_err(tls_builder_error)?;
        let metadata =
            parse_cert_metadata(primary, &cert_chain_pem, CertSource::SelfSigned, false)?;
        Ok(StoredCertificate {
            metadata,
            cert_chain_pem,
            private_key_pem: key.to_pkcs8_pem().map_err(tls_builder_error)?,
        })
    }
}

fn tls_builder_error(err: neotales_x509::BuilderError) -> VaelwayError {
    VaelwayError::Tls(format!("certificate construction failed: {err}"))
}

/// Converts domain/IP strings into `neotales_x509::SubjectAltName` entries.
pub(crate) fn build_sans(domains: &[String]) -> Result<Vec<SubjectAltName>, VaelwayError> {
    if domains.is_empty() {
        return Err(VaelwayError::Tls(
            "at least one domain or IP address is required for certificate SANs".to_owned(),
        ));
    }
    let mut sans = Vec::with_capacity(domains.len());
    for entry in domains {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return Err(VaelwayError::Tls(
                "certificate domain entry must not be empty".to_owned(),
            ));
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            sans.push(SubjectAltName::Ip(ip));
        } else {
            sans.push(SubjectAltName::Dns(trimmed.to_owned()));
        }
    }
    Ok(sans)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn dev_ca_persists_and_signs_dns_and_ip_sans() {
        let dir = TempDir::new().expect("tempdir");
        let cfg = DevCaConfig::default();

        let ca1 = DevCa::load_or_create(dir.path(), &cfg).expect("create dev ca");
        #[cfg(unix)]
        {
            let key_perms = fs::metadata(dir.path().join("dev-ca.key.pem"))
                .expect("ca key meta")
                .permissions();
            assert_eq!(key_perms.mode() & 0o777, 0o600);
        }

        let ca2 = DevCa::load_or_create(dir.path(), &cfg).expect("reload dev ca");
        assert_eq!(ca1.ca_cert_pem(), ca2.ca_cert_pem());

        let leaf = ca2
            .sign_leaf(
                &[
                    "app.local".to_owned(),
                    "*.app.local".to_owned(),
                    "127.0.0.1".to_owned(),
                ],
                Some(30),
            )
            .expect("sign leaf");

        assert_eq!(leaf.metadata.source, CertSource::LocalCa);
        assert_eq!(
            leaf.metadata.domains,
            vec!["app.local", "*.app.local", "127.0.0.1"]
        );

        let mut reader = std::io::BufReader::new(leaf.cert_chain_pem.as_bytes());
        let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
            .collect::<Result<Vec<_>, _>>()
            .expect("parse chain");
        assert_eq!(certs.len(), 2);

        let (_, leaf_x509) = x509_parser::parse_x509_certificate(certs[0].as_ref()).expect("leaf");
        let (_, ca_x509) = x509_parser::parse_x509_certificate(certs[1].as_ref()).expect("ca");
        assert!(!leaf_x509.is_ca());
        assert!(ca_x509.is_ca());
        assert_eq!(leaf_x509.issuer(), ca_x509.subject());
    }

    #[test]
    fn self_signed_cert_has_expected_metadata() {
        let cert = DevCa::generate_self_signed(&["fallback.local".to_owned()], 7)
            .expect("generate self-signed");
        assert_eq!(cert.metadata.source, CertSource::SelfSigned);
        assert_eq!(cert.metadata.domains, vec!["fallback.local"]);
        assert_ne!(cert.metadata.serial_hex, "");
    }
}
