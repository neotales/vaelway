//! Certificate stores, SNI/ALPN resolver, Dev CA, and RFC 8555 ACME client for Vaelway.

pub mod acme;
pub mod dev_ca;
pub mod dns;
pub mod http_client;
pub mod jwt;
pub mod oidc;
pub mod on_demand;
pub mod resolver;
pub mod store;

pub use acme::{
    AcmeChallengeRegistry, AcmeClient, AcmeDirectory, AcmeManager, Http01ChallengeGuard,
    OID_ACME_IDENTIFIER, TlsAlpn01ChallengeGuard, compute_jwk_and_thumbprint,
};
pub use dev_ca::DevCa;
pub use on_demand::{
    AcmeOnDemandIssuer, DevCaOnDemandIssuer, OnDemandController, OnDemandError, OnDemandIssuer,
    domain_matches_suffixes, is_valid_on_demand_sni, normalize_on_demand_sni,
};
pub use resolver::{
    ACME_TLS_ALPN, DynamicCertResolver, build_upstream_tls_config,
    build_upstream_tls_config_with_alpn, build_upstream_tls_config_with_provider,
    certified_key_from_pem, is_sole_acme_tls_alpn,
};
pub use store::{
    AgeEncryptionConfig, FileCertificateStore, MemoryCertificateStore, VaelguardStoreStub,
    open_certificate_store, parse_cert_metadata,
};
