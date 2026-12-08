//! Pluggable RFC 8555 DNS-01 providers. HTTP clients are supplied by the ring-only ACME client.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, Method, RequestBuilder, StatusCode, Url};
use rsa::pkcs8::DecodePrivateKey as _;
use rsa::signature::{SignatureEncoding as _, Signer as _};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use vaelway_core::VaelwayError;
use vaelway_core::config::{AcmeDnsConfig, DnsProviderConfig};
use vaelway_core::types::SecretString;
use zeroize::Zeroizing;

/// One DNS-01 TXT value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dns01Record {
    /// Fully qualified challenge record name, without a trailing dot.
    pub fqdn: String,
    /// Base domain without a leading wildcard.
    pub domain: String,
    /// Base64url SHA-256 digest of the key authorization.
    pub value: String,
    /// Requested TTL in seconds.
    pub ttl: u32,
}

/// Information needed to remove exactly the value presented by this client.
#[derive(Clone, Debug)]
pub struct Dns01PresentHandle {
    /// Provider-assigned record ID (or serialized exact record for Route53).
    pub provider_record_id: Option<String>,
    /// Provider zone ID.
    pub zone_id: Option<String>,
    /// Challenge record name.
    pub fqdn: String,
    /// Only this TXT value may be removed.
    pub value: String,
}

/// DNS adapter contract; cleanup must preserve unrelated TXT values.
#[async_trait]
pub trait Dns01Provider: Send + Sync + std::fmt::Debug {
    /// Stable provider name.
    fn name(&self) -> &'static str;
    /// Publishes a challenge value.
    async fn present(&self, record: &Dns01Record) -> Result<Dns01PresentHandle, VaelwayError>;
    /// Removes a previously published value.
    async fn cleanup(&self, handle: &Dns01PresentHandle) -> Result<(), VaelwayError>;
}

/// RFC 8555 §8.4 TXT digest (not the key authorization itself).
pub fn dns01_txt_value(key_authorization: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(key_authorization.as_bytes()))
}

/// Canonical challenge name for wildcard and ordinary DNS identifiers.
pub fn dns01_fqdn(domain: &str) -> String {
    format!(
        "_acme-challenge.{}",
        domain
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase()
    )
}

fn error(message: impl Into<String>) -> VaelwayError {
    VaelwayError::Acme(message.into())
}

// Never include response bodies, request bodies, bearer tokens, or credential-bearing URLs in errors.
async fn send(request: RequestBuilder) -> Result<reqwest::Response, VaelwayError> {
    request
        .send()
        .await
        .map_err(|_| error("DNS provider HTTP transport failed"))
}

async fn success(request: RequestBuilder) -> Result<reqwest::Response, VaelwayError> {
    let response = send(request).await?;
    if !response.status().is_success() {
        return Err(error(format!(
            "DNS provider returned HTTP {}",
            response.status()
        )));
    }
    Ok(response)
}

async fn json_response(request: RequestBuilder) -> Result<Value, VaelwayError> {
    success(request)
        .await?
        .json()
        .await
        .map_err(|_| error("invalid DNS provider JSON response"))
}

fn text_at(value: &Value, pointer: &str) -> Result<String, VaelwayError> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| error("DNS provider response missing required string"))
}

fn base(value: Option<&str>, default: &str) -> String {
    value.unwrap_or(default).trim_end_matches('/').to_owned()
}

fn segment(value: &str) -> String {
    aws_encode(value.as_bytes())
}

fn relative(fqdn: &str, zone: &str) -> Result<String, VaelwayError> {
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    fqdn.trim_end_matches('.')
        .to_ascii_lowercase()
        .strip_suffix(&format!(".{zone}"))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| error("DNS record is outside configured zone"))
}

fn handle(record: &Dns01Record, zone: Option<String>, id: Option<String>) -> Dns01PresentHandle {
    Dns01PresentHandle {
        provider_record_id: id,
        zone_id: zone,
        fqdn: record.fqdn.clone(),
        value: record.value.clone(),
    }
}

fn required(value: Option<&str>) -> Result<&str, VaelwayError> {
    value.ok_or_else(|| error("DNS cleanup handle is incomplete"))
}

#[derive(Debug)]
struct Provider {
    config: DnsProviderConfig,
    client: Client,
    token: Mutex<Option<(SecretString, Instant)>>,
    // Serialize record-set read/modify/write operations within this provider instance.
    mutation: Mutex<()>,
}

macro_rules! provider {
    ($name:ident, $label:literal, $present:ident, $cleanup:ident) => {
        #[doc = concat!($label, " DNS-01 provider.")]
        #[derive(Debug)]
        pub struct $name(Provider);
        #[async_trait]
        impl Dns01Provider for $name {
            fn name(&self) -> &'static str {
                $label
            }
            async fn present(
                &self,
                record: &Dns01Record,
            ) -> Result<Dns01PresentHandle, VaelwayError> {
                self.0.$present(record).await
            }
            async fn cleanup(&self, handle: &Dns01PresentHandle) -> Result<(), VaelwayError> {
                self.0.$cleanup(handle).await
            }
        }
    };
}

provider!(
    CloudflareDnsProvider,
    "cloudflare",
    cloudflare_present,
    cloudflare_cleanup
);
provider!(
    PorkbunDnsProvider,
    "porkbun",
    porkbun_present,
    porkbun_cleanup
);
provider!(
    Route53DnsProvider,
    "route53",
    route53_present,
    route53_cleanup
);
provider!(AzureDnsProvider, "azure_dns", azure_present, azure_cleanup);
provider!(
    GoogleCloudDnsProvider,
    "google_cloud_dns",
    google_present,
    google_cleanup
);

/// Builds a provider using the caller's ring-backed client (including any custom CA).
pub fn build_dns01_provider(
    cfg: &AcmeDnsConfig,
    client: Client,
) -> Result<Arc<dyn Dns01Provider>, VaelwayError> {
    if !cfg.provider.validate(true).is_empty() {
        return Err(error("invalid DNS-01 provider configuration"));
    }
    let provider = Provider {
        config: cfg.provider.clone(),
        client,
        token: Mutex::new(None),
        mutation: Mutex::new(()),
    };
    Ok(match &cfg.provider {
        DnsProviderConfig::Cloudflare { .. } => Arc::new(CloudflareDnsProvider(provider)),
        DnsProviderConfig::Porkbun { .. } => Arc::new(PorkbunDnsProvider(provider)),
        DnsProviderConfig::Route53 { .. } => Arc::new(Route53DnsProvider(provider)),
        DnsProviderConfig::AzureDns { .. } => Arc::new(AzureDnsProvider(provider)),
        DnsProviderConfig::GoogleCloudDns { .. } => Arc::new(GoogleCloudDnsProvider(provider)),
    })
}

impl Provider {
    async fn cloudflare_present(
        &self,
        record: &Dns01Record,
    ) -> Result<Dns01PresentHandle, VaelwayError> {
        let DnsProviderConfig::Cloudflare {
            api_token,
            zone_id,
            api_base_url,
        } = &self.config
        else {
            unreachable!()
        };
        let base = base(
            api_base_url.as_deref(),
            "https://api.cloudflare.com/client/v4",
        );
        let mut zone = zone_id.clone();
        let mut candidate = record.domain.as_str();
        while zone.is_none() && candidate.contains('.') {
            let response = json_response(
                self.client
                    .get(format!("{base}/zones?name={}", segment(candidate)))
                    .bearer_auth(api_token.expose()),
            )
            .await?;
            check_cloudflare(&response)?;
            if let Some(id) = response.pointer("/result/0/id").and_then(Value::as_str) {
                zone = Some(id.into());
            }
            candidate = candidate.split_once('.').map_or("", |(_, parent)| parent);
        }
        let zone = zone.ok_or_else(|| error("Cloudflare zone not found"))?;
        let response = json_response(self.client.post(format!("{base}/zones/{}/dns_records", segment(&zone))).bearer_auth(api_token.expose())
            .json(&json!({"type":"TXT","name":record.fqdn,"content":record.value,"ttl":record.ttl}))).await?;
        check_cloudflare(&response)?;
        Ok(handle(
            record,
            Some(zone),
            Some(text_at(&response, "/result/id")?),
        ))
    }

    async fn cloudflare_cleanup(&self, h: &Dns01PresentHandle) -> Result<(), VaelwayError> {
        let DnsProviderConfig::Cloudflare {
            api_token,
            api_base_url,
            ..
        } = &self.config
        else {
            unreachable!()
        };
        let response = json_response(
            self.client
                .delete(format!(
                    "{}/zones/{}/dns_records/{}",
                    base(
                        api_base_url.as_deref(),
                        "https://api.cloudflare.com/client/v4"
                    ),
                    segment(required(h.zone_id.as_deref())?),
                    segment(required(h.provider_record_id.as_deref())?)
                ))
                .bearer_auth(api_token.expose()),
        )
        .await?;
        check_cloudflare(&response)
    }

    async fn porkbun_present(
        &self,
        record: &Dns01Record,
    ) -> Result<Dns01PresentHandle, VaelwayError> {
        let DnsProviderConfig::Porkbun {
            api_key,
            secret_api_key,
            zone,
            api_base_url,
        } = &self.config
        else {
            unreachable!()
        };
        let labels: Vec<_> = record.domain.split('.').collect();
        let zone = zone
            .clone()
            .unwrap_or_else(|| labels[labels.len().saturating_sub(2)..].join("."));
        let name = relative(&record.fqdn, &zone)?;
        let response = json_response(self.client.post(format!("{}/dns/create/{}", base(api_base_url.as_deref(), "https://api.porkbun.com/api/json/v3"), segment(&zone)))
            .json(&json!({"apikey":api_key.expose(),"secretapikey":secret_api_key.expose(),"name":name,"type":"TXT","content":record.value,"ttl":record.ttl.max(600).to_string()}))).await?;
        check_porkbun(&response)?;
        let id = response
            .get("id")
            .and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_u64().map(|v| v.to_string()))
            })
            .ok_or_else(|| error("Porkbun response missing record ID"))?;
        Ok(handle(record, Some(zone), Some(id)))
    }

    async fn porkbun_cleanup(&self, h: &Dns01PresentHandle) -> Result<(), VaelwayError> {
        let DnsProviderConfig::Porkbun {
            api_key,
            secret_api_key,
            api_base_url,
            ..
        } = &self.config
        else {
            unreachable!()
        };
        let response = json_response(
            self.client
                .post(format!(
                    "{}/dns/delete/{}/{}",
                    base(
                        api_base_url.as_deref(),
                        "https://api.porkbun.com/api/json/v3"
                    ),
                    segment(required(h.zone_id.as_deref())?),
                    segment(required(h.provider_record_id.as_deref())?)
                ))
                .json(&json!({"apikey":api_key.expose(),"secretapikey":secret_api_key.expose()})),
        )
        .await?;
        check_porkbun(&response)
    }

    fn aws_request(
        &self,
        method: Method,
        url: &str,
        body: &str,
    ) -> Result<RequestBuilder, VaelwayError> {
        let DnsProviderConfig::Route53 {
            access_key_id,
            secret_access_key,
            session_token,
            region,
            ..
        } = &self.config
        else {
            unreachable!()
        };
        let now = OffsetDateTime::now_utc();
        let stamp = format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            now.year(),
            u8::from(now.month()),
            now.day(),
            now.hour(),
            now.minute(),
            now.second()
        );
        let headers = sign_aws_sigv4(
            &method,
            url,
            body.as_bytes(),
            &AwsCredentials {
                access_key_id: access_key_id.expose(),
                secret_access_key: secret_access_key.expose(),
                session_token: session_token.as_ref().map(SecretString::expose),
            },
            region,
            "route53",
            &stamp,
        )?;
        let mut request = self.client.request(method, url).body(body.to_owned());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        Ok(request)
    }

    async fn route53_present(
        &self,
        record: &Dns01Record,
    ) -> Result<Dns01PresentHandle, VaelwayError> {
        let DnsProviderConfig::Route53 {
            hosted_zone_id,
            api_base_url,
            ..
        } = &self.config
        else {
            unreachable!()
        };
        let base = base(api_base_url.as_deref(), "https://route53.amazonaws.com");
        let mut zone = hosted_zone_id.clone();
        let mut candidate = record.domain.as_str();
        while zone.is_none() && candidate.contains('.') {
            let url = format!(
                "{base}/2013-04-01/hostedzonesbyname?dnsname={}",
                segment(candidate)
            );
            let xml = success(self.aws_request(Method::GET, &url, "")?)
                .await?
                .text()
                .await
                .map_err(|_| error("invalid Route53 response"))?;
            // Match the returned zone name, not simply the first lexicographical result.
            for entry in xml.split("<HostedZone>").skip(1) {
                let entry = entry.split("</HostedZone>").next().unwrap_or("");
                if xml_text(entry, "Name")
                    .is_some_and(|name| name.trim_end_matches('.').eq_ignore_ascii_case(candidate))
                {
                    zone = xml_text(entry, "Id").map(str::to_owned);
                    break;
                }
            }
            candidate = candidate.split_once('.').map_or("", |(_, parent)| parent);
        }
        let zone = zone.ok_or_else(|| error("Route53 hosted zone not found"))?;
        let zone = zone.trim_start_matches("/hostedzone/").to_owned();
        let rrset = format!(
            "<ResourceRecordSet><Name>{}</Name><Type>TXT</Type><TTL>{}</TTL><ResourceRecords><ResourceRecord><Value>&quot;{}&quot;</Value></ResourceRecord></ResourceRecords></ResourceRecordSet>",
            xml_escape(&record.fqdn),
            record.ttl,
            xml_escape(&record.value)
        );
        self.route53_change(&base, &zone, "UPSERT", &rrset).await?;
        Ok(handle(record, Some(zone), Some(rrset)))
    }

    async fn route53_change(
        &self,
        base: &str,
        zone: &str,
        action: &str,
        rrset: &str,
    ) -> Result<(), VaelwayError> {
        let body = format!(
            "<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>{action}</Action>{rrset}</Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
        );
        let url = format!("{base}/2013-04-01/hostedzone/{}/rrset/", segment(zone));
        success(
            self.aws_request(Method::POST, &url, &body)?
                .header("content-type", "application/xml"),
        )
        .await?;
        Ok(())
    }

    async fn route53_cleanup(&self, h: &Dns01PresentHandle) -> Result<(), VaelwayError> {
        let DnsProviderConfig::Route53 { api_base_url, .. } = &self.config else {
            unreachable!()
        };
        self.route53_change(
            &base(api_base_url.as_deref(), "https://route53.amazonaws.com"),
            required(h.zone_id.as_deref())?,
            "DELETE",
            required(h.provider_record_id.as_deref())?,
        )
        .await
    }

    #[allow(clippy::too_many_lines)] // Keep both OAuth grant flows adjacent to their shared cache.
    async fn bearer(&self) -> Result<SecretString, VaelwayError> {
        let (DnsProviderConfig::AzureDns {
            access_token: direct,
            ..
        }
        | DnsProviderConfig::GoogleCloudDns {
            access_token: direct,
            ..
        }) = &self.config
        else {
            unreachable!()
        };
        if let Some(token) = direct {
            return Ok(token.clone());
        }
        let mut cached = self.token.lock().await;
        if let Some((token, expiry)) = &*cached
            && Instant::now() < *expiry
        {
            return Ok(token.clone());
        }
        let response = match &self.config {
            DnsProviderConfig::AzureDns {
                tenant_id,
                client_id,
                client_secret,
                token_base_url,
                ..
            } => {
                let url = format!(
                    "{}/{}/oauth2/v2.0/token",
                    base(
                        token_base_url.as_deref(),
                        "https://login.microsoftonline.com"
                    ),
                    segment(
                        tenant_id
                            .as_deref()
                            .ok_or_else(|| error("Azure tenant missing"))?
                    )
                );
                let fields = [
                    ("grant_type", "client_credentials"),
                    ("client_id", client_id.as_deref().unwrap_or("")),
                    (
                        "client_secret",
                        client_secret.as_ref().map_or("", SecretString::expose),
                    ),
                    ("scope", "https://management.azure.com/.default"),
                ];
                self.token_exchange(&url, &fields).await?
            }
            DnsProviderConfig::GoogleCloudDns {
                service_account_json,
                service_account_file,
                token_url,
                ..
            } => {
                let raw = if let Some(secret) = service_account_json {
                    Zeroizing::new(secret.expose().to_owned())
                } else {
                    Zeroizing::new(
                        tokio::fs::read_to_string(
                            service_account_file
                                .as_ref()
                                .ok_or_else(|| error("Google service account missing"))?,
                        )
                        .await
                        .map_err(|_| error("cannot read Google service account file"))?,
                    )
                };
                let account: Value = serde_json::from_str(&raw)
                    .map_err(|_| error("invalid Google service account JSON"))?;
                let email = text_at(&account, "/client_email")?;
                let key_pem = Zeroizing::new(text_at(&account, "/private_key")?);
                let der = Zeroizing::new(
                    neotales_x509::pem::decode(&key_pem, "PRIVATE KEY")
                        .map_err(|_| error("invalid Google private key PEM"))?,
                );
                let private = rsa::PrivateKey::from_pkcs8_der(&der)
                    .map_err(|_| error("invalid Google RSA PKCS#8 key"))?;
                let signing = rsa::pkcs1v15::SigningKey::<Sha256>::new(private);
                let url = token_url
                    .as_deref()
                    .unwrap_or("https://oauth2.googleapis.com/token");
                let iat = OffsetDateTime::now_utc().unix_timestamp();
                let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
                let claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"iss":email,"scope":"https://www.googleapis.com/auth/ndev.clouddns.readwrite","aud":url,"iat":iat,"exp":iat+3600})).map_err(|_| error("cannot encode Google JWT"))?);
                let input = format!("{header}.{claims}");
                let signature = signing
                    .try_sign(input.as_bytes())
                    .map_err(|_| error("Google JWT signing failed"))?;
                let assertion = Zeroizing::new(format!(
                    "{input}.{}",
                    URL_SAFE_NO_PAD.encode(signature.to_bytes())
                ));
                self.token_exchange(
                    url,
                    &[
                        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                        ("assertion", assertion.as_str()),
                    ],
                )
                .await?
            }
            _ => unreachable!(),
        };
        let token = SecretString::new(text_at(&response, "/access_token")?);
        let seconds = response
            .get("expires_in")
            .and_then(Value::as_u64)
            .unwrap_or(3600)
            .min(86_400)
            .saturating_sub(60);
        *cached = Some((token.clone(), Instant::now() + Duration::from_secs(seconds)));
        Ok(token)
    }

    async fn token_exchange(
        &self,
        url: &str,
        fields: &[(&str, &str)],
    ) -> Result<Value, VaelwayError> {
        // reqwest's optional form feature is intentionally not required.
        let body = Zeroizing::new(
            fields
                .iter()
                .map(|(key, value)| format!("{}={}", segment(key), segment(value)))
                .collect::<Vec<_>>()
                .join("&"),
        );
        json_response(
            self.client
                .post(url)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(body.to_string()),
        )
        .await
    }

    fn azure_url(&self, fqdn: &str) -> Result<String, VaelwayError> {
        let DnsProviderConfig::AzureDns {
            subscription_id,
            resource_group,
            zone_name,
            api_base_url,
            ..
        } = &self.config
        else {
            unreachable!()
        };
        Ok(format!(
            "{}/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Network/dnsZones/{}/TXT/{}?api-version=2018-05-01",
            base(api_base_url.as_deref(), "https://management.azure.com"),
            segment(subscription_id),
            segment(resource_group),
            segment(zone_name),
            segment(&relative(fqdn, zone_name)?)
        ))
    }

    async fn azure_get(&self, url: &str, token: &str) -> Result<Value, VaelwayError> {
        let response = send(self.client.get(url).bearer_auth(token)).await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(json!({}));
        }
        if !response.status().is_success() {
            return Err(error(format!(
                "Azure DNS GET returned HTTP {}",
                response.status()
            )));
        }
        response
            .json()
            .await
            .map_err(|_| error("invalid Azure DNS record set"))
    }

    async fn azure_present(
        &self,
        record: &Dns01Record,
    ) -> Result<Dns01PresentHandle, VaelwayError> {
        let _lock = self.mutation.lock().await;
        let token = self.bearer().await?;
        let url = self.azure_url(&record.fqdn)?;
        let old = self.azure_get(&url, token.expose()).await?;
        let mut records = old
            .pointer("/properties/TXTRecords")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let value = json!({"value":[record.value]});
        if !records.contains(&value) {
            records.push(value);
        }
        let ttl = old
            .pointer("/properties/TTL")
            .and_then(Value::as_u64)
            .unwrap_or(u64::from(record.ttl));
        let request = azure_precondition(self.client.put(&url).bearer_auth(token.expose()), &old)
            .json(&json!({"properties":{"TTL":ttl,"TXTRecords":records}}));
        success(request).await?;
        Ok(handle(record, None, None))
    }

    async fn azure_cleanup(&self, h: &Dns01PresentHandle) -> Result<(), VaelwayError> {
        let _lock = self.mutation.lock().await;
        let token = self.bearer().await?;
        let url = self.azure_url(&h.fqdn)?;
        let old = self.azure_get(&url, token.expose()).await?;
        let Some(records) = old
            .pointer("/properties/TXTRecords")
            .and_then(Value::as_array)
        else {
            return Ok(());
        };
        let mut remaining = records.clone();
        remaining.retain(|record| record != &json!({"value":[h.value]}));
        if remaining.len() == records.len() {
            return Ok(());
        }
        let request = if remaining.is_empty() {
            self.client.delete(&url)
        } else {
            self.client.put(&url).json(&json!({"properties":{"TTL":old.pointer("/properties/TTL"),"TXTRecords":remaining}}))
        };
        success(azure_precondition(
            request.bearer_auth(token.expose()),
            &old,
        ))
        .await?;
        Ok(())
    }

    fn google_base(&self) -> String {
        let DnsProviderConfig::GoogleCloudDns {
            project,
            managed_zone,
            api_base_url,
            ..
        } = &self.config
        else {
            unreachable!()
        };
        format!(
            "{}/dns/v1/projects/{}/managedZones/{}",
            base(api_base_url.as_deref(), "https://dns.googleapis.com"),
            segment(project),
            segment(managed_zone)
        )
    }

    async fn google_get(&self, fqdn: &str, token: &str) -> Result<Option<Value>, VaelwayError> {
        let response = json_response(
            self.client
                .get(format!(
                    "{}/rrsets?name={}.&type=TXT",
                    self.google_base(),
                    segment(fqdn.trim_end_matches('.'))
                ))
                .bearer_auth(token),
        )
        .await?;
        Ok(response
            .get("rrsets")
            .and_then(Value::as_array)
            .and_then(|sets| {
                sets.iter().find(|set| {
                    set["name"] == format!("{}.", fqdn.trim_end_matches('.'))
                        && set["type"] == "TXT"
                })
            })
            .cloned())
    }

    async fn google_change(
        &self,
        old: Option<Value>,
        new: Option<Value>,
        token: &str,
    ) -> Result<(), VaelwayError> {
        let additions: Vec<_> = new.into_iter().collect();
        let deletions: Vec<_> = old.into_iter().collect();
        json_response(
            self.client
                .post(format!("{}/changes", self.google_base()))
                .bearer_auth(token)
                .json(&json!({"additions":additions,"deletions":deletions})),
        )
        .await?;
        Ok(())
    }

    async fn google_present(
        &self,
        record: &Dns01Record,
    ) -> Result<Dns01PresentHandle, VaelwayError> {
        let _lock = self.mutation.lock().await;
        let token = self.bearer().await?;
        let old = self.google_get(&record.fqdn, token.expose()).await?;
        let mut values = old
            .as_ref()
            .and_then(|v| v["rrdatas"].as_array())
            .cloned()
            .unwrap_or_default();
        let value = Value::String(format!("\"{}\"", record.value));
        if !values.contains(&value) {
            values.push(value);
        }
        let ttl = old
            .as_ref()
            .and_then(|v| v["ttl"].as_u64())
            .unwrap_or(u64::from(record.ttl));
        let new =
            json!({"name":format!("{}.",record.fqdn),"type":"TXT","ttl":ttl,"rrdatas":values});
        self.google_change(old, Some(new), token.expose()).await?;
        Ok(handle(record, None, None))
    }

    async fn google_cleanup(&self, h: &Dns01PresentHandle) -> Result<(), VaelwayError> {
        let _lock = self.mutation.lock().await;
        let token = self.bearer().await?;
        let Some(old) = self.google_get(&h.fqdn, token.expose()).await? else {
            return Ok(());
        };
        let mut new = old.clone();
        let values = new["rrdatas"]
            .as_array_mut()
            .ok_or_else(|| error("invalid Google TXT rrset"))?;
        let count = values.len();
        values.retain(|value| value != &Value::String(format!("\"{}\"", h.value)));
        if count == values.len() {
            return Ok(());
        }
        let new = if values.is_empty() { None } else { Some(new) };
        self.google_change(Some(old), new, token.expose()).await
    }
}

fn azure_precondition(request: RequestBuilder, old: &Value) -> RequestBuilder {
    if let Some(etag) = old.get("etag").and_then(Value::as_str) {
        request.header("if-match", etag)
    } else {
        request.header("if-none-match", "*")
    }
}

fn check_cloudflare(response: &Value) -> Result<(), VaelwayError> {
    if response["success"] == true {
        Ok(())
    } else {
        Err(error("Cloudflare API reported failure"))
    }
}
fn check_porkbun(response: &Value) -> Result<(), VaelwayError> {
    if response["status"] == "SUCCESS" {
        Ok(())
    } else {
        Err(error("Porkbun API reported failure"))
    }
}
fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    xml.split_once(&format!("<{tag}>"))?
        .1
        .split_once(&format!("</{tag}>"))
        .map(|(value, _)| value)
}
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Borrowed AWS credentials; debug output deliberately excludes all credentials.
pub struct AwsCredentials<'a> {
    /// AWS access key ID.
    pub access_key_id: &'a str,
    /// AWS secret access key.
    pub secret_access_key: &'a str,
    /// Optional STS session token.
    pub session_token: Option<&'a str>,
}

impl std::fmt::Debug for AwsCredentials<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AwsCredentials([REDACTED])")
    }
}

/// Signs an AWS request deterministically. `timestamp` is UTC `YYYYMMDDTHHMMSSZ`.
/// Returns all required headers, including Authorization and an optional STS token.
pub fn sign_aws_sigv4(
    method: &Method,
    url: &str,
    payload: &[u8],
    credentials: &AwsCredentials<'_>,
    region: &str,
    service: &str,
    timestamp: &str,
) -> Result<BTreeMap<String, String>, VaelwayError> {
    if timestamp.len() != 16 || !timestamp.is_ascii() {
        return Err(error("invalid SigV4 timestamp"));
    }
    let date = &timestamp[..8];
    let url = Url::parse(url).map_err(|_| error("invalid AWS endpoint"))?;
    let host = url
        .host_str()
        .ok_or_else(|| error("AWS endpoint missing host"))?;
    let host = url
        .port()
        .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
    let hash = hex(&Sha256::digest(payload));
    let mut headers = BTreeMap::from([
        ("host".into(), host),
        ("x-amz-content-sha256".into(), hash.clone()),
        ("x-amz-date".into(), timestamp.into()),
    ]);
    if let Some(token) = credentials.session_token {
        headers.insert("x-amz-security-token".into(), token.into());
    }
    let canonical_headers = headers.iter().fold(String::new(), |mut out, (key, value)| {
        let _ = writeln!(
            out,
            "{key}:{}",
            value.split_whitespace().collect::<Vec<_>>().join(" ")
        );
        out
    });
    let signed_headers = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let mut query: Vec<_> = url
        .query_pairs()
        .map(|(k, v)| (segment(&k), segment(&v)))
        .collect();
    query.sort();
    let query = query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical = format!(
        "{}\n{}\n{query}\n{canonical_headers}\n{signed_headers}\n{hash}",
        method.as_str(),
        url.path()
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let secret = Zeroizing::new(format!("AWS4{}", credentials.secret_access_key));
    let date_key = Zeroizing::new(mac(secret.as_bytes(), date.as_bytes()));
    let region_key = Zeroizing::new(mac(date_key.as_ref(), region.as_bytes()));
    let service_key = Zeroizing::new(mac(region_key.as_ref(), service.as_bytes()));
    let signing_key = Zeroizing::new(mac(service_key.as_ref(), b"aws4_request"));
    let signature = hex(&mac(signing_key.as_ref(), to_sign.as_bytes()));
    headers.insert("authorization".into(), format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}", credentials.access_key_id));
    Ok(headers)
}

fn mac(key: &[u8], value: &[u8]) -> [u8; 32] {
    let mut hmac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key size");
    hmac.update(value);
    hmac.finalize().into_bytes().into()
}
fn hex(value: &[u8]) -> String {
    use std::fmt::Write as _;
    value
        .iter()
        .fold(String::with_capacity(value.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}
fn aws_encode(value: &[u8]) -> String {
    use std::fmt::Write as _;
    value.iter().fold(String::new(), |mut out, &byte| {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
        out
    })
}
