//! Bounded Admin API transport. Never retry mutations or forward tokens on redirects.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::{Method, Url};
use serde_json::Value;

#[derive(Debug)]
pub(crate) struct Client {
    http: reqwest::Client,
    base: Url,
    token: Option<String>,
}

impl Client {
    pub(crate) fn new(args: &crate::cli::Cli) -> Result<Self> {
        let base = Url::parse(&args.admin_url).context("invalid --admin-url")?;
        anyhow::ensure!(
            matches!(base.scheme(), "http" | "https")
                && base.host_str().is_some()
                && base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "--admin-url must be an HTTP(S) URL without credentials, query or fragment"
        );
        Ok(Self {
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(120))
                .build()?,
            base,
            token: args.token.clone(),
        })
    }

    pub(crate) async fn get(&self, path: &[&str], query: &[(String, String)]) -> Result<Value> {
        self.request(Method::GET, path, query, None).await
    }

    pub(crate) async fn post(&self, path: &[&str], body: Value) -> Result<Value> {
        self.request(Method::POST, path, &[], Some(body)).await
    }

    pub(crate) async fn delete(&self, path: &[&str], query: &[(String, String)]) -> Result<Value> {
        self.request(Method::DELETE, path, query, None).await
    }

    async fn request(
        &self,
        method: Method,
        path: &[&str],
        query: &[(String, String)],
        body: Option<Value>,
    ) -> Result<Value> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("invalid Admin base URL"))?
            .pop_if_empty()
            .extend(["api", "v1"])
            .extend(path);
        if !query.is_empty() {
            url.query_pairs_mut()
                .extend_pairs(query.iter().map(|(key, value)| (key, value)));
        }
        let mut request = self.http.request(method, url);
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.map_err(|error| {
            // Do not include URLs (or credentials) in transport errors.
            anyhow::anyhow!("Admin API transport failed: {}", error.without_url())
        })?;
        let status = response.status();
        let body = response.text().await?;
        if !status.is_success() {
            bail!("Admin API HTTP {status}: {body}");
        }
        serde_json::from_str(&body).context("Admin API returned invalid JSON")
    }
}
