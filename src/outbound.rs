//! Bounded, verified HTTPS transport for the protocol library's relying-party side.
//!
//! Redirects are never followed: even a 307 could forward an authorization code,
//! PKCE verifier or client secret to a different endpoint. Errors omit remote bodies.
use grindvakt::{Error, HttpClient, HttpFetchResponse, Result};
use std::{io::Read, path::Path, sync::Arc, time::Duration};

const MAX_BODY: usize = 1024 * 1024;

/// Construct a protocol client, optionally extending normal trust with a PEM CA bundle.
/// The CA path is operator configuration, never a request-controlled filename.
pub fn client(ca_file: Option<&Path>) -> anyhow::Result<Arc<dyn HttpClient>> {
    let bytes = if let Some(path) = ca_file {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(65537)
            .read_to_end(&mut bytes)?;
        Some(bytes)
    } else {
        None
    };
    client_with_ca_pem(bytes.as_deref())
}

/// Construct the same bounded client from public CA material supplied by a trust administrator.
/// No request-selected local path is opened by this variant.
pub fn client_with_ca_pem(ca_pem: Option<&[u8]>) -> anyhow::Result<Arc<dyn HttpClient>> {
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .read_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("dgp/", env!("CARGO_PKG_VERSION")));
    if let Some(bytes) = ca_pem {
        anyhow::ensure!(bytes.len() <= 65536, "CA bundle exceeds 64 KiB");
        let roots = reqwest::Certificate::from_pem_bundle(bytes)?;
        anyhow::ensure!(
            !roots.is_empty() && roots.len() <= 32,
            "CA bundle must contain 1 to 32 certificates"
        );
        for root in roots {
            builder = builder.add_root_certificate(root);
        }
    }
    Ok(Arc::new(BoundedClient(builder.build()?)))
}

/// This wrapper intentionally has no Debug implementation containing request state.
struct BoundedClient(reqwest::Client);
impl BoundedClient {
    /// Reject excessive declared or streamed lengths before extending the body buffer.
    async fn execute(&self, request: reqwest::RequestBuilder) -> Result<HttpFetchResponse> {
        let mut response = request
            .send()
            .await
            .map_err(|_| Error::Internal("upstream HTTPS request failed".into()))?;
        if response
            .content_length()
            .is_some_and(|size| size > MAX_BODY as u64)
        {
            return Err(Error::Internal("upstream response exceeds 1 MiB".into()));
        }
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let headers = response
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_owned(), v.to_owned()))
            })
            .collect();
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| Error::Internal("upstream response could not be read".into()))?
        {
            if chunk.len() > MAX_BODY.saturating_sub(body.len()) {
                return Err(Error::Internal("upstream response exceeds 1 MiB".into()));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpFetchResponse {
            status,
            body,
            content_type,
            headers,
        })
    }
}
#[async_trait::async_trait]
impl HttpClient for BoundedClient {
    async fn get(&self, url: &str) -> Result<HttpFetchResponse> {
        self.execute(self.0.get(url)).await
    }
    async fn post_form(
        &self,
        url: &str,
        form: &[(String, String)],
        headers: &[(String, String)],
    ) -> Result<HttpFetchResponse> {
        let mut request = self.0.post(url).form(form);
        for (name, value) in headers {
            request = request.header(name.as_str(), value.as_str());
        }
        self.execute(request).await
    }
    async fn get_with_headers(
        &self,
        url: &str,
        headers: &[(String, String)],
    ) -> Result<HttpFetchResponse> {
        let mut request = self.0.get(url);
        for (name, value) in headers {
            request = request.header(name.as_str(), value.as_str());
        }
        self.execute(request).await
    }
}
