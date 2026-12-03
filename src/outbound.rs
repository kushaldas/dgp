//! Bounded, verified HTTPS transport for the protocol library's relying-party side.
//!
//! Redirects are never followed: even a 307 could forward an authorization code,
//! PKCE verifier or client secret to a different endpoint. Errors omit remote bodies.
//!
//! Server-side clients refuse destinations that are not publicly routable. The
//! check runs after DNS resolution, on the exact addresses used to connect, so a
//! remote party that controls a `jwks_uri`, `sector_identifier_uri` or entity
//! identifier cannot point the directory at loopback, link-local or private
//! services. Set `DGP_OUTBOUND_ALLOW_PRIVATE_NETWORKS=true` only for deployments
//! whose trust anchors or upstream providers are deliberately on private networks.
use grindvakt::{Error, HttpClient, HttpFetchResponse, Result};
use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    path::Path,
    sync::{Arc, OnceLock},
    time::Duration,
};

const MAX_BODY: usize = 1024 * 1024;
const ALLOW_PRIVATE_ENV: &str = "DGP_OUTBOUND_ALLOW_PRIVATE_NETWORKS";

/// Read the operator's explicit private-network escape hatch once per process.
fn private_networks_allowed() -> bool {
    static ALLOWED: OnceLock<bool> = OnceLock::new();
    *ALLOWED.get_or_init(|| {
        std::env::var(ALLOW_PRIVATE_ENV)
            .is_ok_and(|value| matches!(value.trim(), "1" | "true" | "yes"))
    })
}

/// Return whether an address is outside the globally routable unicast space.
///
/// Embedded IPv4 forms (mapped, compatible and NAT64) are checked as IPv4.
fn non_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => non_public_v4(address),
        IpAddr::V6(address) => non_public_v6(address),
    }
}

fn non_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    a == 0 // "this network"
        || a == 10
        || a == 127
        || (a == 100 && (64..128).contains(&b)) // shared address space (CGNAT)
        || (a == 169 && b == 254) // link-local, including cloud metadata
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 0 && c == 0) // IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // documentation
        || (a == 192 && b == 168)
        || (a == 198 && (18..20).contains(&b)) // benchmarking
        || (a == 198 && b == 51 && c == 100) // documentation
        || (a == 203 && b == 0 && c == 113) // documentation
        || a >= 224 // multicast, reserved and broadcast
}

fn non_public_v6(address: Ipv6Addr) -> bool {
    let s = address.segments();
    if let Some(mapped) = address.to_ipv4_mapped() {
        return non_public_v4(mapped);
    }
    // NAT64 well-known prefix and the deprecated IPv4-compatible form.
    if (s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4]) || s[..6] == [0; 6] {
        let embedded = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return address.is_unspecified() || address.is_loopback() || non_public_v4(embedded);
    }
    (s[0] & 0xfe00) == 0xfc00 // unique local
        || (s[0] & 0xffc0) == 0xfe80 // link-local
        || (s[0] & 0xffc0) == 0xfec0 // deprecated site-local
        || (s[0] & 0xff00) == 0xff00 // multicast
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x0100 && s[1..4] == [0; 3]) // discard-only
}

/// DNS resolver that drops every non-public address before reqwest connects.
///
/// Because the filtered addresses are the ones used for the connection, a
/// hostname cannot pass a check and then rebind to an internal address.
struct PublicResolver;
impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addresses: Vec<SocketAddr> =
                tokio::task::spawn_blocking(move || (host.as_str(), 0).to_socket_addrs())
                    .await??
                    .filter(|address| !non_public(address.ip()))
                    .collect();
            if addresses.is_empty() {
                return Err("destination is not publicly routable".into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Construct a protocol client, optionally extending normal trust with a PEM CA bundle.
/// The CA path is operator configuration, never a request-controlled filename.
///
/// This variant serves operator-run tools whose single issuer is chosen on the
/// command line, so it may reach private addresses such as a local test issuer.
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
    build(bytes.as_deref(), true)
}

/// Construct the same bounded client from public CA material supplied by a trust administrator.
/// No request-selected local path is opened by this variant.
///
/// Server-side fetches use this client. Non-public destinations are refused
/// unless `DGP_OUTBOUND_ALLOW_PRIVATE_NETWORKS` is explicitly enabled.
pub fn client_with_ca_pem(ca_pem: Option<&[u8]>) -> anyhow::Result<Arc<dyn HttpClient>> {
    build(ca_pem, private_networks_allowed())
}

fn build(ca_pem: Option<&[u8]>, allow_private: bool) -> anyhow::Result<Arc<dyn HttpClient>> {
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
    if !allow_private {
        builder = builder.dns_resolver(Arc::new(PublicResolver));
    }
    Ok(Arc::new(BoundedClient {
        http: builder.build()?,
        allow_private,
    }))
}

/// This wrapper intentionally has no Debug implementation containing request state.
struct BoundedClient {
    http: reqwest::Client,
    allow_private: bool,
}
impl BoundedClient {
    /// Refuse literal non-public addresses, which reqwest connects to without DNS.
    fn request(&self, method: reqwest::Method, url: &str) -> Result<reqwest::RequestBuilder> {
        if !self.allow_private {
            let parsed =
                url::Url::parse(url).map_err(|_| Error::Internal("invalid upstream URL".into()))?;
            let literal = match parsed.host() {
                Some(url::Host::Ipv4(address)) => Some(IpAddr::V4(address)),
                Some(url::Host::Ipv6(address)) => Some(IpAddr::V6(address)),
                _ => None,
            };
            if literal.is_some_and(non_public) {
                return Err(Error::Internal(
                    "upstream destination is not publicly routable".into(),
                ));
            }
        }
        Ok(self.http.request(method, url))
    }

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
        self.execute(self.request(reqwest::Method::GET, url)?).await
    }
    async fn post_form(
        &self,
        url: &str,
        form: &[(String, String)],
        headers: &[(String, String)],
    ) -> Result<HttpFetchResponse> {
        let mut request = self.request(reqwest::Method::POST, url)?.form(form);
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
        let mut request = self.request(reqwest::Method::GET, url)?;
        for (name, value) in headers {
            request = request.header(name.as_str(), value.as_str());
        }
        self.execute(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::dns::Resolve;
    use std::str::FromStr;

    #[test]
    fn non_public_addresses_are_refused() {
        for value in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "100::1",
        ] {
            assert!(non_public(value.parse().unwrap()), "{value}");
        }
    }

    #[test]
    fn public_addresses_are_permitted() {
        for value in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.0.1.1",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert!(!non_public(value.parse().unwrap()), "{value}");
        }
    }

    #[tokio::test]
    async fn resolver_drops_loopback_names() {
        let resolved = PublicResolver
            .resolve(reqwest::dns::Name::from_str("localhost").unwrap())
            .await;
        assert!(resolved.is_err());
    }

    #[tokio::test]
    async fn literal_private_destinations_fail_before_connecting() {
        let client = build(None, false).unwrap();
        for url in [
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://169.254.169.254/latest",
            "https://10.0.0.1:8443/jwks",
        ] {
            let error = client.get(url).await.expect_err(url).to_string();
            assert!(error.contains("not publicly routable"), "{url}: {error}");
        }
        let error = client
            .post_form("https://192.168.0.1/token", &[], &[])
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("not publicly routable"));
    }

    #[tokio::test]
    async fn explicit_private_mode_skips_the_filter() {
        let client = build(None, true).unwrap();
        // The request is attempted (and fails to connect or verify) rather
        // than being refused by destination policy.
        let error = client
            .get("https://127.0.0.1:9/")
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("not publicly routable"), "{error}");
    }
}
