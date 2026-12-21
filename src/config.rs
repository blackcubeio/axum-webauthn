//! Where the passkeys belong: the relying party identifier and the origin, from the configuration or from the request,
//! the timeout of the authenticator, the lifetime of a challenge.

use axum::http::HeaderMap;
use axum::http::header::HOST;

/// The time left to the holder to use the authenticator, in milliseconds.
pub const DEFAULT_TIMEOUT: u64 = 60_000;

/// How long an issued challenge stays valid, in seconds.
pub const DEFAULT_CHALLENGE_TTL: u64 = 120;

/// The configuration of the ceremonies — the `WebauthnConfig` of `blackcube/webauthn`. The length of a challenge is
/// not one of its settings here: `webauthn-rs-core` draws 32 bytes, the default of the other ports.
#[derive(Debug, Clone)]
pub struct WebauthnConfig {
    /// The relying party identifier (`example.com`); `None` reads the `Host` header of the request.
    pub rp_id: Option<String>,
    /// The origin the browser signs (`https://example.com`); `None` builds it from the `Host` header of the request.
    pub origin: Option<String>,
    /// The time left to the holder to use the authenticator, in milliseconds: the authenticator applies it.
    pub timeout: u64,
    /// How long an issued challenge stays valid, in seconds: the time of the ceremony and of the round trip.
    pub challenge_ttl: u64,
}

impl Default for WebauthnConfig {
    fn default() -> WebauthnConfig {
        WebauthnConfig {
            rp_id: None,
            origin: None,
            timeout: DEFAULT_TIMEOUT,
            challenge_ttl: DEFAULT_CHALLENGE_TTL,
        }
    }
}

impl WebauthnConfig {
    /// The relying party identifier: the configured one, else the host of the request without its port, else
    /// `localhost`.
    pub fn rp_id(&self, headers: &HeaderMap) -> String {
        match (&self.rp_id, self.host_of(headers)) {
            (Some(rp_id), _) => rp_id.clone(),
            (None, Some(host)) => match host.rsplit_once(':') {
                Some((name, port)) if port.chars().all(|character| character.is_ascii_digit()) => name.to_string(),
                _ => host,
            },
            (None, None) => "localhost".to_string(),
        }
    }

    /// The origin the browser signs and the verification compares: the configured one (without its trailing `/`),
    /// else `https://` and the host of the request, else `https://` and the relying party identifier. axum does not
    /// tell the scheme of the request: behind a proxy that serves plain http, configure the origin.
    pub fn origin(&self, headers: &HeaderMap) -> String {
        match (&self.origin, self.host_of(headers)) {
            (Some(origin), _) => origin.trim_end_matches('/').to_string(),
            (None, Some(host)) => format!("https://{host}"),
            (None, None) => format!("https://{}", self.rp_id(headers)),
        }
    }

    /// The `Host` header of the request, `None` when it is absent or empty.
    pub fn host_of(&self, headers: &HeaderMap) -> Option<String> {
        headers
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .filter(|host| host.is_empty() == false)
            .map(str::to_string)
    }
}
