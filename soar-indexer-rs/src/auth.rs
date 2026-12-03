//! Autentikasi HTTP Basic constant-time untuk soar-indexer-rs.

use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::json;
use subtle::ConstantTimeEq;

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub username: String,
    pub password: String,
}

impl AuthConfig {
    pub fn is_enabled(&self) -> bool {
        !self.password.is_empty()
    }

    pub fn verify_basic_header(&self, auth_header: Option<&HeaderValue>) -> bool {
        if !self.is_enabled() {
            return true;
        }
        let Some(hv) = auth_header else {
            return false;
        };
        let Ok(raw) = hv.to_str() else {
            return false;
        };
        let Some((scheme, rest)) = raw.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }
        let Ok(decoded_bytes) = STANDARD.decode(rest.trim()) else {
            return false;
        };
        let Ok(creds) = std::str::from_utf8(&decoded_bytes) else {
            return false;
        };
        let Some((user, pass)) = creds.split_once(':') else {
            return false;
        };
        ct_str_eq(user, &self.username) && ct_str_eq(pass, &self.password)
    }
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub async fn basic_auth_middleware(
    State(auth): State<AuthConfig>,
    req: Request,
    next: Next,
) -> Response {
    if !auth.verify_basic_header(req.headers().get(header::AUTHORIZATION)) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"soar-indexer-rs\"")],
            Json(json!({ "error": "unauthorized", "status": 401 })),
        )
            .into_response();
    }
    next.run(req).await
}

pub fn is_loopback_bind(bind: &str) -> bool {
    let host = bind
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| bind.rsplit_once(':').map(|(h, _)| h).unwrap_or(bind));
    host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "::1"
}
