use std::fmt::Write;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

use super::caller::{client_ip, xfcc_cn, xfcc_hash};
use super::{AuthzDecision, DenyReason};
use crate::app::AppState;

pub async fn check(State(app): State<AppState>, uri: Uri, headers: HeaderMap) -> Response {
    if !app.can_admit() {
        tracing::error!(age = ?app.db.admission_age(), "refusing checks: the state could not be reloaded");
        return (StatusCode::SERVICE_UNAVAILABLE, "tegata state is stale").into_response();
    }
    let xfcc = headers.get("x-forwarded-client-cert").and_then(|v| v.to_str().ok());
    let hash = xfcc.and_then(xfcc_hash);
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|ua| ua.chars().take(256).collect());
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| uri.authority().map(axum::http::uri::Authority::as_str));
    let ip = client_ip(&headers, app.settings.trusted_hops);
    match app.authorize(hash.as_deref(), host, ip.clone(), user_agent.clone()).await {
        AuthzDecision::AllowUnknown => {
            tracing::info!(
                fingerprint = hash.as_deref().unwrap_or_default(),
                cn = ?xfcc.and_then(xfcc_cn),
                ?host,
                ?ip,
                ?user_agent,
                "allowed an unknown certificate"
            );
            with_groups(StatusCode::OK.into_response(), &[])
        }
        AuthzDecision::Allow { device, groups } => {
            let mut resp = with_groups(StatusCode::OK.into_response(), &groups);
            if !device.is_empty() {
                match HeaderValue::from_str(&header_safe(&device)) {
                    Ok(value) => {
                        resp.headers_mut().insert("x-tegata-device", value);
                    }
                    Err(err) => tracing::warn!(%device, %err, "x-tegata-device left out"),
                }
            }
            resp
        }
        AuthzDecision::Deny(reason) => denied_page(&reason),
    }
}

/// Always sent, empty when there are none, so the gateway replaces whatever else is there.
fn with_groups(mut resp: Response, groups: &[String]) -> Response {
    let value = HeaderValue::from_str(&groups.join(",")).unwrap_or_else(|err| {
        tracing::warn!(?groups, %err, "x-tegata-groups left empty");
        HeaderValue::from_static("")
    });
    resp.headers_mut().insert("x-tegata-groups", value);
    resp
}

/// Percent-encodes `%` and every byte outside printable ASCII, so any name fits a header.
fn header_safe(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for byte in name.bytes() {
        if (0x20..0x7f).contains(&byte) && byte != b'%' {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Envoy relays this to the browser as is, so a refusal reads as one.
fn denied_page(reason: &DenyReason) -> Response {
    let fact = |k: &str, v: &str| format!("<dt>{k}</dt><dd>{}</dd>", html_escape(v));
    let (title, detail, facts, hint) = match reason {
        DenyReason::NotAllowed { device, host } => (
            "This device is not allowed on this app",
            "This device shares no group with the app.",
            fact("Device", device) + &fact("App", host),
            "<strong>Need access?</strong> Give the device one of the app's groups, or the app \
             one of the device's groups, from tegata's Apps page.",
        ),
        DenyReason::NoLongerValid { device } => (
            "This certificate no longer works",
            "It was revoked, replaced by a newer one, or has expired.",
            fact("Device", device),
            "<strong>Fix it:</strong> remove this certificate from the device and install the \
             device's current one (Rotate in tegata gives a fresh install link).",
        ),
        DenyReason::Unknown => (
            "Unknown certificate",
            "The certificate this device presented was not issued for any registered device.",
            String::new(),
            "<strong>Fix it:</strong> enroll the device in tegata and install its own certificate.",
        ),
        DenyReason::NoCertificate => (
            "Client certificate required",
            "This site only answers devices that present a client certificate.",
            String::new(),
            "<strong>Fix it:</strong> enroll the device in tegata and install its certificate.",
        ),
    };
    let body = include_str!("denied.html")
        .replace("{{TITLE}}", title)
        .replace("{{DETAIL}}", detail)
        .replace("{{FACTS}}", &facts)
        .replace("{{HINT}}", hint);
    let mut resp = (StatusCode::FORBIDDEN, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_names_always_fit_a_header() {
        assert_eq!(header_safe("Zoe's phone"), "Zoe's phone");
        assert_eq!(header_safe("iPhone de Zoé"), "iPhone de Zo%C3%A9");
        assert_eq!(header_safe("100%"), "100%25");
        assert_eq!(header_safe("太郎"), "%E5%A4%AA%E9%83%8E");
        for name in ["iPhone de Zoé", "太郎のPixel", "tab\tname"] {
            assert!(HeaderValue::from_str(&header_safe(name)).is_ok(), "{name}");
        }
    }

    #[tokio::test]
    async fn refusals_explain_themselves() {
        use http_body_util::BodyExt;
        let resp = denied_page(&DenyReason::NotAllowed {
            device: "<tablet>".into(),
            host: "nas.example.com".into(),
        });
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/html; charset=utf-8");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains("&lt;tablet&gt;") && !body.contains("<tablet>"));
        assert!(body.contains("nas.example.com"));
        assert!(!body.contains("{{"), "every placeholder is filled");
    }
}
