use axum::http::HeaderMap;

/// The `Hash` (SHA-256 of the DER certificate) from the last element of an
/// `x-forwarded-client-cert` header.
pub fn xfcc_hash(header: &str) -> Option<String> {
    xfcc_field(header, "hash")
}

/// The subject CN from the last element of an `x-forwarded-client-cert` header.
pub fn xfcc_cn(header: &str) -> Option<String> {
    let subject = xfcc_field(header, "subject")?;
    subject.split(',').find_map(|rdn| {
        let (key, value) = rdn.split_once('=')?;
        key.trim().eq_ignore_ascii_case("cn").then(|| value.trim().to_owned())
    })
}

fn xfcc_field(header: &str, name: &str) -> Option<String> {
    let element = split_outside_quotes(header, ',').into_iter().last()?;
    split_outside_quotes(element, ';').into_iter().find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim().trim_matches('"').to_owned())
    })
}

fn split_outside_quotes(s: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in s.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => quoted = !quoted,
            c if c == sep && !quoted => {
                parts.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

/// Envoy appends the peer it saw to `X-Forwarded-For`; anything before it is whatever the
/// client sent, so the address is counted from the end.
pub fn client_ip(headers: &HeaderMap, trusted_hops: usize) -> Option<String> {
    let external = headers.get("x-envoy-external-address").and_then(|v| v.to_str().ok());
    external.map(str::to_owned).or_else(|| forwarded_ip(headers, trusted_hops))
}

/// Only the `X-Forwarded-For` hop, which a client cannot choose; Envoy leaves
/// `x-envoy-external-address` from internal clients as sent.
pub fn forwarded_ip(headers: &HeaderMap, trusted_hops: usize) -> Option<String> {
    let value = headers.get("x-forwarded-for")?.to_str().ok()?;
    let entries: Vec<&str> = value.split(',').map(str::trim).collect();
    let at = entries.len().checked_sub(1 + trusted_hops)?;
    Some(entries[at].to_owned()).filter(|ip| !ip.is_empty())
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn parses_xfcc() {
        assert_eq!(
            xfcc_hash(r#"Hash=AbC123;Subject="CN=a,O=b;c";URI=spiffe://x"#).as_deref(),
            Some("AbC123")
        );
        assert_eq!(
            xfcc_hash(r#"By=x;Hash=first,By=y;Hash=second;Subject="CN=q""#).as_deref(),
            Some("second")
        );
        assert_eq!(xfcc_hash(r#"Subject="CN=no hash""#), None);
        assert_eq!(xfcc_hash(""), None);
    }

    #[test]
    fn parses_xfcc_cn() {
        assert_eq!(
            xfcc_cn(r#"Hash=ab;Subject="O=example.org,CN=uploader""#).as_deref(),
            Some("uploader")
        );
        assert_eq!(
            xfcc_cn(r#"By=x;Subject="CN=first",Hash=ab;Subject="C=JP,O=example,CN=app.example.org,emailAddress=a@b""#)
                .as_deref(),
            Some("app.example.org")
        );
        assert_eq!(xfcc_cn("Hash=ab"), None);
        assert_eq!(xfcc_cn(r#"Hash=ab;Subject="O=no cn""#), None);
    }

    #[test]
    fn the_forwarded_ip_ignores_the_envoy_external_address() {
        let mut h = HeaderMap::new();
        h.insert("x-envoy-external-address", HeaderValue::from_static("192.0.2.1"));
        h.insert("x-forwarded-for", HeaderValue::from_static("192.0.2.1, 203.0.113.7"));
        assert_eq!(client_ip(&h, 0).as_deref(), Some("192.0.2.1"));
        assert_eq!(forwarded_ip(&h, 0).as_deref(), Some("203.0.113.7"));
        h.remove("x-forwarded-for");
        assert_eq!(forwarded_ip(&h, 0), None);
    }

    #[test]
    fn client_ip_is_counted_from_the_end() {
        let xff = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", HeaderValue::from_str(v).unwrap());
            h
        };
        let spoofed = xff("198.51.100.1, 203.0.113.7");
        assert_eq!(client_ip(&spoofed, 0).as_deref(), Some("203.0.113.7"));
        assert_eq!(client_ip(&spoofed, 1).as_deref(), Some("198.51.100.1"));
        assert_eq!(client_ip(&spoofed, 2), None);
        assert_eq!(client_ip(&xff("203.0.113.7"), 0).as_deref(), Some("203.0.113.7"));
    }
}
