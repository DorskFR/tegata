use crate::error::{ApiError, ApiResult};

/// Lowercase host without port or trailing dot, or `None` when it is not a hostname.
pub fn normalize_host(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let host = if raw.starts_with('[') {
        return None;
    } else {
        raw.rsplit_once(':')
            .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
            .map_or(raw, |(h, _)| h)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let valid = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    valid.then_some(host)
}

/// Lowercase, deduplicated, sorted group names of letters, digits, `-` and `_`.
pub fn clean_groups(raw: &[String]) -> ApiResult<Vec<String>> {
    let mut groups = Vec::new();
    for g in raw {
        let g = g.trim().to_lowercase();
        if g.is_empty() {
            continue;
        }
        if g.len() > 32 || !g.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(ApiError::bad_request(format!(
                "group {g:?} must be up to 32 letters, digits, - or _"
            )));
        }
        if !groups.contains(&g) {
            groups.push(g);
        }
    }
    groups.sort();
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(normalize_host("App.Example.com:443").as_deref(), Some("app.example.com"));
        assert_eq!(normalize_host("app.example.com.").as_deref(), Some("app.example.com"));
        assert_eq!(normalize_host("localhost").as_deref(), Some("localhost"));
        assert_eq!(normalize_host("[::1]:80"), None);
        assert_eq!(normalize_host("bad_host"), None);
        assert_eq!(normalize_host("-x.example.com"), None);
        assert_eq!(normalize_host(""), None);
    }

    #[test]
    fn groups() {
        for joined in ["x,admin", "x admin", "x;admin", "x\nadmin", "ádmin"] {
            assert!(clean_groups(&[joined.into()]).is_err(), "{joined:?} would pass for two");
        }
        let raw = ["Family".to_owned(), " admin ".to_owned(), "family".to_owned(), String::new()];
        assert_eq!(clean_groups(&raw).unwrap(), ["admin", "family"]);
        assert!(clean_groups(&["a b".to_owned()]).is_err());
    }
}
