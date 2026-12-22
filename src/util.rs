use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use crate::clock::SharedClock;

pub fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Four groups of four lowercase letters: about 75 bits, easy to type on a phone.
pub fn password() -> String {
    const ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    let groups: Vec<String> = (0..4)
        .map(|_| {
            (0..4).map(|_| char::from(ALPHABET[rand::random_range(0..ALPHABET.len())])).collect()
        })
        .collect();
    groups.join("-")
}

/// Lowercase, colon separated hex, the form OpenBao uses for serial numbers.
pub fn format_serial(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

pub fn normalize_serial(serial: &str) -> String {
    let hex: String =
        serial.chars().filter(char::is_ascii_hexdigit).map(|c| c.to_ascii_lowercase()).collect();
    let trimmed = hex.trim_start_matches('0');
    let padded = if trimmed.len() % 2 == 1 { format!("0{trimmed}") } else { trimmed.to_owned() };
    hex::decode(&padded).map(|b| format_serial(&b)).unwrap_or(padded)
}

/// Attempts per client network, in fixed windows. Each address only ever blocks itself.
pub struct Attempts {
    max: u32,
    window: Duration,
    tracked: usize,
    clock: SharedClock,
    seen: Mutex<HashMap<Option<IpAddr>, (OffsetDateTime, u32)>>,
}

impl Attempts {
    pub fn new(clock: SharedClock) -> Self {
        Self::with_limits(clock, 10, Duration::minutes(15), 10_000)
    }

    pub fn with_limits(clock: SharedClock, max: u32, window: Duration, tracked: usize) -> Self {
        Self { max, window, tracked, clock, seen: Mutex::default() }
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, HashMap<Option<IpAddr>, (OffsetDateTime, u32)>> {
        self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn live(&self, since: OffsetDateTime) -> bool {
        self.clock.now() - since < self.window
    }

    pub fn blocked(&self, address: Option<IpAddr>) -> bool {
        let address = address.map(kagi::network);
        self.seen()
            .get(&address)
            .is_some_and(|(since, count)| self.live(*since) && *count >= self.max)
    }

    pub fn record(&self, address: Option<IpAddr>) {
        self.hit(address);
    }

    /// Counts an attempt and says whether it is within the limit. With too many addresses
    /// tracked, a new one is let through uncounted.
    pub fn hit(&self, address: Option<IpAddr>) -> bool {
        let address = address.map(kagi::network);
        let mut seen = self.seen();
        seen.retain(|_, (since, _)| self.live(*since));
        if seen.len() >= self.tracked && !seen.contains_key(&address) {
            return true;
        }
        let count = &mut seen.entry(address).or_insert_with(|| (self.clock.now(), 0)).1;
        *count = count.saturating_add(1);
        *count <= self.max
    }
}

/// Replaces `path` through a synced temp file, so a crash leaves either the old or the new
/// content. The file is created with `mode` on unix, never wider.
pub async fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let tmp = path.with_extension("tmp");
    let _ = tokio::fs::remove_file(&tmp).await;
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(&tmp).await?;
    file.write_all(bytes).await?;
    file.sync_all().await?;
    drop(file);
    tokio::fs::rename(&tmp, path).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_shape() {
        let p = password();
        assert_eq!(p.len(), 19);
        assert_eq!(p.split('-').count(), 4);
        assert!(p.chars().all(|c| c == '-' || c.is_ascii_lowercase()));
    }

    #[test]
    fn serials_normalize() {
        assert_eq!(normalize_serial("0A:0b:FF"), "0a:0b:ff");
        assert_eq!(normalize_serial("00:0a:0b"), "0a:0b");
        assert_eq!(normalize_serial("a0b"), "0a:0b");
    }

    #[test]
    fn attempts_block_an_address_until_the_window_passes() {
        let clock = crate::clock::FakeClock::starting_now();
        let attempts = Attempts::with_limits(clock.clone(), 2, Duration::minutes(15), 10);
        let (a, b) = (Some(IpAddr::from([192, 0, 2, 1])), Some(IpAddr::from([198, 51, 100, 1])));
        attempts.record(a);
        assert!(!attempts.blocked(a));
        attempts.record(a);
        assert!(attempts.blocked(a));
        assert!(!attempts.blocked(b), "an address only blocks itself");
        clock.advance(Duration::minutes(15));
        assert!(!attempts.blocked(a));
    }

    #[test]
    fn tokens_are_unique() {
        assert_ne!(random_token(), random_token());
        assert_eq!(random_token().len(), 43);
    }
}
