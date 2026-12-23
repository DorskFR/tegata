use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use anyhow::{Context, anyhow};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

use super::EnrollmentRecord;
use crate::util::sha256_hex;

const NONCE_LEN: usize = 12;

/// What a link hands out.
#[derive(Debug, PartialEq, Eq)]
pub struct Bundle {
    pub p12: Vec<u8>,
    pub mobileconfig: Vec<u8>,
}

/// The secret in an install link. It is not stored, so neither the state nor an older version
/// of it can open the bundle: the record is found by one hash of the token and encrypted with
/// another.
pub struct LinkToken<'a> {
    token: &'a str,
    id: String,
    /// Where tegata up to 0.14.6 filed a link, with the bundle as it is. Those versions don't
    /// find a sealed link and answer as for an expired one, instead of handing out ciphertext.
    unsealed_id: String,
}

fn derive(purpose: &str, token: &str) -> [u8; 32] {
    Sha256::new().chain_update(purpose).chain_update([0]).chain_update(token).finalize().into()
}

impl<'a> LinkToken<'a> {
    pub fn new(token: &'a str) -> Self {
        Self {
            token,
            id: hex::encode(derive("tegata install link", token)),
            unsealed_id: sha256_hex(token.as_bytes()),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn opens(&self, record: &EnrollmentRecord) -> bool {
        record.token_hash == self.id || record.token_hash == self.unsealed_id
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(&derive("tegata install bundle", self.token).into())
    }

    /// `field` and `serial` are bound to the ciphertext, so it only opens where it was put.
    pub fn seal(&self, field: &str, serial: &str, plain: &[u8]) -> anyhow::Result<String> {
        let nonce: [u8; NONCE_LEN] = rand::random();
        let aad = format!("{field}\0{serial}");
        let sealed = self
            .cipher()
            .encrypt(&nonce.into(), Payload { msg: plain, aad: aad.as_bytes() })
            .map_err(|_| anyhow!("sealing the {field} of a link failed"))?;
        Ok(STANDARD.encode([&nonce[..], &sealed].concat()))
    }

    fn unseal(&self, field: &str, serial: &str, stored: &str) -> anyhow::Result<Vec<u8>> {
        let stored = STANDARD.decode(stored)?;
        let (nonce, sealed) =
            stored.split_first_chunk::<NONCE_LEN>().context("sealed field too short")?;
        let nonce: &Nonce<Aes256Gcm> = nonce.into();
        let aad = format!("{field}\0{serial}");
        self.cipher()
            .decrypt(nonce, Payload { msg: sealed, aad: aad.as_bytes() })
            .map_err(|_| anyhow!("the stored {field} of a link does not open"))
    }

    pub fn open(&self, record: &EnrollmentRecord) -> anyhow::Result<Bundle> {
        if record.token_hash == self.unsealed_id {
            return Ok(Bundle {
                p12: STANDARD.decode(&record.p12_base64)?,
                mobileconfig: record.mobileconfig.clone().into_bytes(),
            });
        }
        Ok(Bundle {
            p12: self.unseal("p12", &record.serial, &record.p12_base64)?,
            mobileconfig: self.unseal("mobileconfig", &record.serial, &record.mobileconfig)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::*;

    fn record(token: &str, serial: &str) -> EnrollmentRecord {
        let link = LinkToken::new(token);
        EnrollmentRecord {
            token_hash: link.id().to_owned(),
            device_id: Uuid::nil(),
            device_name: "phone".into(),
            serial: serial.into(),
            p12_base64: link.seal("p12", serial, b"the key").unwrap(),
            mobileconfig: link.seal("mobileconfig", serial, b"<plist/>").unwrap(),
            expires_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn only_its_own_link_opens_a_bundle_and_only_where_it_was_put() {
        let sealed = record("token", "01:aa");
        let link = LinkToken::new("token");
        assert!(link.opens(&sealed));
        assert_eq!(
            link.open(&sealed).unwrap(),
            Bundle { p12: b"the key".to_vec(), mobileconfig: b"<plist/>".to_vec() }
        );

        let other = LinkToken::new("other");
        assert!(!other.opens(&sealed));
        assert!(other.open(&sealed).is_err(), "another key");

        let mut moved = record("token", "01:aa");
        moved.serial = "02:bb".into();
        assert!(link.open(&moved).is_err(), "another certificate");
        let mut swapped = record("token", "01:aa");
        std::mem::swap(&mut swapped.p12_base64, &mut swapped.mobileconfig);
        assert!(link.open(&swapped).is_err(), "another field");
        for broken in ["", "AAAA", "not base64", &STANDARD.encode([0; 40])] {
            let mut damaged = record("token", "01:aa");
            damaged.p12_base64 = broken.into();
            assert!(link.open(&damaged).is_err(), "{broken:?}");
        }
    }

    const TOKEN: &str = "kq3J0V5m8b1Zy7tQwE2rN4uX6sA9dF0gHhLlPpOoIiU";

    /// Computed outside this code. A change here would break every open link at the next update.
    #[test]
    fn links_stored_by_this_version_stay_readable() {
        let link = LinkToken::new(TOKEN);
        assert_eq!(link.id(), "c2bd4deabea5a71edceae0e359f1b6115164b1838e0b294a46f763543d6ff7bd");
        assert_eq!(
            hex::encode(derive("tegata install bundle", TOKEN)),
            "e383738be8c2e0f21014d8c49f9aeb0d348582709ed09ec5de4ee22cf2d31aeb"
        );
        let mut stored = record(TOKEN, "01:aa");
        stored.p12_base64 = "BwcHBwcHBwcHBwcH+rL31C9eM2e50VM9joY14181Kf994fw=".into();
        stored.mobileconfig = "CQkJCQkJCQkJCQkJ5ftE1yZhn1hgyr60Uak6n1tAGvmo3Gj/".into();
        assert_eq!(
            link.open(&stored).unwrap(),
            Bundle { p12: b"the key".to_vec(), mobileconfig: b"<plist/>".to_vec() }
        );
    }

    #[test]
    fn the_stored_record_gives_away_neither_token_nor_key() {
        let stored = serde_json::to_string(&record(TOKEN, "01:aa")).unwrap();
        let key = derive("tegata install bundle", TOKEN);
        for secret in [
            TOKEN.to_owned(),
            "the key".to_owned(),
            STANDARD.encode("the key"),
            "<plist/>".to_owned(),
            STANDARD.encode("<plist/>"),
            sha256_hex(TOKEN.as_bytes()),
            hex::encode(key),
            STANDARD.encode(key),
        ] {
            assert!(!stored.contains(&secret), "{secret}");
        }
        assert_ne!(
            record(TOKEN, "01:aa").p12_base64,
            record(TOKEN, "01:aa").p12_base64,
            "a fresh nonce each time"
        );
    }
}
