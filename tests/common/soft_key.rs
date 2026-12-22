/// A software ES256 authenticator answering like a synced passkey.
pub struct SoftKey {
    key: p256::ecdsa::SigningKey,
    credential: [u8; 16],
    handle: Option<Vec<u8>>,
    pub counter: u32,
    pub backed_up: bool,
}

const FLAGS: u8 = 0x01 | 0x04 | 0x08;
const BACKED_UP: u8 = 0x10;

fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

impl SoftKey {
    pub fn new(seed: u8) -> Self {
        Self {
            key: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(),
            credential: [seed; 16],
            handle: None,
            counter: 0,
            backed_up: true,
        }
    }

    fn auth_data(&self, options: &serde_json::Value, flags: u8) -> Vec<u8> {
        use sha2::Digest;
        let rp = options["rpId"].as_str().or_else(|| options["rp"]["id"].as_str()).unwrap();
        let mut auth = sha2::Sha256::digest(rp.as_bytes()).to_vec();
        auth.push(if self.backed_up { flags | BACKED_UP } else { flags });
        auth.extend(self.counter.to_be_bytes());
        auth
    }

    fn client_data(kind: &str, options: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "type": kind, "challenge": options["challenge"],
            "origin": "https://tegata.test", "crossOrigin": false,
        }))
        .unwrap()
    }

    pub fn register(&mut self, options: &serde_json::Value) -> serde_json::Value {
        use base64::Engine;
        use serde_cbor_2::Value as Cbor;
        let options = &options["publicKey"];
        self.handle = Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(options["user"]["id"].as_str().unwrap())
                .unwrap(),
        );
        let point = self.key.verifying_key().to_sec1_point(false);
        let cose = Cbor::Map(
            [
                (Cbor::Integer(1), Cbor::Integer(2)),
                (Cbor::Integer(3), Cbor::Integer(-7)),
                (Cbor::Integer(-1), Cbor::Integer(1)),
                (Cbor::Integer(-2), Cbor::Bytes(point.x().unwrap().to_vec())),
                (Cbor::Integer(-3), Cbor::Bytes(point.y().unwrap().to_vec())),
            ]
            .into_iter()
            .collect(),
        );
        let mut auth = self.auth_data(options, FLAGS | 0x40);
        auth.extend([0; 16]);
        auth.extend(16u16.to_be_bytes());
        auth.extend(self.credential);
        auth.extend(serde_cbor_2::to_vec(&cose).unwrap());
        let object = Cbor::Map(
            [
                (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
                (Cbor::Text("attStmt".into()), Cbor::Map(std::collections::BTreeMap::default())),
                (Cbor::Text("authData".into()), Cbor::Bytes(auth)),
            ]
            .into_iter()
            .collect(),
        );
        serde_json::json!({
            "id": b64(&self.credential), "rawId": b64(&self.credential), "type": "public-key",
            "response": {
                "attestationObject": b64(&serde_cbor_2::to_vec(&object).unwrap()),
                "clientDataJSON": b64(&Self::client_data("webauthn.create", options)),
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": { "credProps": { "rk": true } },
        })
    }

    pub fn sign(&self, options: &serde_json::Value) -> serde_json::Value {
        use p256::ecdsa::signature::Signer;
        use sha2::Digest;
        let options = &options["publicKey"];
        let auth = self.auth_data(options, FLAGS);
        let client = Self::client_data("webauthn.get", options);
        let mut signed = auth.clone();
        signed.extend(sha2::Sha256::digest(&client));
        let signature: p256::ecdsa::DerSignature = self.key.sign(&signed);
        serde_json::json!({
            "id": b64(&self.credential), "rawId": b64(&self.credential), "type": "public-key",
            "response": {
                "authenticatorData": b64(&auth),
                "clientDataJSON": b64(&client),
                "signature": b64(signature.as_bytes()),
                "userHandle": self.handle.as_deref().map(b64),
            },
            "clientExtensionResults": {},
        })
    }
}
