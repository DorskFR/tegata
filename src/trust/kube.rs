use std::collections::BTreeMap;

use anyhow::{Context, bail};
use async_trait::async_trait;
use reqwest::{Certificate, Client, StatusCode};
use serde_json::json;

use crate::backup::Shelf;

const SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// Whether the CRL first in `candidate` has a lower CRL number than the one first in
/// `published`, i.e. another replica already published a newer one.
pub fn older_crl(candidate: &str, published: &str) -> bool {
    let (Ok(candidate), Ok(published)) = (::pem::parse(candidate), ::pem::parse(published)) else {
        return false;
    };
    let parsed = (
        x509_parser::parse_x509_crl(candidate.contents()),
        x509_parser::parse_x509_crl(published.contents()),
    );
    let (Ok((_, candidate)), Ok((_, published))) = parsed else { return false };
    matches!((candidate.crl_number(), published.crl_number()), (Some(c), Some(p)) if c < p)
}

fn in_cluster(timeout: std::time::Duration) -> anyhow::Result<(Client, String)> {
    let host = std::env::var("KUBERNETES_SERVICE_HOST").context("not running in a cluster")?;
    let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
    let ca = std::fs::read(format!("{SA_DIR}/ca.crt")).context("reading cluster CA")?;
    let http = Client::builder()
        .tls_certs_only(Certificate::from_pem_bundle(&ca)?)
        .timeout(timeout)
        .build()?;
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    Ok((http, format!("https://{host}:{port}")))
}

/// One key of a Secret that has to exist already, so tegata needs no right to create any.
pub struct SecretShelf {
    http: Client,
    url: String,
    token: std::path::PathBuf,
}

const COPY_KEY: &str = "state";

impl SecretShelf {
    pub fn in_cluster(namespace: &str, name: &str) -> anyhow::Result<Self> {
        let (http, base) = in_cluster(std::time::Duration::from_secs(5))?;
        let url = format!("{base}/api/v1/namespaces/{namespace}/secrets/{name}");
        Ok(Self { http, url, token: format!("{SA_DIR}/token").into() })
    }

    async fn token(&self) -> anyhow::Result<String> {
        let token = tokio::fs::read_to_string(&self.token).await?;
        Ok(token.trim().to_owned())
    }
}

#[async_trait]
impl Shelf for SecretShelf {
    async fn get(&self) -> anyhow::Result<(Option<String>, String)> {
        let resp = self.http.get(&self.url).bearer_auth(self.token().await?).send().await?;
        // Not the body: it could hold the Secret.
        if !resp.status().is_success() {
            bail!("reading the Secret failed: {}", resp.status());
        }
        let body: serde_json::Value = resp.json().await?;
        let revision = body["metadata"]["resourceVersion"].as_str().context("no revision")?;
        let copy = body["data"][COPY_KEY].as_str().map(decode).transpose()?;
        Ok((copy, revision.to_owned()))
    }

    async fn put(&self, copy: &str, revision: &str) -> anyhow::Result<bool> {
        let body = json!({
            "metadata": { "resourceVersion": revision },
            "stringData": { COPY_KEY: copy },
        });
        let resp = self
            .http
            .patch(&self.url)
            .bearer_auth(self.token().await?)
            .header("Content-Type", "application/merge-patch+json")
            .body(body.to_string())
            .send()
            .await?;
        match resp.status() {
            StatusCode::CONFLICT => Ok(false),
            status if status.is_success() => Ok(true),
            status => bail!("writing the Secret failed: {status}"),
        }
    }
}

fn decode(data: &str) -> anyhow::Result<String> {
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, data)?;
    String::from_utf8(bytes).context("the copy is not text")
}

/// Just enough of the Kubernetes API to server-side apply one ConfigMap.
pub struct ConfigMapWriter {
    http: Client,
    base: String,
    namespace: String,
    name: String,
}

impl ConfigMapWriter {
    pub fn in_cluster(namespace: String, name: String) -> anyhow::Result<Self> {
        let (http, base) = in_cluster(std::time::Duration::from_secs(20))?;
        Ok(Self { http, base, namespace, name })
    }

    /// One key of the ConfigMap as published, `None` when it does not exist yet.
    pub async fn current(&self, key: &str) -> anyhow::Result<Option<String>> {
        let token = tokio::fs::read_to_string(format!("{SA_DIR}/token")).await?;
        let url =
            format!("{}/api/v1/namespaces/{}/configmaps/{}", self.base, self.namespace, self.name);
        let resp = self.http.get(url).bearer_auth(token.trim()).send().await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            bail!("reading ConfigMap failed: {} {}", resp.status(), resp.text().await?);
        }
        let body: serde_json::Value = resp.json().await?;
        Ok(body["data"][key].as_str().map(str::to_owned))
    }

    pub async fn apply(&self, data: &BTreeMap<String, String>) -> anyhow::Result<()> {
        let token = tokio::fs::read_to_string(format!("{SA_DIR}/token")).await?;
        let body = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": self.name,
                "namespace": self.namespace,
                "labels": { "app.kubernetes.io/managed-by": "tegata" },
            },
            "data": data,
        });
        let url = format!(
            "{}/api/v1/namespaces/{}/configmaps/{}?fieldManager=tegata&force=true",
            self.base, self.namespace, self.name
        );
        let resp = self
            .http
            .patch(url)
            .bearer_auth(token.trim())
            .header("Content-Type", "application/apply-patch+yaml")
            .body(body.to_string())
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("applying ConfigMap failed: {} {}", resp.status(), resp.text().await?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::ca::{Ca, LocalCa};

    #[tokio::test]
    async fn a_crl_fetched_earlier_never_replaces_a_newer_one() {
        let dir = std::env::temp_dir().join(format!("tegata-crl-{}", uuid::Uuid::new_v4()));
        let clock = crate::clock::FakeClock::starting_now();
        let ca = LocalCa::open(dir.clone(), "test CA", clock.clone()).await.unwrap();
        let before = ca.crl_pem().await.unwrap();
        clock.advance(time::Duration::seconds(1));
        ca.revoke("01:02").await.unwrap();
        let after = ca.crl_pem().await.unwrap();
        assert!(older_crl(&before, &after));
        assert!(!older_crl(&after, &before));
        assert!(!older_crl(&after, &after), "the same CRL is published again");
        assert!(!older_crl(&after, "not a CRL"), "an unreadable published CRL is replaced");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// One Secret as the API server treats it: merge patches, refused on an old revision.
    #[tokio::test]
    async fn a_secret_is_read_and_written_only_at_its_revision() {
        use std::sync::{Arc, Mutex};

        use axum::extract::State;
        use axum::http::HeaderMap;
        use axum::routing::get;
        use axum::{Json, Router};
        use base64::Engine;
        use serde_json::Value;

        type Secret = Arc<Mutex<Value>>;
        async fn read(State(secret): State<Secret>, headers: HeaderMap) -> Json<Value> {
            assert_eq!(headers["authorization"], "Bearer jwt");
            Json(secret.lock().unwrap().clone())
        }
        async fn write(
            State(secret): State<Secret>,
            headers: HeaderMap,
            body: String,
        ) -> StatusCode {
            assert_eq!(headers["content-type"], "application/merge-patch+json");
            let patch: Value = serde_json::from_str(&body).unwrap();
            let mut secret = secret.lock().unwrap();
            if patch["metadata"]["resourceVersion"] != secret["metadata"]["resourceVersion"] {
                return StatusCode::CONFLICT;
            }
            let copy = patch["stringData"]["state"].as_str().unwrap();
            let copy = base64::engine::general_purpose::STANDARD.encode(copy);
            *secret = json!({ "metadata": { "resourceVersion": "8" }, "data": { "state": copy } });
            StatusCode::OK
        }
        let secret = Secret::new(Mutex::new(json!({ "metadata": { "resourceVersion": "7" } })));
        let app = Router::new().route("/s", get(read).patch(write)).with_state(secret);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/s", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let token = std::env::temp_dir().join(format!("tegata-jwt-{}", uuid::Uuid::new_v4()));
        std::fs::write(&token, "jwt\n").unwrap();
        let _ = rustls::crypto::ring::default_provider().install_default();
        let shelf = SecretShelf { http: Client::new(), url, token: token.clone() };

        assert_eq!(shelf.get().await.unwrap(), (None, "7".into()), "created empty");
        assert!(shelf.put("copy", "7").await.unwrap());
        assert!(!shelf.put("another", "7").await.unwrap(), "somebody wrote in between");
        assert_eq!(shelf.get().await.unwrap(), (Some("copy".into()), "8".into()));
        std::fs::remove_file(&token).unwrap();
    }
}
