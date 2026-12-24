use std::sync::Arc;

use anyhow::Context;
use async_trait::async_trait;
use reqwest::Method;
use serde_json::json;

use super::slot::{Held, Slot, Status};
use crate::model::State;
use crate::openbao::{BaoError, OpenBao};

/// State kept as a single KV v2 secret, written with check-and-set.
pub struct OpenBaoSlot {
    bao: Arc<OpenBao>,
    mount: String,
    path: String,
}

impl OpenBaoSlot {
    pub fn new(bao: Arc<OpenBao>, mount: impl Into<String>, path: impl Into<String>) -> Self {
        Self { bao, mount: mount.into(), path: path.into() }
    }

    fn url(&self) -> String {
        format!("{}/data/{}", self.mount, self.path)
    }
}

/// Versions before 0.17 know no status. They find no state in a document that is not in use.
const fn key_of(status: Status) -> &'static str {
    match status {
        Status::Active => "state",
        Status::Arriving | Status::Moved => "unused_state",
    }
}

#[async_trait]
impl Slot for OpenBaoSlot {
    fn name(&self) -> &'static str {
        "OpenBao"
    }

    async fn look(&self) -> anyhow::Result<Option<Held>> {
        let body = match self.bao.request(Method::GET, &self.url(), None).await {
            Ok(body) => body,
            Err(BaoError::Status(404, body)) => {
                // Metadata without data: a secret that was deleted, not one that never was.
                let deleted = serde_json::from_str::<serde_json::Value>(&body)
                    .is_ok_and(|body| body["data"]["metadata"].is_object());
                anyhow::ensure!(!deleted, "the stored state was deleted in OpenBao: undelete it");
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        let data = &body["data"]["data"];
        let guard = body["data"]["metadata"]["version"].as_u64().context("version missing")?;
        let status = match data["status"].as_str() {
            None => Status::Active,
            Some("arriving") => Status::Arriving,
            Some("moved") => Status::Moved,
            Some(other) => anyhow::bail!("unknown status {other}"),
        };
        let doc = data[key_of(status)].as_str().context("state field missing")?;
        Ok(Some(Held {
            state: serde_json::from_str(doc).context("parsing stored state")?,
            version: data["version"].as_u64().unwrap_or(guard),
            status,
            guard,
        }))
    }

    async fn put(
        &self,
        state: &State,
        version: u64,
        status: Status,
        guard: u64,
    ) -> anyhow::Result<Option<u64>> {
        let doc = serde_json::to_string(state).context("serializing state")?;
        let mut data = json!({ key_of(status): doc });
        // Left out while it equals OpenBao's own count, as before there was a second place.
        if version != guard + 1 {
            data["version"] = version.into();
        }
        match status {
            Status::Active => {}
            Status::Arriving => data["status"] = "arriving".into(),
            Status::Moved => data["status"] = "moved".into(),
        }
        let body = json!({ "data": data, "options": { "cas": guard } });
        match self.bao.request(Method::POST, &self.url(), Some(&body)).await {
            Ok(resp) => Ok(Some(resp["data"]["version"].as_u64().context("version missing")?)),
            Err(BaoError::Status(400, msg)) if msg.contains("check-and-set") => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use axum::extract::State as Shared;
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::Value;

    use super::*;
    use crate::openbao::Auth;

    /// The one secret as KV v2 keeps it: its data, and how often it was written.
    type Secret = Arc<Mutex<(Value, u64)>>;

    async fn read(Shared(secret): Shared<Secret>) -> (StatusCode, Json<Value>) {
        let (data, version) = secret.lock().unwrap().clone();
        let found = if data.is_null() { StatusCode::NOT_FOUND } else { StatusCode::OK };
        if version == 0 {
            return (found, Json(json!({ "errors": [] })));
        }
        (found, Json(json!({ "data": { "data": data, "metadata": { "version": version } } })))
    }

    async fn write(
        Shared(secret): Shared<Secret>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        let mut secret = secret.lock().unwrap();
        if body["options"]["cas"] != secret.1 {
            let error = "check-and-set parameter did not match the current version";
            return (StatusCode::BAD_REQUEST, Json(json!({ "errors": [error] })));
        }
        *secret = (body["data"].clone(), secret.1 + 1);
        (StatusCode::OK, Json(json!({ "data": { "version": secret.1 } })))
    }

    async fn slot() -> (OpenBaoSlot, Secret) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let secret = Secret::default();
        let app =
            Router::new().route("/v1/kv/data/s", get(read).post(write)).with_state(secret.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let bao = OpenBao::new(&addr, Auth::Token("t".into()), None).unwrap();
        (OpenBaoSlot::new(Arc::new(bao), "kv", "s"), secret)
    }

    #[tokio::test]
    async fn a_state_that_never_moved_is_stored_as_before() {
        let (slot, secret) = slot().await;
        assert!(slot.look().await.unwrap().is_none());
        assert_eq!(slot.put(&State::default(), 1, Status::Active, 0).await.unwrap(), Some(1));
        assert_eq!(slot.put(&State::default(), 2, Status::Active, 1).await.unwrap(), Some(2));
        assert_eq!(slot.put(&State::default(), 2, Status::Active, 1).await.unwrap(), None);
        let data = secret.lock().unwrap().0.clone();
        assert_eq!(data.as_object().unwrap().keys().collect::<Vec<_>>(), ["state"]);
        let held = slot.look().await.unwrap().unwrap();
        assert_eq!((held.version, held.guard, held.status), (2, 2, Status::Active));
    }

    #[tokio::test]
    async fn versions_go_on_after_a_way_back_and_older_replicas_find_no_moved_state() {
        let (slot, secret) = slot().await;
        slot.put(&State::default(), 500, Status::Arriving, 0).await.unwrap();
        slot.put(&State::default(), 501, Status::Active, 1).await.unwrap();
        slot.put(&State::default(), 502, Status::Active, 2).await.unwrap();
        let held = slot.look().await.unwrap().unwrap();
        assert_eq!((held.version, held.guard), (502, 3));
        slot.put(&State::default(), 502, Status::Moved, 3).await.unwrap();
        assert!(secret.lock().unwrap().0["state"].is_null());
        let held = slot.look().await.unwrap().unwrap();
        assert_eq!((held.version, held.status), (502, Status::Moved));
    }

    #[tokio::test]
    async fn a_deleted_secret_is_not_a_fresh_start() {
        let (slot, secret) = slot().await;
        *secret.lock().unwrap() = (Value::Null, 7);
        let err = slot.look().await.unwrap_err();
        assert!(!crate::store::is_away(&err), "{err:#}");
    }
}
