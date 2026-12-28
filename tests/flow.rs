use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tegata::app::{App, AppState};
use tegata::config::Cli;
use tower::ServiceExt;

#[path = "common/soft_key.rs"]
mod soft_key;

use soft_key::SoftKey;

const ORIGIN: &str = "https://tegata.test";

struct Harness {
    app: AppState,
    dir: std::path::PathBuf,
    cookie: String,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn harness() -> Harness {
    harness_on(tegata::clock::system()).await
}

async fn harness_on(clock: tegata::clock::SharedClock) -> Harness {
    let dir = std::env::temp_dir().join(format!("tegata-flow-{}", uuid::Uuid::new_v4()));
    let cli = <Cli as clap::Parser>::parse_from([
        "tegata",
        "--public-url",
        ORIGIN,
        "--backend",
        "memory",
        "--data-dir",
        dir.to_str().unwrap(),
        "--setup-token",
        "setup",
    ]);
    let app: Arc<App> = Arc::new(cli.build_with(None, clock).await.unwrap());
    let session = app.open_session(1).await.unwrap();
    Harness { app, dir, cookie: format!("tegata_session={session}") }
}

impl Harness {
    async fn call(
        &self,
        method: &str,
        uri: &str,
        body: Option<Value>,
        auth: bool,
    ) -> (StatusCode, Vec<u8>, header::HeaderMap) {
        self.call_from(None, method, uri, body, auth).await
    }

    async fn call_from(
        &self,
        fingerprint: Option<&str>,
        method: &str,
        uri: &str,
        body: Option<Value>,
        auth: bool,
    ) -> (StatusCode, Vec<u8>, header::HeaderMap) {
        let mut req = Request::builder().method(method).uri(uri).header(header::ORIGIN, ORIGIN);
        if let Some(fp) = fingerprint {
            req = req.header("x-forwarded-client-cert", format!("Hash={fp};Subject=\"CN=x\""));
        }
        if auth {
            req = req.header(header::COOKIE, &self.cookie);
        }
        let req = match body {
            Some(b) => {
                req.header(header::CONTENT_TYPE, "application/json").body(Body::from(b.to_string()))
            }
            None => req.body(Body::empty()),
        }
        .unwrap();
        let resp = tegata::router(self.app.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
        (status, bytes, headers)
    }

    async fn json(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let (status, bytes, _) = self.call(method, uri, body, true).await;
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn json_from(
        &self,
        fingerprint: &str,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let (status, bytes, _) = self.call_from(Some(fingerprint), method, uri, body, true).await;
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// A browser call from `address`, with `cookies` instead of the harness session.
    async fn browser(
        &self,
        address: &str,
        cookies: &str,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value, header::HeaderMap) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::ORIGIN, ORIGIN)
            .header("x-forwarded-for", address)
            .header(header::COOKIE, cookies)
            .header(header::CONTENT_TYPE, "application/json");
        let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
        let resp = tegata::router(self.app.clone()).oneshot(req.body(body).unwrap()).await.unwrap();
        let (status, headers) = (resp.status(), resp.headers().clone());
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), headers)
    }

    async fn authz(&self, fingerprint: &str) -> StatusCode {
        self.authz_full("/authz/some/path", fingerprint, Some("tegata.test")).await
    }

    async fn authz_at(&self, uri: &str, fingerprint: &str) -> StatusCode {
        self.authz_full(uri, fingerprint, None).await
    }

    async fn authz_host(&self, host: &str, fingerprint: &str) -> StatusCode {
        self.authz_full("/authz/", fingerprint, Some(host)).await
    }

    async fn authz_full(&self, uri: &str, fingerprint: &str, host: Option<&str>) -> StatusCode {
        self.authz_with(uri, fingerprint, host, &[]).await
    }

    async fn authz_with(
        &self,
        uri: &str,
        fingerprint: &str,
        host: Option<&str>,
        extra: &[(&str, &str)],
    ) -> StatusCode {
        self.authz_answer(uri, fingerprint, host, extra).await.0
    }

    async fn authz_answer(
        &self,
        uri: &str,
        fingerprint: &str,
        host: Option<&str>,
        extra: &[(&str, &str)],
    ) -> (StatusCode, header::HeaderMap) {
        let mut req = Request::builder().uri(uri);
        if let Some(host) = host {
            req = req.header(header::HOST, host);
        }
        for (name, value) in extra {
            req = req.header(*name, *value);
        }
        let req = req
            .header("x-forwarded-client-cert", format!("Hash={fingerprint};Subject=\"CN=x\""))
            .header("x-forwarded-for", "203.0.113.7")
            .body(Body::empty())
            .unwrap();
        let resp = tegata::authz_router(self.app.clone()).oneshot(req).await.unwrap();
        (resp.status(), resp.headers().clone())
    }

    /// `x-tegata-groups` of an allowed check, with a forged one in the request.
    async fn passed_groups(&self, host: &str, fingerprint: &str) -> Vec<String> {
        let forged = [("x-tegata-groups", "admin"), ("x-tegata-device", "laptop")];
        let (status, headers) =
            self.authz_answer("/authz/", fingerprint, Some(host), &forged).await;
        assert_eq!(status, StatusCode::OK);
        let all = headers.get_all("x-tegata-groups").iter();
        all.map(|v| v.to_str().unwrap().to_owned()).collect()
    }
}

fn token_of(created: &Value) -> String {
    created["enrollment"]["url"].as_str().unwrap().rsplit('/').next().unwrap().to_owned()
}

fn crl_serials(pem: &str) -> Vec<String> {
    let block = pem::parse(pem).unwrap();
    let (_, crl) = x509_parser::parse_x509_crl(block.contents()).unwrap();
    crl.iter_revoked_certificates().map(|r| tegata::util::format_serial(r.raw_serial())).collect()
}

#[tokio::test(start_paused = true)]
async fn guards() {
    let h = harness().await;
    let (status, _, _) = h.call("GET", "/api/devices", None, false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = h.call("GET", "/authz", None, false).await;
    assert_ne!(status, StatusCode::FORBIDDEN, "authz is not served on the public router");

    let req = Request::builder()
        .method("POST")
        .uri("/api/devices")
        .header(header::COOKIE, &h.cookie)
        .header(header::ORIGIN, "https://evil.test")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"name":"x"}"#))
        .unwrap();
    let resp = tegata::router(h.app.clone()).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let (status, body, headers) = h.call("GET", "/api/session", None, false).await;
    assert_eq!(status, StatusCode::OK);
    let session: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(session["setup_required"], true);
    assert_eq!(session["authenticated"], false);
    assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );

    let (status, _) = h
        .json("POST", "/api/auth/register/start", Some(json!({"name": "k", "setup_token": "nope"})))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, options) = h
        .json(
            "POST",
            "/api/auth/register/start",
            Some(json!({"name": "k", "setup_token": "setup"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(options["publicKey"]["challenge"].is_string());
    assert_eq!(options["publicKey"]["rp"]["id"], "tegata.test");
}

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines)]
async fn device_lifecycle() {
    let h = harness().await;

    let (status, created) = h
        .json(
            "POST",
            "/api/devices",
            Some(json!({"name": "phone", "owner": "me", "groups": ["everyone"], "validity_days": 30})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["device"]["status"], "pending");
    let password = created["enrollment"]["password"].as_str().unwrap().to_owned();
    let first_fp = created["device"]["cert"]["fingerprint_sha256"].as_str().unwrap().to_owned();
    let first_serial = created["device"]["cert"]["serial"].as_str().unwrap().to_owned();
    let token = token_of(&created);

    let (status, _) = h.json("POST", "/api/devices", Some(json!({"name": "PHONE"}))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) =
        h.json("POST", "/api/devices", Some(json!({"name": "x", "validity_days": 9999}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = h.json("POST", "/api/devices", Some(json!({"name": "a/b"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    assert_eq!(h.authz(&first_fp).await, StatusCode::FORBIDDEN, "pending certs are not usable yet");

    let (status, info) = h.json("GET", &format!("/api/enroll/{token}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info["device_name"], "phone");

    let (status, p12, headers) =
        h.call("GET", &format!("/enroll/{token}/device.p12"), None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/x-pkcs12");
    assert_eq!(headers[header::CONTENT_DISPOSITION], "attachment; filename=\"phone.p12\"");
    let store = p12_keystore::KeyStore::from_pkcs12(
        &p12,
        &password,
        p12_keystore::Pkcs12ImportPolicy::default(),
    )
    .unwrap();
    let (_, chain) = store.private_key_chain().unwrap();
    assert_eq!(tegata::util::sha256_hex(chain.certs()[0].as_der()), first_fp);

    let (status, _, _) = h.call("GET", &format!("/enroll/{token}/device.p12"), None, false).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "links work once");
    let (status, _, _) =
        h.call("GET", &format!("/enroll/{token}/profile.mobileconfig"), None, false).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    assert_eq!(h.authz(&first_fp).await, StatusCode::OK);
    for uri in ["/authz", "/authz/", "/authz?q=1", "/elsewhere"] {
        assert_eq!(
            h.authz_full(uri, &first_fp, Some("tegata.test")).await,
            StatusCode::OK,
            "{uri}"
        );
    }
    assert_eq!(h.authz(&first_fp.to_uppercase()).await, StatusCode::OK);
    assert_eq!(h.authz("00ff").await, StatusCode::FORBIDDEN);
    h.app.flush_seen().await.unwrap();

    let (_, devices) = h.json("GET", "/api/devices", None).await;
    let device = &devices[0];
    assert_eq!(device["status"], "active");
    assert_eq!(device["last_seen"]["ip"], "203.0.113.7");
    let id = device["id"].as_str().unwrap().to_owned();

    let (status, rotated) =
        h.json("POST", &format!("/api/devices/{id}/rotate"), Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    assert_eq!(rotated["device"]["status"], "active");
    assert_eq!(rotated["device"]["rotation"]["state"], "pending");
    assert_eq!(
        h.authz(&first_fp).await,
        StatusCode::OK,
        "old cert works until the new one is installed"
    );

    let (status, relinked) = h.json("POST", &format!("/api/devices/{id}/enrollment"), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) =
        h.call("GET", &format!("/enroll/{}/device.p12", token_of(&rotated)), None, false).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a new link voids the previous one");

    let (status, profile, headers) = h
        .call("GET", &format!("/enroll/{}/profile.mobileconfig", token_of(&relinked)), None, false)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/x-apple-aspen-config");
    assert!(String::from_utf8(profile).unwrap().contains(&format!("tegata.{id}")));

    let second_fp =
        relinked["device"]["rotation"]["fingerprint_sha256"].as_str().unwrap().to_owned();
    assert_eq!(
        h.authz(&first_fp).await,
        StatusCode::FORBIDDEN,
        "installing the rotation retires the old cert"
    );
    assert_eq!(h.authz(&second_fp).await, StatusCode::OK);
    let crl = h.app.ca.crl_pem().await.unwrap();
    assert!(crl_serials(&crl).contains(&first_serial));

    let (_, devices) = h.json("GET", "/api/devices", None).await;
    let history: Vec<&str> = devices[0]["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["state"].as_str().unwrap())
        .collect();
    assert_eq!(history, ["revoked", "superseded"]);

    let (status, _) = h.json("DELETE", &format!("/api/devices/{id}"), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, revoked) = h.json("POST", &format!("/api/devices/{id}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoked["status"], "revoked");
    assert_eq!(h.authz(&second_fp).await, StatusCode::FORBIDDEN);
    let second_serial = revoked["cert"]["serial"].as_str().unwrap().to_owned();
    assert!(crl_serials(&h.app.ca.crl_pem().await.unwrap()).contains(&second_serial));

    let (status, _) = h.json("DELETE", &format!("/api/devices/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test(start_paused = true)]
async fn sweeper_revokes_lost_enrollments() {
    let h = harness().await;
    let (_, created) = h.json("POST", "/api/devices", Some(json!({"name": "laptop"}))).await;
    let serial = created["device"]["cert"]["serial"].as_str().unwrap().to_owned();
    h.app
        .db
        .update(|s| {
            s.enrollments.clear();
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    h.app.sweep().await.unwrap();
    let (_, devices) = h.json("GET", "/api/devices", None).await;
    assert_eq!(devices[0]["status"], "revoked");
    assert!(crl_serials(&h.app.ca.crl_pem().await.unwrap()).contains(&serial));
}

#[tokio::test(start_paused = true)]
async fn validity_reaches_the_ca_lifetime() {
    let h = harness().await;
    let (status, config) = h.json("GET", "/api/config", None).await;
    assert_eq!(status, StatusCode::OK);
    let max = config["validity_days"]["max"].as_u64().unwrap();
    let presets: Vec<u64> = config["validity_days"]["presets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert!(max > 3000, "the local CA lasts ten years, got {max}");
    assert_eq!(presets.last(), Some(&max));
    assert!(presets.contains(&1825));
    assert_eq!(config["validity_days"]["default"], 365);

    let ca_not_after = time::OffsetDateTime::parse(
        config["ca_not_after"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let (status, created) = h
        .json("POST", "/api/devices", Some(json!({"name": "forever", "validity_days": max})))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let not_after = time::OffsetDateTime::parse(
        created["device"]["cert"]["not_after"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert!(not_after <= ca_not_after);
    assert!(ca_not_after - not_after < time::Duration::days(2));

    let (status, _) = h
        .json("POST", "/api/devices", Some(json!({"name": "too-long", "validity_days": max + 1})))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

async fn installed(h: &Harness, name: &str, groups: &[&str]) -> String {
    let (status, created) =
        h.json("POST", "/api/devices", Some(json!({"name": name, "groups": groups}))).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let (status, _, _) =
        h.call("GET", &format!("/enroll/{}/device.p12", token_of(&created)), None, false).await;
    assert_eq!(status, StatusCode::OK);
    created["device"]["cert"]["fingerprint_sha256"].as_str().unwrap().to_owned()
}

#[tokio::test(start_paused = true)]
async fn app_rules() {
    let h = harness().await;
    let admin = installed(&h, "laptop", &["Admin", "family"]).await;
    let kid = installed(&h, "tablet", &["family"]).await;

    assert_eq!(
        h.authz_host("Media.Example.com:443", &kid).await,
        StatusCode::FORBIDDEN,
        "an app nobody granted admits nobody"
    );
    assert_eq!(h.authz_host("nas.example.com", &admin).await, StatusCode::FORBIDDEN);
    h.app.flush_seen().await.unwrap();
    let (_, apps) = h.json("GET", "/api/apps", None).await;
    let hosts: Vec<&str> =
        apps.as_array().unwrap().iter().map(|a| a["host"].as_str().unwrap()).collect();
    assert_eq!(
        hosts,
        ["media.example.com", "nas.example.com", "tegata.test"],
        "apps are learned from traffic, tegata's own host is seeded"
    );
    assert_eq!(apps[0]["groups"], json!([]));
    assert!(apps[0].get("restricted").is_none());
    assert!(apps[0]["first_seen"].is_string());
    assert_eq!(apps[2]["groups"], json!(["everyone"]));

    let (status, rule) =
        h.json("PUT", "/api/apps/nas.example.com", Some(json!({"groups": ["ADMIN"]}))).await;
    assert_eq!(status, StatusCode::OK, "{rule}");
    assert_eq!(rule["groups"], json!(["admin"]));
    let (status, _) =
        h.json("PUT", "/api/apps/media.example.com", Some(json!({"groups": ["family"]}))).await;
    assert_eq!(status, StatusCode::OK);

    assert_eq!(h.authz_host("nas.example.com", &admin).await, StatusCode::OK);
    assert_eq!(h.authz_host("nas.example.com", &kid).await, StatusCode::FORBIDDEN);
    assert_eq!(h.authz_host("media.example.com", &kid).await, StatusCode::OK);
    assert_eq!(
        h.authz_with(
            "/authz/",
            &kid,
            Some("nas.example.com"),
            &[("x-forwarded-host", "media.example.com")]
        )
        .await,
        StatusCode::FORBIDDEN,
        "a client-supplied x-forwarded-host does not pick the rule"
    );

    let (_, devices) = h.json("GET", "/api/devices", None).await;
    let tablet = devices.as_array().unwrap().iter().find(|d| d["name"] == "tablet").unwrap();
    assert_eq!(tablet["groups"], json!(["family"]));
    let id = tablet["id"].as_str().unwrap();
    let (status, patched) = h
        .json("PATCH", &format!("/api/devices/{id}"), Some(json!({"groups": ["family", "admin"]})))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(patched["groups"], json!(["admin", "family"]));
    assert_eq!(h.authz_host("nas.example.com", &kid).await, StatusCode::OK);

    let (_, groups) = h.json("GET", "/api/groups", None).await;
    assert_eq!(groups, json!(["admin", "everyone", "family"]));

    let (status, _) = h.json("PUT", "/api/apps/nas.example.com", Some(json!({"groups": []}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        h.authz_host("nas.example.com", &admin).await,
        StatusCode::FORBIDDEN,
        "an app without groups admits nobody"
    );

    let (status, _) = h.json("POST", "/api/apps", Some(json!({"host": "new.example.com"}))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = h.json("POST", "/api/apps", Some(json!({"host": "NEW.example.com"}))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = h.json("POST", "/api/apps", Some(json!({"host": "not a host"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = h.json("DELETE", "/api/apps/new.example.com", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = h.json("DELETE", "/api/apps/TEGATA.test", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "tegata's own host is never dropped");
    let (status, _) =
        h.json("PATCH", &format!("/api/devices/{id}"), Some(json!({"groups": ["a b"]}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(start_paused = true)]
async fn admins_cannot_lock_themselves_out() {
    let h = harness().await;
    let laptop = installed(&h, "laptop", &["admin", "everyone"]).await;
    let tablet = installed(&h, "tablet", &["everyone", "family"]).await;
    let foreign = "00aa";
    h.json("POST", "/api/apps", Some(json!({"host": "nas.example.com"}))).await;
    let both = json!({"hosts": ["tegata.test", "nas.example.com"], "groups": ["admin"]});

    let (status, err) = h.json_from(&tablet, "PUT", "/api/apps", Some(both.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["lockout"], true);
    assert!(err["error"].as_str().unwrap().contains("tablet"), "{err}");
    let (_, apps) = h.json("GET", "/api/apps", None).await;
    assert_eq!(apps[0]["groups"], json!([]), "nothing changed");
    assert_eq!(apps[1]["groups"], json!(["everyone"]), "nothing changed");

    let (status, err) = h.json_from(foreign, "PUT", "/api/apps", Some(both.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert!(err["error"].as_str().unwrap().contains("did not issue"), "{err}");

    let (status, rules) = h.json_from(&laptop, "PUT", "/api/apps", Some(both.clone())).await;
    assert_eq!(status, StatusCode::OK, "{rules}");
    assert_eq!(rules.as_array().unwrap().len(), 2);
    assert_eq!(h.authz_host("nas.example.com", &tablet).await, StatusCode::FORBIDDEN);

    let (status, err) =
        h.json_from(&laptop, "PUT", "/api/apps/tegata.test", Some(json!({"groups": []}))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(err["error"].as_str().unwrap().contains("no device"), "{err}");

    let (_, devices) = h.json("GET", "/api/devices", None).await;
    let id = devices.as_array().unwrap().iter().find(|d| d["name"] == "laptop").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let uri = format!("/api/devices/{id}");
    let (status, err) = h.json_from(&laptop, "PATCH", &uri, Some(json!({"groups": []}))).await;
    assert_eq!(status, StatusCode::CONFLICT, "dropping your own group warns");
    assert_eq!(err["lockout"], true);
    let (status, _) = h
        .json_from(&tablet, "PUT", "/api/apps/nas.example.com", Some(json!({"groups": ["family"]})))
        .await;
    assert_eq!(status, StatusCode::OK, "other apps are not guarded");
    let (status, _) =
        h.json("PUT", "/api/apps", Some(json!({"hosts": ["tegata.test"], "groups": ["x"]}))).await;
    assert_eq!(status, StatusCode::OK, "no certificate to protect without a gateway");
    let (status, _) =
        h.json("PUT", "/api/apps/tegata.test", Some(json!({"groups": ["everyone"]}))).await;
    assert_eq!(status, StatusCode::OK);

    let mut confirmed = both;
    confirmed["confirm_lockout"] = json!(true);
    let (status, _) = h.json_from(&tablet, "PUT", "/api/apps", Some(confirmed)).await;
    assert_eq!(status, StatusCode::OK, "a confirmed lockout goes through");
    assert_eq!(h.authz_host("tegata.test", &tablet).await, StatusCode::FORBIDDEN);

    let (_, config) = h.json_from(&laptop, "GET", "/api/config", None).await;
    assert_eq!(config["own_host"], "tegata.test");
    assert_eq!(config["this_device"], json!({"name": "laptop", "groups": ["admin", "everyone"]}));
    let (_, config) = h.json_from(foreign, "GET", "/api/config", None).await;
    assert_eq!(config["this_device"], json!({"name": null}));

    let (status, _) = h
        .json_from(&laptop, "PUT", "/api/apps", Some(json!({"hosts": ["nope.example.com"]})))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h.json_from(&laptop, "PUT", "/api/apps", Some(json!({"hosts": []}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(start_paused = true)]
async fn an_allowed_check_names_the_groups_of_the_device() {
    let h = harness().await;
    let laptop = installed(&h, "laptop", &["family", "Admin"]).await;
    let tablet = installed(&h, "tablet", &["family"]).await;
    h.json("POST", "/api/apps", Some(json!({"host": "nas.example.com"}))).await;
    h.json("PUT", "/api/apps/nas.example.com", Some(json!({"groups": ["family"]}))).await;
    assert_eq!(h.passed_groups("nas.example.com", &laptop).await, ["admin,family"]);
    assert_eq!(h.passed_groups("nas.example.com", &tablet).await, ["family"]);

    let (_, devices) = h.json("GET", "/api/devices", None).await;
    let id = devices.as_array().unwrap().iter().find(|d| d["name"] == "laptop").unwrap()["id"]
        .as_str()
        .unwrap();
    h.json("PATCH", &format!("/api/devices/{id}"), Some(json!({"groups": ["family"]}))).await;
    assert_eq!(h.passed_groups("nas.example.com", &laptop).await, ["family"], "at once");

    let (status, headers) =
        h.authz_answer("/authz/", &tablet, Some("other.example.com"), &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!headers.contains_key("x-tegata-groups"));
}

#[tokio::test(start_paused = true)]
async fn unknown_certificates_only_reach_apps_open_to_everyone() {
    let dir = std::env::temp_dir().join(format!("tegata-unknown-{}", uuid::Uuid::new_v4()));
    let cli = <Cli as clap::Parser>::parse_from([
        "tegata",
        "--public-url",
        ORIGIN,
        "--backend",
        "memory",
        "--data-dir",
        dir.to_str().unwrap(),
        "--authz-allow-unknown",
    ]);
    let app: Arc<App> = Arc::new(cli.build().await.unwrap());
    let session = app.open_session(1).await.unwrap();
    let h = Harness { app, dir, cookie: format!("tegata_session={session}") };
    assert_eq!(h.authz_host("open.example.com", "00aa").await, StatusCode::FORBIDDEN);
    assert_eq!(h.authz("00aa").await, StatusCode::OK, "tegata's own host is open to everyone");
    for (host, group) in [("open.example.com", "everyone"), ("locked.example.com", "admin")] {
        h.json("POST", "/api/apps", Some(json!({"host": host}))).await;
        h.json("PUT", &format!("/api/apps/{host}"), Some(json!({"groups": [group]}))).await;
    }
    assert_eq!(h.authz_host("locked.example.com", "00aa").await, StatusCode::FORBIDDEN);
    assert_eq!(h.authz_host("open.example.com", "00aa").await, StatusCode::OK);
    assert_eq!(h.passed_groups("open.example.com", "00aa").await, [""], "sent, but empty");
}

#[tokio::test(start_paused = true)]
async fn replicas_share_sessions_links_and_rules() {
    let dir = std::env::temp_dir().join(format!("tegata-replicas-{}", uuid::Uuid::new_v4()));
    let store: Arc<dyn tegata::store::Store> = Arc::new(tegata::store::MemoryStore::default());
    store.save(&tegata::model::State::default(), Some(0)).await.unwrap();
    let replica = || async {
        let cli = <Cli as clap::Parser>::parse_from([
            "tegata",
            "--public-url",
            ORIGIN,
            "--backend",
            "memory",
            "--data-dir",
            dir.to_str().unwrap(),
            "--setup-token",
            "setup",
        ]);
        let app: Arc<App> = Arc::new(cli.build_with_store(Some(store.clone())).await.unwrap());
        app
    };
    let a = replica().await;
    let b = replica().await;
    let session = a.open_session(1).await.unwrap();
    let ha =
        Harness { app: a.clone(), dir: dir.clone(), cookie: format!("tegata_session={session}") };
    let hb =
        Harness { app: b.clone(), dir: dir.clone(), cookie: format!("tegata_session={session}") };

    let (status, _) = hb.json("GET", "/api/devices", None).await;
    assert_eq!(status, StatusCode::OK, "a session opened on one replica works on the other");

    let (status, created) = ha
        .json("POST", "/api/devices", Some(json!({"name": "phone", "groups": ["everyone"]})))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let token = token_of(&created);
    let (status, info) = hb.json("GET", &format!("/api/enroll/{token}"), None).await;
    assert_eq!(status, StatusCode::OK, "a link created on one replica is visible on the other");
    assert_eq!(info["device_name"], "phone");

    let (status, _, _) = hb.call("GET", &format!("/enroll/{token}/device.p12"), None, false).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = ha.call("GET", &format!("/enroll/{token}/device.p12"), None, false).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "the other replica cannot hand the link out again");

    a.db.refresh().await.unwrap();
    let (_, devices) = ha.json("GET", "/api/devices", None).await;
    assert_eq!(devices[0]["status"], "active", "the download on one replica shows on the other");
    let fp = devices[0]["cert"]["fingerprint_sha256"].as_str().unwrap().to_owned();
    assert_eq!(hb.authz(&fp).await, StatusCode::OK);

    let id = devices[0]["id"].as_str().unwrap();
    let (status, _) = ha.json("POST", &format!("/api/devices/{id}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    b.db.refresh().await.unwrap();
    assert_eq!(
        hb.authz(&fp).await,
        StatusCode::FORBIDDEN,
        "a revocation on one replica holds on the other"
    );

    let (status, _, _) = ha.call("POST", "/api/auth/logout", None, true).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    b.db.refresh().await.unwrap();
    let (status, _) = hb.json("GET", "/api/devices", None).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "logging out on one replica ends the session on both"
    );

    let (status, start) = ha
        .json(
            "POST",
            "/api/auth/register/start",
            Some(json!({"name": "key", "setup_token": "setup"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{start}");
}

#[tokio::test(start_paused = true)]
async fn service_identities_are_known_without_allow_unknown() {
    let dir = std::env::temp_dir().join(format!("tegata-identities-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("identities.json");
    let (bot, uploader, stranger) = ("aa".repeat(32), "bb".repeat(32), "cc".repeat(32));
    let write = |body: &str| std::fs::write(&file, body).unwrap();
    write(&format!(
        r#"[{{"name":"qa-bot","fingerprint_sha256":"{bot}","hosts":"unrestricted"}},
           {{"name":"artifact-uploader","fingerprint_sha256":"{}","hosts":["artifact.example.com"]}}]"#,
        uploader.to_ascii_uppercase()
    ));
    let cli = <Cli as clap::Parser>::parse_from([
        "tegata",
        "--public-url",
        ORIGIN,
        "--backend",
        "memory",
        "--data-dir",
        dir.to_str().unwrap(),
        "--service-identities",
        file.to_str().unwrap(),
    ]);
    let app: Arc<App> = Arc::new(cli.build().await.unwrap());
    let session = app.open_session(1).await.unwrap();
    let h = Harness { app, dir, cookie: format!("tegata_session={session}") };

    assert_eq!(h.authz_host("artifact.example.com", &uploader).await, StatusCode::OK);
    assert_eq!(
        h.authz_host("artifact.example.com", &bot).await,
        StatusCode::FORBIDDEN,
        "unrestricted means open to everyone, and nobody opened it yet"
    );
    for host in ["open.example.com", "artifact.example.com", "locked.example.com"] {
        h.json("POST", "/api/apps", Some(json!({"host": host}))).await;
    }
    let everywhere =
        json!({"hosts": ["open.example.com", "artifact.example.com"], "groups": ["everyone"]});
    let (status, _) = h.json("PUT", "/api/apps", Some(everywhere)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.authz_host("open.example.com", &bot).await, StatusCode::OK);
    assert_eq!(h.authz_host("artifact.example.com", &bot).await, StatusCode::OK);
    assert_eq!(h.authz_host("artifact.example.com", &uploader).await, StatusCode::OK);
    assert_eq!(h.authz_host("open.example.com", &uploader).await, StatusCode::FORBIDDEN);
    assert_eq!(h.authz_host("open.example.com", &stranger).await, StatusCode::FORBIDDEN);

    let (status, _) = h
        .json(
            "PUT",
            "/api/apps",
            Some(json!({"hosts": ["artifact.example.com", "locked.example.com"], "groups": ["admin"]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.authz_host("locked.example.com", &bot).await, StatusCode::FORBIDDEN);
    assert_eq!(h.authz_host("artifact.example.com", &bot).await, StatusCode::FORBIDDEN);
    assert_eq!(h.authz_host("artifact.example.com", &uploader).await, StatusCode::OK);
    assert_eq!(h.authz_host("locked.example.com", &uploader).await, StatusCode::FORBIDDEN);

    let (_, apps) = h.json("GET", "/api/apps", None).await;
    let identities_of = |host: &str| {
        apps.as_array().unwrap().iter().find(|a| a["host"] == host).unwrap()["identities"].clone()
    };
    assert_eq!(identities_of("artifact.example.com"), json!(["artifact-uploader"]));
    assert_eq!(identities_of("locked.example.com"), json!([]));
    assert_eq!(identities_of("open.example.com"), json!([]), "unrestricted names no host");
    let (_, rule) =
        h.json("PUT", "/api/apps/artifact.example.com", Some(json!({"groups": ["admin"]}))).await;
    assert_eq!(rule["identities"], json!(["artifact-uploader"]));

    write(&format!(
        r#"[{{"name":"qa-bot","fingerprint_sha256":"{stranger}","hosts":"unrestricted"}}]"#
    ));
    assert!(h.app.identities.reload().unwrap());
    assert!(!h.app.identities.reload().unwrap());
    assert_eq!(h.authz_host("open.example.com", &stranger).await, StatusCode::OK);
    assert_eq!(h.authz_host("open.example.com", &bot).await, StatusCode::FORBIDDEN);
    assert_eq!(h.authz_host("artifact.example.com", &uploader).await, StatusCode::FORBIDDEN);

    write("not json");
    assert!(h.app.identities.reload().is_err());
    assert_eq!(h.authz_host("open.example.com", &stranger).await, StatusCode::OK);
}

#[derive(Default)]
struct CountingStore {
    inner: tegata::store::MemoryStore,
    loads: std::sync::atomic::AtomicU32,
}

#[async_trait::async_trait]
impl tegata::store::Store for CountingStore {
    async fn load(&self) -> anyhow::Result<(tegata::model::State, Option<u64>)> {
        self.loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.load().await
    }

    async fn save(
        &self,
        state: &tegata::model::State,
        version: Option<u64>,
    ) -> Result<u64, tegata::store::SaveError> {
        self.inner.save(state, version).await
    }
}

#[tokio::test(start_paused = true)]
async fn enrollment_links_are_limited_per_address_and_nothing_else_is() {
    let clock = tegata::clock::FakeClock::starting_now();
    let h = harness_on(clock.clone()).await;
    let device = json!({ "name": "Phone", "owner": "alice", "groups": [], "validity_days": 30 });
    let (_, created) = h.json("POST", "/api/devices", Some(device)).await;
    let link = created["enrollment"]["url"].as_str().unwrap().strip_prefix(ORIGIN).unwrap();
    let (flooder, other) = ("203.0.113.9", "198.51.100.7");
    let get = async |address: &str, uri: &str| h.browser(address, "", "GET", uri, None).await;

    let guesses =
        ["/api/enroll/nope", "/enroll/nope/profile.mobileconfig", "/enroll/nope/device.p12"];
    for i in 0..60 {
        assert_eq!(get(flooder, guesses[i % 3]).await.0, StatusCode::NOT_FOUND, "{i}");
    }
    let p12 = format!("{link}/device.p12");
    for uri in guesses.into_iter().chain([p12.as_str()]) {
        let (status, _, headers) = get(flooder, uri).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{uri}");
        assert_eq!(headers[header::RETRY_AFTER], "60");
    }
    let forged = format!("{other}, {flooder}");
    assert_eq!(get(&forged, guesses[0]).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(get(other, guesses[0]).await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(other, &format!("/api{link}")).await.0, StatusCode::OK);

    for _ in 0..200 {
        assert_eq!(get(flooder, "/healthz").await.0, StatusCode::OK);
        assert_eq!(h.authz("unknown").await, StatusCode::FORBIDDEN);
    }

    clock.advance(time::Duration::minutes(1));
    assert_eq!(get(flooder, &p12).await.0, StatusCode::OK, "the refused link is still good");
}

#[tokio::test(start_paused = true)]
async fn wrong_methods_on_enrollment_links_do_not_use_up_the_limit() {
    let h = harness_on(tegata::clock::FakeClock::starting_now()).await;
    let links = ["/enroll/nope/profile.mobileconfig", "/enroll/nope/device.p12"];
    for i in 0..61 {
        let (status, _, _) = h.browser("203.0.113.9", "", "POST", links[i % 2], None).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{i}");
    }
    for uri in links {
        let (status, _, _) = h.browser("203.0.113.9", "", "GET", uri, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

fn admin_routes() -> [(&'static str, String, Option<Value>); 16] {
    let id = uuid::Uuid::new_v4();
    let groups = json!({ "groups": [] });
    [
        ("GET", "/api/devices".to_owned(), None),
        ("POST", "/api/devices".to_owned(), Some(json!({ "name": "Phone" }))),
        ("DELETE", format!("/api/devices/{id}"), None),
        ("PATCH", format!("/api/devices/{id}"), Some(groups.clone())),
        ("POST", format!("/api/devices/{id}/rotate"), Some(json!({}))),
        ("POST", format!("/api/devices/{id}/enrollment"), None),
        ("POST", format!("/api/devices/{id}/revoke"), None),
        ("GET", "/api/config".to_owned(), None),
        ("GET", "/api/passkeys".to_owned(), None),
        ("DELETE", format!("/api/passkeys/{id}"), None),
        ("GET", "/api/groups".to_owned(), None),
        ("GET", "/api/apps".to_owned(), None),
        ("POST", "/api/apps".to_owned(), Some(json!({ "host": "app.test" }))),
        ("PUT", "/api/apps".to_owned(), Some(json!({ "hosts": ["app.test"], "groups": [] }))),
        ("PUT", "/api/apps/app.test".to_owned(), Some(groups)),
        ("DELETE", "/api/apps/app.test".to_owned(), None),
    ]
}

#[tokio::test]
async fn admin_routes_need_a_session() {
    let h = harness().await;
    for (method, uri, body) in admin_routes() {
        let (signed_out, _, _) = h.call(method, &uri, body.clone(), false).await;
        assert_eq!(signed_out, StatusCode::UNAUTHORIZED, "{method} {uri}");
        let (signed_in, _, _) = h.call(method, &uri, body, true).await;
        assert_ne!(signed_in, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
}

#[tokio::test]
async fn a_body_over_64_kib_is_refused() {
    let h = harness().await;
    let name = "x".repeat(100 * 1024);
    let (status, _) = h.json("POST", "/api/devices", Some(json!({ "name": name }))).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test(start_paused = true)]
async fn unknown_enrollment_links_do_not_reload_the_store_per_request() {
    let dir = std::env::temp_dir().join(format!("tegata-misses-{}", uuid::Uuid::new_v4()));
    let store = Arc::new(CountingStore::default());
    let cli = <Cli as clap::Parser>::parse_from([
        "tegata",
        "--public-url",
        ORIGIN,
        "--backend",
        "memory",
        "--data-dir",
        dir.to_str().unwrap(),
    ]);
    let app: Arc<App> = Arc::new(cli.build_with_store(Some(store.clone())).await.unwrap());
    let h = Harness { app, dir, cookie: String::new() };
    let before = store.loads.load(std::sync::atomic::Ordering::SeqCst);

    let mut misses = tokio::task::JoinSet::new();
    for i in 0..40 {
        let (uri, expected) = match i % 4 {
            0 => (format!("/enroll/nope{i}/device.p12"), StatusCode::NOT_FOUND),
            1 => (format!("/enroll/nope{i}/profile.mobileconfig"), StatusCode::NOT_FOUND),
            2 => (format!("/api/enroll/nope{i}"), StatusCode::NOT_FOUND),
            _ => ("/api/devices".to_owned(), StatusCode::UNAUTHORIZED),
        };
        let router = tegata::router(h.app.clone());
        misses.spawn(async move {
            let req = Request::builder()
                .uri(uri)
                .header(header::COOKIE, format!("tegata_session=nope{i}"))
                .body(Body::empty())
                .unwrap();
            (router.oneshot(req).await.unwrap().status(), expected)
        });
    }
    for (status, expected) in misses.join_all().await {
        assert_eq!(status, expected);
    }
    let loads = store.loads.load(std::sync::atomic::Ordering::SeqCst) - before;
    assert!(loads <= 1, "40 unknown links and sessions cost {loads} store loads");
}

struct FlakyCa {
    inner: Arc<dyn tegata::trust::ca::Ca>,
    failing: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl tegata::trust::ca::Ca for FlakyCa {
    async fn issue(
        &self,
        common_name: &str,
        validity: time::Duration,
    ) -> anyhow::Result<tegata::trust::ca::Issued> {
        self.inner.issue(common_name, validity).await
    }

    async fn revoke(&self, serial: &str) -> anyhow::Result<()> {
        if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            anyhow::bail!("CA unavailable");
        }
        self.inner.revoke(serial).await
    }

    async fn refresh_crl(&self) -> anyhow::Result<()> {
        self.inner.refresh_crl().await
    }

    async fn crl_pem(&self) -> anyhow::Result<String> {
        self.inner.crl_pem().await
    }

    fn ca_pem(&self) -> &str {
        self.inner.ca_pem()
    }

    fn subject(&self) -> &str {
        self.inner.subject()
    }

    fn not_after(&self) -> time::OffsetDateTime {
        self.inner.not_after()
    }
}

#[tokio::test(start_paused = true)]
async fn failed_ca_revocations_keep_the_bundle_and_are_retried() {
    let dir = std::env::temp_dir().join(format!("tegata-flaky-{}", uuid::Uuid::new_v4()));
    let cli = <Cli as clap::Parser>::parse_from([
        "tegata",
        "--public-url",
        ORIGIN,
        "--backend",
        "memory",
        "--data-dir",
        dir.to_str().unwrap(),
    ]);
    let mut app = cli.build().await.unwrap();
    let ca = Arc::new(FlakyCa { inner: app.ca.clone(), failing: false.into() });
    app.ca = ca.clone() as Arc<dyn tegata::trust::ca::Ca>;
    let app: Arc<App> = Arc::new(app);
    let session = app.open_session(1).await.unwrap();
    let h = Harness { app, dir, cookie: format!("tegata_session={session}") };
    let crl = || async { crl_serials(&h.app.ca.crl_pem().await.unwrap()) };

    let (_, created) = h.json("POST", "/api/devices", Some(json!({"name": "phone"}))).await;
    let id = created["device"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["enrollment"]["serial"], created["device"]["cert"]["serial"]);
    let (status, _, _) =
        h.call("GET", &format!("/enroll/{}/device.p12", token_of(&created)), None, false).await;
    assert_eq!(status, StatusCode::OK);
    let (_, rotated) = h.json("POST", &format!("/api/devices/{id}/rotate"), Some(json!({}))).await;

    ca.failing.store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, bundle, _) =
        h.call("GET", &format!("/enroll/{}/device.p12", token_of(&rotated)), None, false).await;
    assert_eq!(status, StatusCode::OK, "the consumed link still hands out the bundle");
    assert!(bundle.len() > 100, "a real PKCS#12 bundle");
    let (status, _) = h.json("POST", &format!("/api/devices/{id}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    let serials: Vec<String> =
        h.app.db.read().devices[0].certs.iter().map(|c| c.serial.clone()).collect();
    assert_eq!(serials.len(), 2);
    let published = crl().await;
    assert!(serials.iter().all(|s| !published.contains(s)));
    h.app.sweep().await.unwrap();
    let published = crl().await;
    assert!(serials.iter().all(|s| !published.contains(s)), "still failing");
    let (_, devices) = h.json("GET", "/api/devices", None).await;
    assert_eq!(devices[0]["status"], "revoked");
    assert_eq!(devices[0]["cert"]["revocation_pending"], true, "the UI is told");
    let (status, _, _) = h.call("DELETE", &format!("/api/devices/{id}"), None, true).await;
    assert_eq!(status, StatusCode::CONFLICT, "no delete before the CA confirms");

    ca.failing.store(false, std::sync::atomic::Ordering::SeqCst);
    h.app.sweep().await.unwrap();
    let published = crl().await;
    assert!(serials.iter().all(|s| published.contains(s)), "the sweep retried both");
    assert!(h.app.db.read().devices[0].certs.iter().all(|c| c.ca_revoked_at.is_some()));
    let (_, devices) = h.json("GET", "/api/devices", None).await;
    assert_eq!(devices[0]["cert"]["revocation_pending"], false);
    let (status, _, _) = h.call("DELETE", &format!("/api/devices/{id}"), None, true).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

fn passkey(name: &str) -> tegata::account::PasskeyRecord {
    tegata::account::PasskeyRecord {
        id: uuid::Uuid::new_v4(),
        name: name.into(),
        created_at: time::OffsetDateTime::now_utc(),
        last_used_at: None,
        added_by: None,
        passkey: serde_json::from_str(include_str!("fixtures/passkey.json")).unwrap(),
    }
}

#[tokio::test(start_paused = true)]
async fn deleting_a_passkey_ends_the_sessions_it_opened() {
    let h = harness().await;
    let (lost, kept) = (passkey("lost"), passkey("kept"));
    let session =
        |token: &str, by: &tegata::account::PasskeyRecord| tegata::account::SessionRecord {
            token_hash: tegata::util::sha256_hex(token.as_bytes()),
            expires_at: h.app.clock.now() + time::Duration::hours(1),
            passkey_id: Some(by.id),
            authenticated_at: Some(h.app.clock.now()),
        };
    let records = [session("thief", &lost), session("owner", &kept)];
    h.app
        .db
        .update(|s| {
            s.passkeys.extend([lost.clone(), kept.clone()]);
            s.sessions.extend(records.iter().cloned());
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let as_session = |token: &str| Harness {
        app: h.app.clone(),
        dir: std::env::temp_dir().join("tegata-unused"),
        cookie: format!("tegata_session={token}"),
    };
    let (thief, owner) = (as_session("thief"), as_session("owner"));
    assert_eq!(thief.json("GET", "/api/devices", None).await.0, StatusCode::OK);
    assert_eq!(thief.json("GET", "/api/session", None).await.1["passkey"], "lost");
    assert_eq!(owner.json("GET", "/api/session", None).await.1["passkey"], "kept");

    let (status, _, _) =
        owner.call("DELETE", &format!("/api/passkeys/{}", lost.id), None, true).await;
    assert!(status.is_success(), "{status}");
    assert_eq!(thief.json("GET", "/api/devices", None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(owner.json("GET", "/api/devices", None).await.0, StatusCode::OK);
    assert_eq!(thief.json("GET", "/api/session", None).await.1["passkey"], Value::Null);
}

fn challenge_cookie(headers: &header::HeaderMap) -> String {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("tegata_challenge="))
        .and_then(|v| v.split(';').next())
        .expect("a challenge cookie")
        .to_owned()
}

fn forged_assertion() -> Value {
    json!({
        "id": "AAAA",
        "rawId": "AAAA",
        "type": "public-key",
        "response": {
            "authenticatorData": "AAAA",
            "clientDataJSON": "AAAA",
            "signature": "AAAA",
            "userHandle": null
        },
        "extensions": {}
    })
}

fn forged_attestation() -> Value {
    json!({
        "id": "AAAA",
        "rawId": "AAAA",
        "type": "public-key",
        "response": { "attestationObject": "AAAA", "clientDataJSON": "AAAA" },
        "extensions": {}
    })
}

async fn with_passkey(h: &Harness, key: &tegata::account::PasskeyRecord) {
    h.app
        .db
        .update(|s| {
            s.passkeys.push(key.clone());
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

/// During a rollout old and new replicas share one document: a field one of them does not know
/// is lost at its next write.
#[test]
fn the_stored_state_of_0_13_4_is_read_and_written_back_unchanged() {
    let written: Value = serde_json::from_str(include_str!("fixtures/state-0.13.4.json")).unwrap();
    let state: tegata::model::State = serde_json::from_value(written.clone()).unwrap();
    assert_eq!(serde_json::to_value(&state).unwrap(), written);
}

#[tokio::test(start_paused = true)]
async fn the_cookies_keep_their_names_and_attributes() {
    let h = harness().await;
    with_passkey(&h, &passkey("key")).await;
    let cookies = |headers: &header::HeaderMap| -> Vec<String> {
        let all = headers.get_all(header::SET_COOKIE).iter();
        all.map(|v| v.to_str().unwrap().split("; ").collect::<Vec<_>>())
            .map(|mut parts| {
                parts[1..].sort_unstable();
                parts.retain(|p| !p.starts_with("Expires="));
                parts.join("; ")
            })
            .collect()
    };
    let (_, _, started) = h.browser("203.0.113.1", "", "POST", "/api/auth/login/start", None).await;
    let id = challenge_cookie(&started);
    assert_eq!(
        cookies(&started),
        [format!("{id}; HttpOnly; Max-Age=300; Path=/; SameSite=Strict; Secure")]
    );

    let (status, _, ended) =
        h.browser("203.0.113.1", &h.cookie, "POST", "/api/auth/logout", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(cookies(&ended), ["tegata_session=; Max-Age=0; Path=/"]);
}

#[tokio::test]
async fn the_passkey_list_keeps_its_shape() {
    let h = harness().await;
    let mut key = passkey("key");
    key.created_at = time::OffsetDateTime::UNIX_EPOCH;
    key.last_used_at = None;
    with_passkey(&h, &key).await;
    let (_, list) = h.json("GET", "/api/passkeys", None).await;
    let shown = json!({
        "id": key.id,
        "name": "key",
        "created_at": "1970-01-01T00:00:00Z",
        "last_used_at": null
    });
    assert_eq!(list, json!([shown]));
}

#[tokio::test(start_paused = true)]
async fn stored_passkeys_keep_signing_in_through_kagi() {
    let h = harness().await;
    let key = passkey("key");
    with_passkey(&h, &key).await;
    let (status, options, _) =
        h.browser("203.0.113.1", "", "POST", "/api/auth/login/start", None).await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let allowed = &options["publicKey"]["allowCredentials"];
    let stored = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        key.passkey.cred_id().as_slice(),
    );
    assert_eq!(allowed[0]["id"], stored, "{options}");
    assert_eq!(options["publicKey"]["rpId"], "tegata.test");
    assert_eq!(options["publicKey"]["userVerification"], "required");
}

#[tokio::test(start_paused = true)]
async fn a_sign_in_flood_from_one_address_never_locks_out_another() {
    let h = harness().await;
    with_passkey(&h, &passkey("key")).await;
    let mut statuses = Vec::new();
    for _ in 0..30 {
        let (status, _, _) =
            h.browser("198.51.100.9", "", "POST", "/api/auth/login/start", None).await;
        statuses.push(status);
    }
    assert_eq!(statuses.iter().filter(|s| **s == StatusCode::OK).count(), 20, "{statuses:?}");
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    let (status, _, _) =
        h.browser("2001:db8:1:2::9", "", "POST", "/api/auth/login/start", None).await;
    assert_eq!(status, StatusCode::OK, "another address still signs in");
}

#[tokio::test(start_paused = true)]
async fn rejected_sign_ins_throttle_only_their_address() {
    let h = harness().await;
    with_passkey(&h, &passkey("key")).await;
    let attacker = "198.51.100.66";
    let (_, _, headers) = h.browser(attacker, "", "POST", "/api/auth/login/start", None).await;
    let spare = challenge_cookie(&headers);
    for attempt in 0..10 {
        let (status, _, headers) =
            h.browser(attacker, "", "POST", "/api/auth/login/start", None).await;
        assert_eq!(status, StatusCode::OK);
        let cookie = challenge_cookie(&headers);
        let (status, body, _) = h
            .browser(attacker, &cookie, "POST", "/api/auth/login/finish", Some(forged_assertion()))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        if attempt == 0 {
            let (status, _, _) = h
                .browser(
                    attacker,
                    &cookie,
                    "POST",
                    "/api/auth/login/finish",
                    Some(forged_assertion()),
                )
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "a ceremony is used once");
        }
    }
    let (status, _, _) = h.browser(attacker, "", "POST", "/api/auth/login/start", None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _, _) = h
        .browser(attacker, &spare, "POST", "/api/auth/login/finish", Some(forged_assertion()))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "a ceremony opened earlier is throttled too");
    let finish = async |address: &str| {
        h.browser(address, "", "POST", "/api/auth/login/finish", Some(forged_assertion())).await.0
    };
    assert_eq!(
        finish(attacker).await,
        StatusCode::TOO_MANY_REQUESTS,
        "throttled before the cookie"
    );
    assert_eq!(finish("203.0.113.5").await, StatusCode::BAD_REQUEST, "no ceremony cookie");
    let (status, _, _) = h.browser("203.0.113.5", "", "POST", "/api/auth/login/start", None).await;
    assert_eq!(status, StatusCode::OK, "the admin's address is not throttled");
}

#[tokio::test(start_paused = true)]
async fn wrong_setup_tokens_throttle_their_address() {
    let h = harness().await;
    let guess = json!({"name": "k", "setup_token": "guess"});
    for _ in 0..10 {
        let (status, _, _) = h
            .browser("198.51.100.7", "", "POST", "/api/auth/register/start", Some(guess.clone()))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let right = json!({"name": "k", "setup_token": "setup"});
    let (status, _, _) = h
        .browser("198.51.100.7", "", "POST", "/api/auth/register/start", Some(right.clone()))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _, _) =
        h.browser("203.0.113.5", "", "POST", "/api/auth/register/start", Some(right)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn a_registration_finishes_only_in_the_session_that_started_it() {
    let h = harness().await;
    with_passkey(&h, &passkey("key")).await;
    let other = h.app.open_session(1).await.unwrap();
    let mine = h.cookie.clone();
    let (status, _, headers) = h
        .browser(
            "203.0.113.5",
            &mine,
            "POST",
            "/api/auth/register/start",
            Some(json!({"name": "new"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let challenge = challenge_cookie(&headers);
    let finish = json!({"name": "new", "credential": forged_attestation()});
    let theirs = format!("tegata_session={other}; {challenge}");
    let (status, body, _) =
        h.browser("203.0.113.5", &theirs, "POST", "/api/auth/register/finish", Some(finish)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(h.app.db.read().passkeys.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_registration_finishes_only_while_the_sign_in_is_recent() {
    let h = harness().await;
    with_passkey(&h, &passkey("key")).await;
    let (status, _, headers) = h
        .browser(
            "203.0.113.5",
            &h.cookie,
            "POST",
            "/api/auth/register/start",
            Some(json!({"name": "new"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    h.app
        .db
        .update(|s| {
            for session in &mut s.sessions {
                session.authenticated_at = Some(h.app.clock.now() - time::Duration::minutes(6));
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let cookies = format!("{}; {}", h.cookie, challenge_cookie(&headers));
    let finish = json!({"name": "new", "credential": forged_attestation()});
    let (status, body, _) =
        h.browser("203.0.113.5", &cookies, "POST", "/api/auth/register/finish", Some(finish)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body["error"].as_str().unwrap().contains("sign in again"), "{body}");
}

#[tokio::test(start_paused = true)]
async fn removing_a_passkey_needs_a_recent_sign_in() {
    let h = harness().await;
    let (kept, target) = (passkey("kept"), passkey("target"));
    let stale = tegata::account::SessionRecord {
        token_hash: tegata::util::sha256_hex(b"stale"),
        expires_at: h.app.clock.now() + time::Duration::hours(1),
        passkey_id: Some(kept.id),
        authenticated_at: Some(h.app.clock.now() - time::Duration::minutes(10)),
    };
    h.app
        .db
        .update(|s| {
            s.passkeys.extend([kept.clone(), target.clone()]);
            s.sessions.push(stale.clone());
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let uri = format!("/api/passkeys/{}", target.id);
    let (status, body, _) =
        h.browser("203.0.113.5", "tegata_session=stale", "DELETE", &uri, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(h.app.db.read().passkeys.len(), 2);
    let (status, _, _) = h.call("DELETE", &uri, None, true).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "a fresh sign-in may remove one");
    let last = format!("/api/passkeys/{}", kept.id);
    let (status, _, _) = h.call("DELETE", &last, None, true).await;
    assert_eq!(status, StatusCode::CONFLICT, "the last passkey stays");
}

fn cli_with(dir: &std::path::Path, extra: &[&str]) -> Cli {
    let mut args = vec!["tegata", "--public-url", ORIGIN, "--backend", "memory", "--data-dir"];
    args.push(dir.to_str().unwrap());
    args.extend_from_slice(extra);
    <Cli as clap::Parser>::parse_from(args)
}

fn temp_dir(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("tegata-{label}-{}", uuid::Uuid::new_v4()))
}

#[tokio::test(start_paused = true)]
async fn the_setup_token_cannot_be_empty_and_is_never_logged() {
    for empty in ["", "  "] {
        let dir = temp_dir("empty-token");
        let built = cli_with(&dir, &["--setup-token", empty]).build().await;
        assert!(built.is_err(), "an empty setup token refuses to start");
        let _ = std::fs::remove_dir_all(&dir);
    }

    let h = harness().await;
    for body in [json!({"name": "x"}), json!({"name": "x", "setup_token": " "})] {
        let (status, _) = h.json("POST", "/api/auth/register/start", Some(body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "a missing token never matches");
    }

    let dir = temp_dir("generated-token");
    let app = cli_with(&dir, &[]).build().await.unwrap();
    let path = dir.join("setup-token");
    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written.trim(), app.settings.setup_token);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(start_paused = true)]
async fn adding_a_passkey_needs_a_recent_sign_in() {
    let h = harness().await;
    let key = passkey("key");
    let stale = tegata::account::SessionRecord {
        token_hash: tegata::util::sha256_hex(b"stale"),
        expires_at: h.app.clock.now() + time::Duration::hours(1),
        passkey_id: Some(key.id),
        authenticated_at: Some(h.app.clock.now() - time::Duration::minutes(10)),
    };
    h.app
        .db
        .update(|s| {
            s.passkeys.push(key.clone());
            s.sessions.push(stale.clone());
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
    let old = Harness {
        app: h.app.clone(),
        dir: temp_dir("unused"),
        cookie: "tegata_session=stale".into(),
    };
    assert_eq!(old.json("GET", "/api/devices", None).await.0, StatusCode::OK, "still signed in");
    let start = json!({"name": "attacker key"});
    let (status, _) = old.json("POST", "/api/auth/register/start", Some(start.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h.json("POST", "/api/auth/register/start", Some(start)).await;
    assert_eq!(status, StatusCode::OK, "a fresh sign-in may add a passkey");
}

#[tokio::test(start_paused = true)]
async fn checks_without_a_host_are_refused() {
    let h = harness().await;
    let admin = installed(&h, "laptop", &["admin", "everyone"]).await;
    let kid = installed(&h, "tablet", &["everyone", "family"]).await;
    assert_eq!(h.authz(&kid).await, StatusCode::OK);
    assert_eq!(h.authz_at("/authz/", &kid).await, StatusCode::FORBIDDEN, "no host, no pass");
    h.json("POST", "/api/apps", Some(json!({"host": "nas.example.com"}))).await;
    let (status, _) =
        h.json("PUT", "/api/apps/nas.example.com", Some(json!({"groups": ["admin"]}))).await;
    assert_eq!(status, StatusCode::OK);
    let h2 = "http://nas.example.com/authz/";
    assert_eq!(h.authz_at(h2, &kid).await, StatusCode::FORBIDDEN, "authority from the URI");
    assert_eq!(h.authz_at(h2, &admin).await, StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn deleted_devices_stay_refused_with_allow_unknown() {
    let dir = temp_dir("retired");
    let app = cli_with(&dir, &["--authz-allow-unknown"]).build().await.unwrap();
    let app: Arc<App> = Arc::new(app);
    let session = app.open_session(1).await.unwrap();
    let h = Harness { app, dir, cookie: format!("tegata_session={session}") };
    let fp = installed(&h, "stolen laptop", &["everyone"]).await;
    let id = h.app.db.read().devices[0].id;
    h.json("POST", &format!("/api/devices/{id}/revoke"), None).await;
    let (status, _, _) = h.call("DELETE", &format!("/api/devices/{id}"), None, true).await;
    assert!(status.is_success(), "{status}");
    assert_eq!(h.authz(&fp).await, StatusCode::FORBIDDEN, "not let back in as unknown");
    assert_eq!(h.authz("00aa").await, StatusCode::OK, "a truly unknown cert still passes");
}

#[derive(Default)]
struct FailingStore {
    inner: tegata::store::MemoryStore,
    failing: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl tegata::store::Store for FailingStore {
    async fn load(&self) -> anyhow::Result<(tegata::model::State, Option<u64>)> {
        if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            anyhow::bail!("store unreachable");
        }
        self.inner.load().await
    }

    async fn save(
        &self,
        state: &tegata::model::State,
        version: Option<u64>,
    ) -> Result<u64, tegata::store::SaveError> {
        if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            return Err(anyhow::anyhow!("store unreachable").into());
        }
        self.inner.save(state, version).await
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_sign_out_says_so_and_keeps_the_cookie() {
    let dir = temp_dir("sign-out");
    let store = Arc::new(FailingStore::default());
    let app = cli_with(&dir, &[]).build_with_store(Some(store.clone())).await.unwrap();
    let app: Arc<App> = Arc::new(app);
    let session = app.open_session(1).await.unwrap();
    let h = Harness { app, dir, cookie: format!("tegata_session={session}") };
    for (failing, expected, sessions) in
        [(true, StatusCode::SERVICE_UNAVAILABLE, 1), (false, StatusCode::NO_CONTENT, 0)]
    {
        store.failing.store(failing, std::sync::atomic::Ordering::SeqCst);
        let (status, body, headers) = h.call("POST", "/api/auth/logout", None, true).await;
        assert_eq!(status, expected);
        assert_eq!(h.app.db.read().sessions.len(), sessions);
        assert_eq!(headers.contains_key(header::SET_COOKIE), !failing, "{headers:?}");
        assert_eq!(String::from_utf8(body).unwrap().contains("may still be signed in"), failing);
    }
}

#[tokio::test(start_paused = true)]
async fn a_replica_that_cannot_reload_stops_answering() {
    let dir = temp_dir("stale");
    let store = Arc::new(FailingStore::default());
    let cli = cli_with(&dir, &["--max-state-age-seconds", "1"]);
    let app: Arc<App> = Arc::new(cli.build_with_store(Some(store.clone())).await.unwrap());
    let session = app.open_session(1).await.unwrap();
    let h = Harness { app, dir, cookie: format!("tegata_session={session}") };
    let fp = installed(&h, "phone", &["everyone"]).await;
    with_passkey(&h, &passkey("key")).await;
    let health = |router: axum::Router| async move {
        let req = Request::builder().uri("/healthz").body(Body::empty()).unwrap();
        router.oneshot(req).await.unwrap().status()
    };
    assert_eq!(h.authz(&fp).await, StatusCode::OK);

    store.failing.store(true, std::sync::atomic::Ordering::SeqCst);
    tokio::time::advance(std::time::Duration::from_millis(1200)).await;
    assert!(h.app.db.refresh().await.is_err());
    assert_eq!(h.authz(&fp).await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(health(tegata::router(h.app.clone())).await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(health(tegata::authz_router(h.app.clone())).await, StatusCode::OK, "liveness");
    let start = json!({ "name": "another" });
    let session_routes = [
        ("GET", "/api/session".to_owned(), None),
        ("POST", "/api/auth/register/start".to_owned(), Some(start)),
    ];
    for (method, uri, body) in admin_routes().into_iter().chain(session_routes) {
        let (status, _, _) = h.call(method, &uri, body, true).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{method} {uri}");
    }
    let cookies = format!("{}; tegata_challenge=any", h.cookie);
    let answer = Some(json!({ "credential": forged_attestation() }));
    let (status, _, _) =
        h.browser("203.0.113.1", &cookies, "POST", "/api/auth/register/finish", answer).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "register/finish");
    let (status, _, _) = h.call("GET", "/api/session", None, false).await;
    assert_eq!(status, StatusCode::OK, "nothing to decide without a cookie");

    store.failing.store(false, std::sync::atomic::Ordering::SeqCst);
    h.app.db.refresh().await.unwrap();
    assert_eq!(h.authz(&fp).await, StatusCode::OK);
    assert_eq!(health(tegata::router(h.app.clone())).await, StatusCode::OK);
    assert_eq!(h.json("GET", "/api/devices", None).await.0, StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn an_unused_link_stops_working_when_it_expires() {
    let clock = tegata::clock::FakeClock::starting_now();
    let h = harness_on(clock.clone()).await;
    let (status, created) = h.json("POST", "/api/devices", Some(json!({"name": "phone"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let token = token_of(&created);

    clock.advance(time::Duration::minutes(29));
    let (status, _) = h.json("GET", &format!("/api/enroll/{token}"), None).await;
    assert_eq!(status, StatusCode::OK);

    clock.advance(time::Duration::minutes(1));
    let (status, _) = h.json("GET", &format!("/api/enroll/{token}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = h.call("GET", &format!("/enroll/{token}/device.p12"), None, false).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test(start_paused = true)]
async fn version_and_health_answer_without_a_session() {
    let h = harness().await;
    let (status, body, _) = h.call("GET", "/version", None, false).await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body, json!({ "version": env!("CARGO_PKG_VERSION") }));
    let (status, _, _) = h.call("GET", "/healthz", None, false).await;
    assert_eq!(status, StatusCode::OK);
}

fn cookie_of(headers: &header::HeaderMap, name: &str) -> String {
    let all = headers.get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok());
    all.filter_map(|v| v.split(';').next())
        .find(|v| v.strip_prefix(name).is_some_and(|v| v.len() > 1))
        .unwrap_or_else(|| panic!("no {name} cookie"))
        .to_owned()
}

/// Two replicas on one store, nobody set up yet.
async fn replica(store: &Arc<dyn tegata::store::Store>) -> Harness {
    let dir = std::env::temp_dir().join(format!("tegata-soft-{}", uuid::Uuid::new_v4()));
    let cli = cli_with(&dir, &["--setup-token", "setup"]);
    let app: Arc<App> = Arc::new(cli.build_with_store(Some(store.clone())).await.unwrap());
    Harness { app, dir, cookie: String::new() }
}

type Answer = (StatusCode, Value, header::HeaderMap);

async fn start_setup(h: &Harness, key: &mut SoftKey) -> (String, Value) {
    let body = json!({ "name": "soft", "setup_token": "setup" });
    let (status, options, headers) =
        h.browser("203.0.113.1", "", "POST", "/api/auth/register/start", Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{options}");
    (challenge_cookie(&headers), json!({ "credential": key.register(&options) }))
}

async fn finish_setup(h: &Harness, (challenge, answer): (String, Value)) -> Answer {
    h.browser("203.0.113.1", &challenge, "POST", "/api/auth/register/finish", Some(answer)).await
}

async fn sign_in(h: &Harness, key: &SoftKey) -> Answer {
    let (status, options, headers) =
        h.browser("203.0.113.1", "", "POST", "/api/auth/login/start", None).await;
    assert_eq!(status, StatusCode::OK, "{options}");
    let challenge = challenge_cookie(&headers);
    let answer = Some(key.sign(&options));
    h.browser("203.0.113.1", &challenge, "POST", "/api/auth/login/finish", answer).await
}

#[tokio::test]
async fn a_real_passkey_sets_up_and_signs_in_over_http() {
    let store: Arc<dyn tegata::store::Store> = Arc::new(tegata::store::MemoryStore::default());
    let h = replica(&store).await;
    let mut key = SoftKey::new(1);
    let setup = start_setup(&h, &mut key).await;
    let (status, body, first) = finish_setup(&h, setup).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body, second) = sign_in(&h, &key).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    for headers in [first, second] {
        let session = cookie_of(&headers, "tegata_session");
        let (status, _, _) = h.browser("203.0.113.1", &session, "GET", "/api/devices", None).await;
        assert_eq!(status, StatusCode::OK);
        let gone = |v: &header::HeaderValue| v.to_str().unwrap().starts_with("tegata_challenge=;");
        assert!(headers.get_all(header::SET_COOKIE).iter().any(gone), "{headers:?}");
    }
    let state = h.app.db.read();
    assert!(state.passkeys[0].last_used_at.is_some());
    assert_eq!(state.sessions.len(), 2);
}

#[tokio::test]
async fn a_second_first_setup_is_refused() {
    let store: Arc<dyn tegata::store::Store> = Arc::new(tegata::store::MemoryStore::default());
    let (a, b) = (replica(&store).await, replica(&store).await);
    let (mut key, mut late) = (SoftKey::new(1), SoftKey::new(2));
    let first = start_setup(&a, &mut key).await;
    let second = start_setup(&b, &mut late).await;
    assert_eq!(finish_setup(&a, first).await.0, StatusCode::NO_CONTENT);
    let (status, body, headers) = finish_setup(&b, second).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.to_string().contains("setup was already completed"), "{body}");
    assert!(!headers.contains_key(header::SET_COOKIE));
    let (state, _) = store.load().await.unwrap();
    assert_eq!((state.passkeys.len(), state.sessions.len()), (1, 1));
}

/// Holds the write of a first passkey until another one is ready, too.
struct TwoFirstsStore {
    inner: tegata::store::MemoryStore,
    both: tokio::sync::Barrier,
}

#[async_trait::async_trait]
impl tegata::store::Store for TwoFirstsStore {
    async fn load(&self) -> anyhow::Result<(tegata::model::State, Option<u64>)> {
        self.inner.load().await
    }

    async fn save(
        &self,
        state: &tegata::model::State,
        version: Option<u64>,
    ) -> Result<u64, tegata::store::SaveError> {
        if state.passkeys.len() == 1 {
            self.both.wait().await;
        }
        self.inner.save(state, version).await
    }
}

#[tokio::test]
async fn of_two_first_setups_at_the_same_moment_one_wins() {
    let inner = tegata::store::MemoryStore::default();
    let store: Arc<dyn tegata::store::Store> =
        Arc::new(TwoFirstsStore { inner, both: tokio::sync::Barrier::new(2) });
    let (a, b) = (replica(&store).await, replica(&store).await);
    let first = start_setup(&a, &mut SoftKey::new(1)).await;
    let second = start_setup(&b, &mut SoftKey::new(2)).await;
    let both = async { tokio::join!(finish_setup(&a, first), finish_setup(&b, second)) };
    let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(10), both).await.unwrap();
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::NO_CONTENT, StatusCode::CONFLICT], "{} {}", a.1, b.1);
    let cookies = [a.2, b.2].iter().filter(|h| h.contains_key(header::SET_COOKIE)).count();
    let (state, _) = store.load().await.unwrap();
    assert_eq!((cookies, state.passkeys.len(), state.sessions.len()), (1, 1, 1));
}

#[tokio::test]
async fn two_sign_ins_with_the_same_counter_are_not_both_accepted() {
    let store: Arc<dyn tegata::store::Store> = Arc::new(tegata::store::MemoryStore::default());
    let (a, b) = (replica(&store).await, replica(&store).await);
    let mut key = SoftKey::new(1);
    let setup = start_setup(&a, &mut key).await;
    assert_eq!(finish_setup(&a, setup).await.0, StatusCode::NO_CONTENT);
    b.app.db.refresh().await.unwrap();

    let start = async |h: &Harness, key: &SoftKey| {
        let (_, options, headers) =
            h.browser("203.0.113.1", "", "POST", "/api/auth/login/start", None).await;
        (challenge_cookie(&headers), Some(key.sign(&options)))
    };
    let finish = async |h: &Harness, (challenge, answer): (String, Option<Value>)| {
        h.browser("203.0.113.1", &challenge, "POST", "/api/auth/login/finish", answer).await
    };
    key.counter = 1;
    let (original, clone) = (start(&a, &key).await, start(&b, &key).await);
    key.counter = 2;
    let next = start(&b, &key).await;
    assert_eq!(finish(&a, original).await.0, StatusCode::NO_CONTENT);
    let (status, body, headers) = finish(&b, clone).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!headers.contains_key(header::SET_COOKIE));
    assert_eq!(finish(&b, next).await.0, StatusCode::NO_CONTENT, "the counter moved on");
    assert_eq!(store.load().await.unwrap().0.sessions.len(), 3);
}

#[tokio::test]
async fn refused_sign_ins_and_registrations_set_no_cookie() {
    let h = harness().await;
    let wrong = json!({ "name": "x", "setup_token": "wrong" });
    let refused = async |cookies: &str, uri: &str, body: Value| {
        let (status, _, headers) = h.browser("203.0.113.1", cookies, "POST", uri, Some(body)).await;
        assert!(status.is_client_error(), "{uri}: {status}");
        assert!(!headers.contains_key(header::SET_COOKIE), "{uri}: {headers:?}");
        status
    };
    refused("", "/api/auth/register/start", wrong).await;
    refused("", "/api/auth/login/start", json!({})).await;
    with_passkey(&h, &passkey("key")).await;
    let (_, _, headers) = h.browser("203.0.113.1", "", "POST", "/api/auth/login/start", None).await;
    let challenge = challenge_cookie(&headers);
    let status = refused(&challenge, "/api/auth/login/finish", forged_assertion()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    refused("", "/api/auth/login/finish", forged_assertion()).await;
    let answer = json!({ "credential": forged_attestation() });
    refused(&challenge, "/api/auth/register/finish", answer).await;
}

#[derive(Clone, Copy, Debug)]
enum Deleted {
    BeforeTheWrite,
    AfterTheWrite,
    BeforeASecondIsAdded,
    SessionsBeforeARemoval,
    HigherCounterBeforeTheWrite,
}

/// Another replica deletes the passkeys around the write that notes the first use of one, or
/// just before the write that adds a second; or it ends all sessions before one is removed,
/// or stores a higher counter just before a sign-in is stored.
#[derive(Default)]
struct RacingStore {
    inner: tegata::store::MemoryStore,
    race: std::sync::Mutex<Option<Deleted>>,
}

impl RacingStore {
    async fn delete_passkeys(&self) {
        use tegata::store::Store;
        let (mut state, version) = self.inner.load().await.unwrap();
        state.passkeys.clear();
        state.sessions.retain(|s| s.passkey_id.is_none());
        self.inner.save(&state, version).await.unwrap();
    }
}

#[async_trait::async_trait]
impl tegata::store::Store for RacingStore {
    async fn load(&self) -> anyhow::Result<(tegata::model::State, Option<u64>)> {
        self.inner.load().await
    }

    async fn save(
        &self,
        state: &tegata::model::State,
        version: Option<u64>,
    ) -> Result<u64, tegata::store::SaveError> {
        let used = state.passkeys.iter().any(|p| p.last_used_at.is_some());
        let second = state.passkeys.len() == 2;
        let race = self.race.lock().unwrap().take_if(|race| match race {
            Deleted::BeforeTheWrite
            | Deleted::AfterTheWrite
            | Deleted::HigherCounterBeforeTheWrite => used,
            Deleted::BeforeASecondIsAdded => second,
            Deleted::SessionsBeforeARemoval => state.passkeys.len() == 1,
        });
        if matches!(race, Some(Deleted::BeforeTheWrite | Deleted::BeforeASecondIsAdded)) {
            self.delete_passkeys().await;
        }
        if matches!(race, Some(Deleted::SessionsBeforeARemoval)) {
            let (mut state, version) = self.inner.load().await?;
            state.sessions.clear();
            self.inner.save(&state, version).await?;
        }
        if matches!(race, Some(Deleted::HigherCounterBeforeTheWrite)) {
            let (mut state, version) = self.inner.load().await?;
            let mut passkey = serde_json::to_value(&state.passkeys[0].passkey).unwrap();
            passkey["cred"]["counter"] = 9.into();
            state.passkeys[0].passkey = serde_json::from_value(passkey).unwrap();
            self.inner.save(&state, version).await?;
        }
        let saved = self.inner.save(state, version).await;
        if matches!(race, Some(Deleted::AfterTheWrite)) {
            self.delete_passkeys().await;
        }
        saved
    }
}

#[tokio::test]
async fn a_passkey_deleted_during_its_sign_in_leaves_no_session() {
    for (deleted, expected) in [
        (Deleted::BeforeTheWrite, StatusCode::FORBIDDEN),
        (Deleted::AfterTheWrite, StatusCode::NO_CONTENT),
    ] {
        let racing = Arc::new(RacingStore::default());
        let store: Arc<dyn tegata::store::Store> = racing.clone();
        let h = replica(&store).await;
        let mut key = SoftKey::new(1);
        let setup = start_setup(&h, &mut key).await;
        assert_eq!(finish_setup(&h, setup).await.0, StatusCode::NO_CONTENT);
        *racing.race.lock().unwrap() = Some(deleted);
        let (status, body, headers) = sign_in(&h, &key).await;
        assert!(racing.race.lock().unwrap().is_none(), "{deleted:?}: the race never happened");
        let (state, _) = store.load().await.unwrap();
        assert_eq!(state.sessions.len(), 0, "{deleted:?}: a session outlived its passkey");
        assert_eq!(status, expected, "{deleted:?}: {body}");
        if status.is_success() {
            h.app.db.refresh().await.unwrap();
            let session = cookie_of(&headers, "tegata_session");
            let (status, _, _) =
                h.browser("203.0.113.1", &session, "GET", "/api/devices", None).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        } else {
            assert!(!headers.contains_key(header::SET_COOKIE));
        }
    }
}

#[tokio::test]
async fn a_higher_counter_stored_during_the_sign_in_refuses_it() {
    let racing = Arc::new(RacingStore::default());
    let store: Arc<dyn tegata::store::Store> = racing.clone();
    let h = replica(&store).await;
    let mut key = SoftKey::new(1);
    let setup = start_setup(&h, &mut key).await;
    assert_eq!(finish_setup(&h, setup).await.0, StatusCode::NO_CONTENT);
    key.counter = 5;
    *racing.race.lock().unwrap() = Some(Deleted::HigherCounterBeforeTheWrite);
    let (status, body, headers) = sign_in(&h, &key).await;
    assert!(racing.race.lock().unwrap().is_none(), "the race never happened");
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(!headers.contains_key(header::SET_COOKIE));
    let (state, _) = store.load().await.unwrap();
    let passkey = serde_json::to_value(&state.passkeys[0].passkey).unwrap();
    assert_eq!((state.sessions.len(), &passkey["cred"]["counter"]), (1, &json!(9)));
    key.counter = 10;
    assert_eq!(sign_in(&h, &key).await.0, StatusCode::NO_CONTENT, "a retry works");
}

#[tokio::test]
async fn a_sign_in_that_changes_only_the_backup_state_stores_it() {
    let store: Arc<dyn tegata::store::Store> = Arc::new(tegata::store::MemoryStore::default());
    let h = replica(&store).await;
    let mut key = SoftKey::new(1);
    key.backed_up = false;
    let setup = start_setup(&h, &mut key).await;
    assert_eq!(finish_setup(&h, setup).await.0, StatusCode::NO_CONTENT);
    for backed_up in [false, true] {
        key.backed_up = backed_up;
        let (status, body, _) = sign_in(&h, &key).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (state, _) = store.load().await.unwrap();
        let passkey = serde_json::to_value(&state.passkeys[0].passkey).unwrap();
        assert_eq!(passkey["cred"]["backup_state"], backed_up);
    }
}

#[tokio::test]
async fn a_passkey_cannot_be_added_once_its_session_has_ended() {
    for deleted in [None, Some(Deleted::BeforeASecondIsAdded)] {
        let racing = Arc::new(RacingStore::default());
        let store: Arc<dyn tegata::store::Store> = racing.clone();
        let h = replica(&store).await;
        let setup = start_setup(&h, &mut SoftKey::new(1)).await;
        let session = cookie_of(&finish_setup(&h, setup).await.2, "tegata_session");
        let body = Some(json!({ "name": "second" }));
        let (status, options, headers) =
            h.browser("203.0.113.1", &session, "POST", "/api/auth/register/start", body).await;
        assert_eq!(status, StatusCode::OK, "{options}");
        let cookies = format!("{session}; {}", challenge_cookie(&headers));
        let answer = Some(json!({ "credential": SoftKey::new(2).register(&options) }));

        *racing.race.lock().unwrap() = deleted;
        let (status, body, _) =
            h.browser("203.0.113.1", &cookies, "POST", "/api/auth/register/finish", answer).await;
        assert!(racing.race.lock().unwrap().is_none(), "the race never happened");
        let kept = store.load().await.unwrap().0.passkeys.len();
        let expected = match deleted {
            None => (StatusCode::NO_CONTENT, 2),
            Some(_) => (StatusCode::UNAUTHORIZED, 0),
        };
        assert_eq!((status, kept), expected, "{deleted:?}: {body}");
    }
}

#[tokio::test]
async fn a_session_counts_only_while_its_passkey_is_stored() {
    let h = harness().await;
    let key = passkey("key");
    let session = |token: &str, by: uuid::Uuid| tegata::account::SessionRecord {
        token_hash: tegata::util::sha256_hex(token.as_bytes()),
        expires_at: h.app.clock.now() + time::Duration::hours(1),
        passkey_id: Some(by),
        authenticated_at: Some(h.app.clock.now()),
    };
    let sessions = [session("owner", key.id), session("orphan", uuid::Uuid::new_v4())];
    with_passkey(&h, &key).await;
    let stored = h.app.db.update(|s| {
        s.sessions.extend(sessions.iter().cloned());
        Ok::<_, anyhow::Error>(())
    });
    stored.await.unwrap();
    for (token, expected) in [("owner", StatusCode::OK), ("orphan", StatusCode::UNAUTHORIZED)] {
        let cookie = format!("tegata_session={token}");
        let (status, _, _) = h.browser("203.0.113.1", &cookie, "GET", "/api/devices", None).await;
        assert_eq!(status, expected, "{token}");
    }
}

#[tokio::test]
async fn a_passkey_is_removed_through_another_replica_only_by_a_live_session() {
    for race in [None, Some(Deleted::SessionsBeforeARemoval)] {
        let racing = Arc::new(RacingStore::default());
        let store: Arc<dyn tegata::store::Store> = racing.clone();
        let (a, b) = (replica(&store).await, replica(&store).await);
        let setup = start_setup(&a, &mut SoftKey::new(1)).await;
        let session = cookie_of(&finish_setup(&a, setup).await.2, "tegata_session");
        let other = passkey("other");
        with_passkey(&a, &other).await;
        b.app.db.refresh().await.unwrap();

        *racing.race.lock().unwrap() = race;
        let uri = format!("/api/passkeys/{}", other.id);
        let (status, body, _) = b.browser("203.0.113.1", &session, "DELETE", &uri, None).await;
        assert!(racing.race.lock().unwrap().is_none(), "the race never happened");
        let kept = store.load().await.unwrap().0.passkeys.len();
        let expected = match race {
            None => (StatusCode::NO_CONTENT, 1),
            Some(_) => (StatusCode::UNAUTHORIZED, 2),
        };
        assert_eq!((status, kept), expected, "{race:?}: {body}");
    }
}

/// What the UI reads from the three answers that are not lists of stored things.
#[tokio::test(start_paused = true)]
async fn session_config_and_install_link_keep_their_shape() {
    let clock = tegata::clock::FakeClock::starting_now();
    let h = harness_on(clock).await;
    let fp = installed(&h, "laptop", &["admin"]).await;
    let session = |authenticated: bool, setup_required: bool| {
        json!({
            "authenticated": authenticated,
            "passkey": null,
            "setup_required": setup_required,
            "rp_name": h.app.settings.rp_name,
            "feedback_url": null,
        })
    };
    let (status, body) = h.json("GET", "/api/session", None).await;
    assert_eq!((status, body), (StatusCode::OK, session(true, true)));
    with_passkey(&h, &passkey("key")).await;
    let (status, body, _) = h.browser("203.0.113.7", "", "GET", "/api/session", None).await;
    assert_eq!((status, body), (StatusCode::OK, session(false, false)));

    let rfc3339 =
        |t: time::OffsetDateTime| t.format(&time::format_description::well_known::Rfc3339).unwrap();
    let config = |this_device: Value| {
        let s = &h.app.settings;
        json!({
            "own_host": "tegata.test",
            "this_device": this_device,
            "validity_days": {
                "default": s.default_validity_days,
                "max": s.max_validity_days,
                "presets": s.validity_presets,
            },
            "expiring_days": s.expiring_days,
            "stale_days": s.stale_days,
            "enrollment_minutes": s.enrollment_minutes,
            "ca_subject": h.app.ca.subject(),
            "ca_not_after": rfc3339(h.app.ca.not_after()),
        })
    };
    let plain = h.json("GET", "/api/config", None).await;
    assert_eq!(plain, (StatusCode::OK, config(Value::Null)));
    let foreign = h.json_from("00ff", "GET", "/api/config", None).await;
    assert_eq!(foreign, (StatusCode::OK, config(json!({ "name": null }))));
    let known = h.json_from(&fp, "GET", "/api/config", None).await;
    let laptop = json!({ "name": "laptop", "groups": ["admin"] });
    assert_eq!(known, (StatusCode::OK, config(laptop)));
    let (status, body, _) = h.browser("203.0.113.7", "", "GET", "/api/config", None).await;
    assert_eq!((status, body), (StatusCode::UNAUTHORIZED, json!({ "error": "not signed in" })));

    let (_, created) = h.json("POST", "/api/devices", Some(json!({ "name": "phone" }))).await;
    let uri = format!("/api/enroll/{}", token_of(&created));
    let link = json!({ "device_name": "phone", "expires_at": created["enrollment"]["expires_at"] });
    assert_eq!(h.json("GET", &uri, None).await, (StatusCode::OK, link));
    let unknown = h.json("GET", "/api/enroll/unknown", None).await;
    assert_eq!(unknown, (StatusCode::NOT_FOUND, json!({ "error": "not found" })));
}

#[tokio::test(start_paused = true)]
async fn a_feedback_server_is_named_and_an_own_host_that_no_rule_can_name_is_null() {
    let dir = temp_dir("own-host");
    let cli = <Cli as clap::Parser>::parse_from([
        "tegata",
        "--public-url",
        "https://under_score.test",
        "--feedback-url",
        "https://feedback.test/in",
        "--backend",
        "memory",
        "--data-dir",
        dir.to_str().unwrap(),
    ]);
    let app: Arc<App> = Arc::new(cli.build().await.unwrap());
    let session = app.open_session(1).await.unwrap();
    let h = Harness { app, dir, cookie: format!("tegata_session={session}") };
    let (status, body) = h.json("GET", "/api/session", None).await;
    assert_eq!(
        (status, &body["feedback_url"]),
        (StatusCode::OK, &json!("https://feedback.test/in"))
    );
    let (status, body) = h.json("GET", "/api/config", None).await;
    assert_eq!((status, body.get("own_host")), (StatusCode::OK, Some(&Value::Null)));
}

#[tokio::test(start_paused = true)]
async fn sightings_survive_a_write_that_failed() {
    let dir = temp_dir("sightings");
    let store = Arc::new(FailingStore::default());
    let clock = tegata::clock::FakeClock::starting_now();
    let built = cli_with(&dir, &[]).build_with(Some(store.clone()), clock.clone()).await;
    let app: Arc<App> = Arc::new(built.unwrap());
    let session = app.open_session(1).await.unwrap();
    let h = Harness { app, dir, cookie: format!("tegata_session={session}") };
    let quiet = installed(&h, "quiet", &["everyone"]).await;
    let busy = installed(&h, "busy", &["everyone"]).await;

    h.authz_host("before.test", &quiet).await;
    h.authz_host("before.test", &busy).await;
    let first = h.app.clock.now();
    store.failing.store(true, std::sync::atomic::Ordering::SeqCst);
    let during_the_write = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        clock.advance(time::Duration::seconds(30));
        h.authz_host("during.test", &busy).await;
    };
    let (written, ()) = tokio::join!(h.app.flush_seen(), during_the_write);
    assert!(written.is_err());
    let second = h.app.clock.now();
    store.failing.store(false, std::sync::atomic::Ordering::SeqCst);
    h.app.flush_seen().await.unwrap();

    let state = h.app.db.read();
    let seen = |name: &str| {
        state.devices.iter().find(|d| d.name == name).unwrap().last_seen.as_ref().unwrap().at
    };
    assert_eq!(seen("quiet"), first, "kept from before the failure");
    assert_eq!(seen("busy"), second, "the newer sighting wins");
    for host in ["before.test", "during.test"] {
        assert!(state.apps.iter().any(|a| a.host == host), "{host} is listed");
    }
}

/// Moves the only open link into the form tegata up to 0.14.6 stored.
async fn store_link_as_before(h: &Harness, token: &str, p12: &[u8], profile: &str) {
    use base64::Engine;
    let p12 = base64::engine::general_purpose::STANDARD.encode(p12);
    h.app
        .db
        .update(|s| {
            let link = &mut s.enrollments[0];
            link.token_hash = tegata::util::sha256_hex(token.as_bytes());
            link.p12_base64.clone_from(&p12);
            profile.clone_into(&mut link.mobileconfig);
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_stored_link_opens_only_with_its_token() {
    let h = harness().await;
    let (_, created) = h.json("POST", "/api/devices", Some(json!({ "name": "phone" }))).await;
    let token = token_of(&created);
    let stored = h.app.db.read();
    let [link] = &stored.enrollments[..] else { panic!("one link") };
    let old_id = tegata::util::sha256_hex(token.as_bytes());
    assert_ne!(link.token_hash, old_id, "0.14.6 finds no link, instead of handing out ciphertext");
    assert!(!link.mobileconfig.contains("plist"));

    let uri = format!("/enroll/{token}/profile.mobileconfig");
    let (status, profile, _) = h.call("GET", &uri, None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8(profile).unwrap().contains("com.apple.security.pkcs12"));
    assert_eq!(h.call("GET", &uri, None, false).await.0, StatusCode::NOT_FOUND, "links work once");
}

#[tokio::test(start_paused = true)]
async fn a_link_stored_by_an_older_version_still_works() {
    for (file, expected) in [("device.p12", "old p12"), ("profile.mobileconfig", "<plist/>")] {
        let h = harness().await;
        let (_, created) = h.json("POST", "/api/devices", Some(json!({ "name": "phone" }))).await;
        let token = token_of(&created);
        store_link_as_before(&h, &token, b"old p12", "<plist/>").await;
        let (status, info) = h.json("GET", &format!("/api/enroll/{token}"), None).await;
        assert_eq!((status, &info["device_name"]), (StatusCode::OK, &json!("phone")));
        let uri = format!("/enroll/{token}/{file}");
        let (status, body, _) = h.call("GET", &uri, None, false).await;
        assert_eq!((status, &body[..]), (StatusCode::OK, expected.as_bytes()));
        assert_eq!(h.call("GET", &uri, None, false).await.0, StatusCode::NOT_FOUND);
    }
}

#[tokio::test(start_paused = true)]
async fn a_damaged_link_is_not_used_up() {
    let h = harness().await;
    let (_, created) = h.json("POST", "/api/devices", Some(json!({ "name": "phone" }))).await;
    let uri = format!("/enroll/{}/device.p12", token_of(&created));
    let good = h.app.db.read().enrollments[0].p12_base64.clone();
    let put = async |p12: &str| {
        h.app
            .db
            .update(|s| {
                p12.clone_into(&mut s.enrollments[0].p12_base64);
                Ok::<_, anyhow::Error>(())
            })
            .await
            .unwrap();
    };
    put(&good.replace(&good[20..24], "AAAA")).await;
    let (status, body, _) = h.call("GET", &uri, None, false).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body, br#"{"error":"internal error"}"#);
    let (_, devices) = h.json("GET", "/api/devices", None).await;
    assert_eq!(devices[0]["cert"]["state"], "pending");
    put(&good).await;
    assert_eq!(h.call("GET", &uri, None, false).await.0, StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn asking_for_the_headers_of_a_download_does_not_use_the_link_up() {
    let h = harness().await;
    for file in ["device.p12", "profile.mobileconfig"] {
        let (_, created) = h.json("POST", "/api/devices", Some(json!({ "name": file }))).await;
        let uri = format!("/enroll/{}/{file}", token_of(&created));
        let (status, body, headers) = h.call("HEAD", &uri, None, false).await;
        assert_eq!((status, body.len()), (StatusCode::METHOD_NOT_ALLOWED, 0), "{file}");
        assert_eq!(headers[header::ALLOW], "GET");
        assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
        let id = created["device"]["id"].clone();
        let state = async || {
            let (_, devices) = h.json("GET", "/api/devices", None).await;
            let devices = devices.as_array().unwrap().clone();
            devices.into_iter().find(|d| d["id"] == id).unwrap()["cert"]["state"].clone()
        };
        assert_eq!(state().await, "pending", "{file}");
        assert_eq!(h.call("GET", &uri, None, false).await.0, StatusCode::OK, "{file}");
        assert_eq!(state().await, "active", "{file}");
    }
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
#[allow(clippy::literal_string_with_formatting_args)]
async fn the_log_never_holds_an_install_link() {
    let h = harness().await;
    let (_, created) = h.json("POST", "/api/devices", Some(json!({ "name": "phone" }))).await;
    let token = token_of(&created);
    let log = LogBuffer::default();
    let writer = log.clone();
    // With a single subscriber alive, tracing lets whichever thread meets a log line first switch
    // it off for all, and the other tests' threads have none.
    let _second = tracing::Dispatch::new(tracing_subscriber::registry());
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish(),
    );
    for path in ["enroll/{t}", "api/enroll/{t}", "enroll/{t}/nothing", "enroll/{t}/device.p12"] {
        h.call("GET", &format!("/{}", path.replace("{t}", &token)), None, false).await;
    }
    h.call("GET", &format!("/enroll/{token}/device.p12"), None, false).await;
    let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(!log.contains(&token), "{log}");
    for route in ["/api/enroll/{token}", "/enroll/{token}/device.p12", "the UI"] {
        assert!(log.contains(route), "{route} is named: {log}");
    }
}

/// Builds the client data as JSON nested in JSON strings, the shape older serde_json skipped
/// recursively, as deep as the 64 KiB body limit allows.
fn nested_past_the_limit(answer: &Value) -> Value {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let client = answer["response"]["clientDataJSON"].as_str().unwrap();
    let client = String::from_utf8(URL_SAFE_NO_PAD.decode(client).unwrap()).unwrap();
    let mut nested = "1".to_owned();
    let mut largest = answer.clone();
    loop {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
        let hostile = format!(r#"{},"x":{nested}}}"#, client.strip_suffix('}').unwrap());
        let mut next = answer.clone();
        next["response"]["clientDataJSON"] = URL_SAFE_NO_PAD.encode(hostile).into();
        if json!({ "credential": next }).to_string().len() > 64 * 1024 {
            return largest;
        }
        largest = next;
    }
}

#[tokio::test]
async fn deeply_nested_client_data_is_refused_and_does_not_end_the_process() {
    let store: Arc<dyn tegata::store::Store> = Arc::new(tegata::store::MemoryStore::default());
    let h = replica(&store).await;
    let mut key = SoftKey::new(1);
    let (challenge, answer) = start_setup(&h, &mut key).await;
    let hostile = json!({ "credential": nested_past_the_limit(&answer["credential"]) });
    let (status, body, _) = finish_setup(&h, (challenge, hostile)).await;
    assert!(status.is_client_error() && status != StatusCode::PAYLOAD_TOO_LARGE, "{status} {body}");

    let setup = start_setup(&h, &mut key).await;
    assert_eq!(finish_setup(&h, setup).await.0, StatusCode::NO_CONTENT);
    let (_, options, headers) =
        h.browser("203.0.113.1", "", "POST", "/api/auth/login/start", None).await;
    let hostile = nested_past_the_limit(&key.sign(&options));
    let challenge = challenge_cookie(&headers);
    let (status, body, headers) =
        h.browser("203.0.113.1", &challenge, "POST", "/api/auth/login/finish", Some(hostile)).await;
    assert!(status.is_client_error() && status != StatusCode::PAYLOAD_TOO_LARGE, "{status} {body}");
    assert!(!headers.contains_key(header::SET_COOKIE));
    assert_eq!(sign_in(&h, &key).await.0, StatusCode::NO_CONTENT, "still signing people in");
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Lost {
    /// The write was stored, its answer never came.
    Answer,
    /// The write never arrived.
    Write,
    /// The write is stored only when the next one arrives.
    UntilTheNext,
    /// The write never arrived, and another replica served the link in the same second.
    ToAnotherDownload,
    /// The write was stored, and the device was revoked before anybody looked.
    AnswerAndRevoked,
    /// The write was stored, and a replica older than the mark of a download wrote after it.
    AnswerAndMark,
}

/// Loses the first write that uses up a link, in the given way.
#[derive(Default)]
struct LosingStore {
    inner: tegata::store::MemoryStore,
    lose: std::sync::Mutex<Option<Lost>>,
    late: std::sync::Mutex<Option<(tegata::model::State, Option<u64>)>>,
}

impl LosingStore {
    async fn change(&self, f: impl FnOnce(&mut tegata::devices::CertRecord)) {
        use tegata::store::Store;
        let (mut state, version) = self.inner.load().await.unwrap();
        f(state.devices[0].certs.last_mut().unwrap());
        self.inner.save(&state, version).await.unwrap();
    }
}

#[async_trait::async_trait]
impl tegata::store::Store for LosingStore {
    async fn load(&self) -> anyhow::Result<(tegata::model::State, Option<u64>)> {
        self.inner.load().await
    }

    async fn save(
        &self,
        state: &tegata::model::State,
        version: Option<u64>,
    ) -> Result<u64, tegata::store::SaveError> {
        let late = self.late.lock().unwrap().take();
        if let Some((state, version)) = late {
            self.inner.save(&state, version).await.unwrap();
        }
        let uses_up = state.enrollments.is_empty()
            && state.devices.iter().any(|d| d.certs.last().unwrap().enrolled_at.is_some());
        let Some(lost) = self.lose.lock().unwrap().take_if(|_| uses_up) else {
            return self.inner.save(state, version).await;
        };
        match lost {
            Lost::Answer | Lost::AnswerAndRevoked | Lost::AnswerAndMark => {
                self.inner.save(state, version).await?;
            }
            Lost::Write => {}
            Lost::UntilTheNext => *self.late.lock().unwrap() = Some((state.clone(), version)),
            Lost::ToAnotherDownload => {
                let mut theirs = state.clone();
                let cert = theirs.devices[0].certs.last_mut().unwrap();
                cert.installed_by = Some(uuid::Uuid::new_v4());
                self.inner.save(&theirs, version).await?;
            }
        }
        if lost == Lost::AnswerAndRevoked {
            self.change(|cert| cert.revoked_at = cert.enrolled_at).await;
        }
        if lost == Lost::AnswerAndMark {
            self.change(|cert| cert.installed_by = None).await;
        }
        Err(anyhow::anyhow!("connection lost").into())
    }
}

#[tokio::test(start_paused = true)]
async fn a_download_survives_a_lost_answer_but_never_serves_two() {
    for (lost, expected) in [
        (Lost::Answer, StatusCode::OK),
        (Lost::Write, StatusCode::OK),
        (Lost::UntilTheNext, StatusCode::OK),
        (Lost::ToAnotherDownload, StatusCode::NOT_FOUND),
        (Lost::AnswerAndRevoked, StatusCode::NOT_FOUND),
        (Lost::AnswerAndMark, StatusCode::NOT_FOUND),
    ] {
        let losing = Arc::new(LosingStore::default());
        let store: Arc<dyn tegata::store::Store> = losing.clone();
        let mut h = replica(&store).await;
        h.cookie = format!("tegata_session={}", h.app.open_session(1).await.unwrap());
        let old = installed(&h, "phone", &["everyone"]).await;
        let (_, devices) = h.json("GET", "/api/devices", None).await;
        let rotate = format!("/api/devices/{}/rotate", devices[0]["id"].as_str().unwrap());
        let (status, created) = h.json("POST", &rotate, Some(json!({}))).await;
        assert!(status.is_success(), "{status} {created}");
        *losing.lose.lock().unwrap() = Some(lost);

        let uri = format!("/enroll/{}/device.p12", token_of(&created));
        let (status, body, headers) = h.call("GET", &uri, None, false).await;
        assert_eq!(status, expected, "{lost:?}");
        assert!(losing.lose.lock().unwrap().is_none(), "{lost:?} happened");
        let served = headers.contains_key(header::CONTENT_DISPOSITION) && body[0] == 0x30;
        assert_eq!(served, expected == StatusCode::OK, "{lost:?}");
        assert_eq!(h.call("GET", &uri, None, false).await.0, StatusCode::NOT_FOUND, "{lost:?}");

        let (state, _) = store.load().await.unwrap();
        let [first, second] = &state.devices[0].certs[..] else { panic!("two certs") };
        assert_eq!(first.fingerprint_sha256, old);
        assert!(first.superseded && second.enrolled_at.is_some(), "{lost:?}");
        assert_eq!(first.ca_revoked_at.is_some(), served, "{lost:?}: otherwise the sweep does it");
    }
}

#[tokio::test(start_paused = true)]
async fn a_download_gives_up_on_a_dead_store_and_the_link_stays() {
    let dir = temp_dir("dead-store");
    let store = Arc::new(FailingStore::default());
    let app = cli_with(&dir, &[]).build_with_store(Some(store.clone())).await.unwrap();
    let app: Arc<App> = Arc::new(app);
    let session = app.open_session(1).await.unwrap();
    let h = Harness { app, dir, cookie: format!("tegata_session={session}") };
    let (_, created) = h.json("POST", "/api/devices", Some(json!({ "name": "phone" }))).await;
    let uri = format!("/enroll/{}/device.p12", token_of(&created));
    store.failing.store(true, std::sync::atomic::Ordering::SeqCst);
    let started = tokio::time::Instant::now();
    let (status, body, _) = h.call("GET", &uri, None, false).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body, br#"{"error":"internal error"}"#);
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    store.failing.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(h.call("GET", &uri, None, false).await.0, StatusCode::OK);
}

/// Lands the first write that uses a link up, then loses its answer, so a test can step in before
/// the resend: refresh one replica's cache, then revoke on another.
#[derive(Default)]
struct RaceStore {
    inner: tegata::store::MemoryStore,
    landed: tokio::sync::Notify,
    lose_once: std::sync::atomic::AtomicBool,
}

impl RaceStore {
    async fn revoke_last(&self) {
        use tegata::store::Store;
        let (mut state, version) = self.inner.load().await.unwrap();
        let cert = state.devices[0].certs.last_mut().unwrap();
        cert.revoked_at = cert.enrolled_at;
        self.inner.save(&state, version).await.unwrap();
    }
}

#[async_trait::async_trait]
impl tegata::store::Store for RaceStore {
    async fn load(&self) -> anyhow::Result<(tegata::model::State, Option<u64>)> {
        self.inner.load().await
    }

    async fn save(
        &self,
        state: &tegata::model::State,
        version: Option<u64>,
    ) -> Result<u64, tegata::store::SaveError> {
        let uses_up = state.enrollments.is_empty()
            && state.devices.iter().any(|d| d.certs.last().unwrap().enrolled_at.is_some());
        if uses_up && self.lose_once.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.inner.save(state, version).await?;
            self.landed.notify_one();
            return Err(anyhow::anyhow!("answer lost").into());
        }
        self.inner.save(state, version).await
    }
}

#[tokio::test(start_paused = true)]
async fn a_resend_rechecks_the_store_before_serving_its_own_write() {
    let race = Arc::new(RaceStore::default());
    let store: Arc<dyn tegata::store::Store> = race.clone();
    let mut h = replica(&store).await;
    h.cookie = format!("tegata_session={}", h.app.open_session(1).await.unwrap());
    installed(&h, "phone", &["everyone"]).await;
    let (_, devices) = h.json("GET", "/api/devices", None).await;
    let rotate = format!("/api/devices/{}/rotate", devices[0]["id"].as_str().unwrap());
    let (status, created) = h.json("POST", &rotate, Some(json!({}))).await;
    assert!(status.is_success(), "{status} {created}");
    let token = token_of(&created);

    race.lose_once.store(true, std::sync::atomic::Ordering::SeqCst);
    let app = h.app.clone();
    let dl = {
        let token = token.clone();
        tokio::spawn(async move { app.download(&token, &tegata::enroll::Download::Pkcs12).await })
    };
    race.landed.notified().await;
    h.app.db.refresh().await.unwrap();
    race.revoke_last().await;

    let result = dl.await.unwrap();
    assert!(
        matches!(result, Err(tegata::error::ApiError::NotFound)),
        "a certificate revoked after the lost write must not be served: {result:?}"
    );
    let gone = h.call("GET", &format!("/enroll/{token}/device.p12"), None, false).await.0;
    assert_eq!(gone, StatusCode::NOT_FOUND, "the link is used up either way");
}

#[tokio::test]
async fn two_replicas_downloading_one_link_serve_it_exactly_once() {
    let losing = Arc::new(LosingStore::default());
    let store: Arc<dyn tegata::store::Store> = losing.clone();
    let mut a = replica(&store).await;
    a.cookie = format!("tegata_session={}", a.app.open_session(1).await.unwrap());
    installed(&a, "phone", &["everyone"]).await;
    let (_, devices) = a.json("GET", "/api/devices", None).await;
    let rotate = format!("/api/devices/{}/rotate", devices[0]["id"].as_str().unwrap());
    let (status, created) = a.json("POST", &rotate, Some(json!({}))).await;
    assert!(status.is_success(), "{status} {created}");
    let token = token_of(&created);
    let b = replica(&store).await;
    b.app.db.refresh().await.unwrap();
    *losing.lose.lock().unwrap() = Some(Lost::Answer);

    let (token_left, token_right) = (token.clone(), token.clone());
    let (app_left, app_right) = (a.app.clone(), b.app.clone());
    let (left, right) = tokio::join!(
        tokio::spawn(async move {
            app_left.download(&token_left, &tegata::enroll::Download::Pkcs12).await
        }),
        tokio::spawn(async move {
            app_right.download(&token_right, &tegata::enroll::Download::Pkcs12).await
        }),
    );
    let (left, right) = (left.unwrap(), right.unwrap());
    assert_eq!(
        [left.is_ok(), right.is_ok()].iter().filter(|ok| **ok).count(),
        1,
        "exactly one replica serves the bundle: {left:?} {right:?}"
    );
    let gone = a.call("GET", &format!("/enroll/{token}/device.p12"), None, false).await.0;
    assert_eq!(gone, StatusCode::NOT_FOUND);
    let (state, _) = store.load().await.unwrap();
    let certs = &state.devices[0].certs;
    assert!(certs.last().unwrap().enrolled_at.is_some() && state.enrollments.is_empty());
}

/// Every store call hangs once armed, to prove the download gives up at its deadline.
#[derive(Default)]
struct SilentStore {
    inner: tegata::store::MemoryStore,
    silent: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl tegata::store::Store for SilentStore {
    async fn load(&self) -> anyhow::Result<(tegata::model::State, Option<u64>)> {
        if self.silent.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
        self.inner.load().await
    }

    async fn save(
        &self,
        state: &tegata::model::State,
        version: Option<u64>,
    ) -> Result<u64, tegata::store::SaveError> {
        if self.silent.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
        self.inner.save(state, version).await
    }
}

#[tokio::test(start_paused = true)]
async fn a_download_gives_up_at_the_deadline_when_the_store_is_silent() {
    let silent = Arc::new(SilentStore::default());
    let store: Arc<dyn tegata::store::Store> = silent.clone();
    let mut h = replica(&store).await;
    h.cookie = format!("tegata_session={}", h.app.open_session(1).await.unwrap());
    let (_, created) = h.json("POST", "/api/devices", Some(json!({ "name": "phone" }))).await;
    let token = token_of(&created);
    silent.silent.store(true, std::sync::atomic::Ordering::SeqCst);
    let started = tokio::time::Instant::now();
    let (status, body, _) =
        h.call("GET", &format!("/enroll/{token}/device.p12"), None, false).await;
    let elapsed = started.elapsed();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body:?}");
    assert!(
        (std::time::Duration::from_secs(25)..std::time::Duration::from_secs(27)).contains(&elapsed),
        "gave up at the deadline, not after stacking 20 s store calls: {elapsed:?}"
    );
}

/// Lands the first write that uses a link up, then reports a conflict, as if a layer below Db
/// replayed it: the reload must recognise our own write rather than burn the link.
#[derive(Default)]
struct ReplayStore {
    inner: tegata::store::MemoryStore,
    replay_once: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl tegata::store::Store for ReplayStore {
    async fn load(&self) -> anyhow::Result<(tegata::model::State, Option<u64>)> {
        self.inner.load().await
    }

    async fn save(
        &self,
        state: &tegata::model::State,
        version: Option<u64>,
    ) -> Result<u64, tegata::store::SaveError> {
        let uses_up = state.enrollments.is_empty()
            && state.devices.iter().any(|d| d.certs.last().unwrap().enrolled_at.is_some());
        if uses_up && self.replay_once.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.inner.save(state, version).await?;
            return Err(tegata::store::SaveError::Conflict);
        }
        self.inner.save(state, version).await
    }
}

#[tokio::test(start_paused = true)]
async fn a_replayed_first_write_is_served_not_burnt() {
    let replay = Arc::new(ReplayStore::default());
    let store: Arc<dyn tegata::store::Store> = replay.clone();
    let mut h = replica(&store).await;
    h.cookie = format!("tegata_session={}", h.app.open_session(1).await.unwrap());
    installed(&h, "phone", &["everyone"]).await;
    let (_, devices) = h.json("GET", "/api/devices", None).await;
    let rotate = format!("/api/devices/{}/rotate", devices[0]["id"].as_str().unwrap());
    let (status, created) = h.json("POST", &rotate, Some(json!({}))).await;
    assert!(status.is_success(), "{status} {created}");
    let token = token_of(&created);

    replay.replay_once.store(true, std::sync::atomic::Ordering::SeqCst);
    let uri = format!("/enroll/{token}/device.p12");
    let (status, body, headers) = h.call("GET", &uri, None, false).await;
    assert_eq!(status, StatusCode::OK, "our own replayed write must still be served: {body:?}");
    assert!(headers.contains_key(header::CONTENT_DISPOSITION) && body[0] == 0x30);
    assert_eq!(h.call("GET", &uri, None, false).await.0, StatusCode::NOT_FOUND);
}

/// A store that can be cut off from one replica only.
struct Line {
    store: Arc<dyn tegata::store::Store>,
    cut: std::sync::atomic::AtomicBool,
}

impl Line {
    fn cut(&self, cut: bool) {
        self.cut.store(cut, std::sync::atomic::Ordering::SeqCst);
    }

    fn check(&self) -> anyhow::Result<()> {
        if self.cut.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(tegata::store::Away.into());
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl tegata::store::Store for Line {
    async fn load(&self) -> anyhow::Result<(tegata::model::State, Option<u64>)> {
        self.check()?;
        self.store.load().await
    }

    async fn save(
        &self,
        state: &tegata::model::State,
        version: Option<u64>,
    ) -> Result<u64, tegata::store::SaveError> {
        self.check()?;
        self.store.save(state, version).await
    }
}

type Shelf = Arc<tegata::backup::MemoryShelf>;

/// Replicas on one store and one shelf, each with its own line to the store.
struct House {
    store: Arc<dyn tegata::store::Store>,
    shelf: Shelf,
    clock: Arc<tegata::clock::FakeClock>,
}

impl House {
    fn new() -> Self {
        Self {
            store: Arc::new(tegata::store::MemoryStore::default()),
            shelf: Shelf::default(),
            clock: tegata::clock::FakeClock::starting_now(),
        }
    }

    async fn start(&self, cut: bool) -> anyhow::Result<(Harness, Arc<Line>)> {
        let line = Arc::new(Line { store: self.store.clone(), cut: cut.into() });
        let dir = temp_dir("house");
        let built = cli_with(&dir, &[])
            .build_on(Some(line.clone()), Some(self.shelf.clone()), self.clock.clone())
            .await;
        let h = Harness { app: Arc::new(built?), dir, cookie: String::new() };
        Ok((h, line))
    }

    /// Both clocks: the wall clock and the one ages are measured with.
    async fn pass(&self, by: std::time::Duration) {
        tokio::time::advance(by).await;
        self.clock.advance(by.try_into().unwrap());
    }

    async fn copy(&self) -> Value {
        use tegata::backup::Shelf as _;
        let envelope: Value =
            serde_json::from_str(&self.shelf.get().await.unwrap().0.expect("a copy")).unwrap();
        serde_json::from_str(envelope["copy"].as_str().unwrap()).unwrap()
    }

    async fn shelve(&self, body: &str) {
        use tegata::backup::Shelf as _;
        let (_, revision) = self.shelf.get().await.unwrap();
        assert!(self.shelf.put(body, &revision).await.unwrap());
    }
}

async fn ready(h: &Harness) -> StatusCode {
    let req = Request::builder().uri("/healthz").body(Body::empty()).unwrap();
    tegata::router(h.app.clone()).oneshot(req).await.unwrap().status()
}

/// A first replica with a device, a passkey and a saved copy.
async fn furnished(house: &House) -> (Harness, Arc<Line>, String) {
    let (mut h, line) = house.start(false).await.unwrap();
    h.cookie = format!("tegata_session={}", h.app.open_session(48).await.unwrap());
    let fp = installed(&h, "phone", &["everyone"]).await;
    with_passkey(&h, &passkey("key")).await;
    h.app.save_copy().await.unwrap();
    (h, line, fp)
}

const MINUTE: std::time::Duration = std::time::Duration::from_secs(60);

#[tokio::test(start_paused = true)]
async fn a_running_replica_goes_on_admitting_for_a_day_without_its_store() {
    let house = House::new();
    let (h, line, fp) = furnished(&house).await;
    line.cut(true);
    for minutes in [1, 60, 22 * 60] {
        house.pass(MINUTE * minutes).await;
        assert!(h.app.db.refresh().await.is_err());
        h.app.follow_copy().await.unwrap();
        assert_eq!(h.authz(&fp).await, StatusCode::OK);
        assert_eq!(h.authz("00ff").await, StatusCode::FORBIDDEN, "unknown stays refused");
        assert_eq!(ready(&h).await, StatusCode::OK, "it has to stay behind the service");
        let (status, _) = h.json("GET", "/api/devices", None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "the admin API keeps its limit");
    }
    house.pass(MINUTE * 60).await;
    assert!(h.app.follow_copy().await.is_err(), "the copy is over a day old");
    assert_eq!(h.authz(&fp).await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ready(&h).await, StatusCode::SERVICE_UNAVAILABLE);

    line.cut(false);
    h.app.db.refresh().await.unwrap();
    assert_eq!(h.authz(&fp).await, StatusCode::OK);
    assert_eq!(h.json("GET", "/api/devices", None).await.0, StatusCode::OK, "still signed in");
}

#[tokio::test(start_paused = true)]
async fn a_replica_starts_on_the_copy_and_never_writes_it_over_the_store() {
    let house = House::new();
    let (first, _, fp) = furnished(&house).await;
    let created = {
        let (status, created) =
            first.json("POST", "/api/devices", Some(json!({"name": "tv"}))).await;
        assert_eq!(status, StatusCode::CREATED);
        created
    };
    let (second, line) = house.start(true).await.unwrap();
    assert_eq!(second.authz(&fp).await, StatusCode::OK);
    assert_eq!(second.authz("00ff").await, StatusCode::FORBIDDEN);
    assert_eq!(ready(&second).await, StatusCode::OK);
    let setup = Some(json!({"name": "k", "setup_token": "setup"}));
    let (status, _) = second.json("POST", "/api/auth/register/start", setup).await;
    assert_ne!(status, StatusCode::OK, "a copy never opens the first setup again");
    assert!(second.app.flush_seen().await.is_err());
    second.app.save_copy().await.unwrap();

    line.cut(false);
    second.app.flush_seen().await.unwrap();
    let (state, _) = house.store.load().await.unwrap();
    assert_eq!((state.sessions.len(), state.enrollments.len()), (1, 1), "nothing was wiped");
    assert_eq!(state.devices.len(), 2);
    let address = format!("/api/enroll/{}", token_of(&created));
    assert_eq!(second.json("GET", &address, None).await.0, StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn a_revocation_reaches_a_replica_that_lost_the_store() {
    let house = House::new();
    let (first, _, fp) = furnished(&house).await;
    let (second, line) = house.start(false).await.unwrap();
    line.cut(true);
    house.pass(MINUTE).await;
    first.app.db.refresh().await.unwrap();
    let id = first.app.db.read().devices[0].id;
    let (status, _) = first.json("POST", &format!("/api/devices/{id}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    first.app.save_copy().await.unwrap();
    assert_eq!(second.authz(&fp).await, StatusCode::OK, "not yet");
    second.app.follow_copy().await.unwrap();
    assert_eq!(second.authz(&fp).await, StatusCode::FORBIDDEN);
    let (third, _) = house.start(true).await.unwrap();
    assert_eq!(third.authz(&fp).await, StatusCode::FORBIDDEN, "nor on a fresh start");
    line.cut(false);
    second.app.db.refresh().await.unwrap();
    assert_eq!(second.authz(&fp).await, StatusCode::FORBIDDEN);
    assert_eq!(second.app.db.read().sessions.len(), 1, "the sessions are back");
}

#[tokio::test(start_paused = true)]
async fn a_revocation_without_the_store_is_refused_and_not_pretended() {
    let house = House::new();
    let (h, line, fp) = furnished(&house).await;
    line.cut(true);
    let id = h.app.db.read().devices[0].id;
    let (status, _) = h.json("POST", &format!("/api/devices/{id}/revoke"), None).await;
    assert!(status.is_server_error(), "{status}");
    assert_eq!(h.authz(&fp).await, StatusCode::OK);
}

#[tokio::test(start_paused = true)]
async fn an_unusable_copy_never_starts_a_replica() {
    use tegata::backup::{Shelf as _, StateCopy};
    let house = House::new();
    assert!(house.start(true).await.is_err(), "nothing saved yet");
    let (_h, _, fp) = furnished(&house).await;
    let good = house.shelf.get().await.unwrap().0.unwrap();
    let other = good.replacen(&fp, &"0".repeat(64), 1);
    assert_ne!(other, good);
    let copy: StateCopy = serde_json::from_value(house.copy().await).unwrap();
    let changed = |change: &dyn Fn(&mut StateCopy)| {
        let mut copy = copy.clone();
        change(&mut copy);
        copy.seal().unwrap()
    };
    let bad = [
        ("empty", String::new()),
        ("an empty object", "{}".into()),
        ("cut short", good[..good.len() / 2].to_owned()),
        ("one fingerprint changed", other),
        ("no passkey", changed(&|c| c.state.passkeys.clear())),
        ("before default deny", changed(&|c| c.state.default_deny = false)),
        ("no CA certificate", changed(&|c| c.ca_pem.clear())),
        ("from the future", changed(&|c| c.saved_at += time::Duration::hours(1))),
        ("a day old", changed(&|c| c.saved_at -= time::Duration::hours(25))),
    ];
    for (what, body) in bad {
        house.shelve(&body).await;
        assert!(house.start(true).await.is_err(), "{what}");
    }
    house.shelve(&good).await;
    assert!(house.start(true).await.is_ok());
}

#[tokio::test(start_paused = true)]
async fn the_copy_holds_no_session_link_or_sighting_and_is_renewed() {
    let house = House::new();
    let (h, _, fp) = furnished(&house).await;
    h.json("POST", "/api/devices", Some(json!({"name": "tv"}))).await;
    h.authz(&fp).await;
    h.app.flush_seen().await.unwrap();
    h.app.save_copy().await.unwrap();
    let copy = house.copy().await;
    for gone in ["sessions", "enrollments", "ceremonies"] {
        assert_eq!(copy["state"][gone], json!([]), "{gone}");
    }
    assert_eq!(copy["state"]["devices"].as_array().unwrap().len(), 2);
    assert!(!copy.to_string().contains("203.0.113.7"), "no address");
    assert!(!copy.to_string().contains("PRIVATE KEY"));

    h.app.save_copy().await.unwrap();
    assert_eq!(house.copy().await, copy, "unchanged: not written again");
    house.pass(MINUTE * 11).await;
    h.app.save_copy().await.unwrap();
    assert_eq!(house.copy().await, copy, "not while the state itself is old");
    h.app.db.refresh().await.unwrap();
    h.app.save_copy().await.unwrap();
    assert_ne!(house.copy().await["saved_at"], copy["saved_at"]);
}

#[tokio::test]
async fn a_replica_starts_while_openbao_is_sealed() {
    let house = House::new();
    let (_h, _, fp) = furnished(&house).await;
    let sealed = axum::Router::new().fallback(|| async {
        (StatusCode::SERVICE_UNAVAILABLE, r#"{"errors":["Vault is sealed"]}"#)
    });
    let (app, took, dir) = start_on(&house, sealed).await;
    assert!(took.as_secs() < 30, "{took:?}");
    let app = app.unwrap();
    let h = Harness { app: Arc::new(app), dir, cookie: "tegata_session=any".into() };
    assert_eq!(h.authz(&fp).await, StatusCode::OK);
    assert_eq!(h.authz("00ff").await, StatusCode::FORBIDDEN);
    assert_eq!(ready(&h).await, StatusCode::OK);
    let (status, _) = h.json("GET", "/api/devices", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test(start_paused = true)]
async fn a_write_after_starting_on_the_copy_keeps_sessions_and_links() {
    let house = House::new();
    let (first, _, fp) = furnished(&house).await;
    let (status, _) = first.json("POST", "/api/devices", Some(json!({"name": "tv"}))).await;
    assert_eq!(status, StatusCode::CREATED);
    first.app.save_copy().await.unwrap();
    let version = house.store.load().await.unwrap().1;
    assert_eq!(Some(house.copy().await["version"].as_u64().unwrap()), version, "the hard case");
    let (second, line) = house.start(true).await.unwrap();
    second.authz(&fp).await;
    line.cut(false);
    second.app.flush_seen().await.unwrap();
    let (state, _) = house.store.load().await.unwrap();
    assert_eq!((state.sessions.len(), state.enrollments.len()), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn a_store_older_than_the_copy_is_accepted_only_by_a_restart() {
    let mut house = House::new();
    let (_h, _, fp) = furnished(&house).await;
    let (second, _) = house.start(true).await.unwrap();
    drop(second);
    let mut old = house.store.load().await.unwrap().0;
    old.sessions.clear();
    house.store = Arc::new(tegata::store::MemoryStore::default());
    house.store.save(&old, Some(0)).await.unwrap();
    let (second, line) = house.start(true).await.unwrap();
    line.cut(false);
    assert!(second.app.db.refresh().await.is_err());
    assert!(second.app.flush_seen().await.is_ok(), "nothing to write");
    assert!(second.app.sweep().await.is_err(), "never written over");
    assert_eq!(second.authz(&fp).await, StatusCode::OK);
    let (third, _) = house.start(false).await.unwrap();
    assert_eq!(third.authz(&fp).await, StatusCode::OK);
    house.pass(MINUTE * 21).await;
    third.app.db.refresh().await.unwrap();
    third.app.save_copy().await.unwrap();
    assert_eq!(house.copy().await["version"], json!(house.store.load().await.unwrap().1));
}

#[tokio::test(start_paused = true)]
async fn a_revocation_is_saved_even_when_the_store_went_away_first() {
    let house = House::new();
    let (h, line, fp) = furnished(&house).await;
    let id = h.app.db.read().devices[0].id;
    let (status, _) = h.json("POST", &format!("/api/devices/{id}/revoke"), None).await;
    assert_eq!(status, StatusCode::OK);
    line.cut(true);
    house.pass(MINUTE).await;
    h.app.save_copy().await.unwrap();
    let (fresh, _) = house.start(true).await.unwrap();
    assert_eq!(fresh.authz(&fp).await, StatusCode::FORBIDDEN);
}

/// An OpenBao that treats every request alike.
async fn start_on(
    house: &House,
    openbao: axum::Router,
) -> (anyhow::Result<App>, std::time::Duration, std::path::PathBuf) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, openbao).await });
    let dir = temp_dir("openbao");
    let args = ["--backend", "openbao", "--openbao-addr", &addr, "--openbao-token", "t"];
    let cli = <Cli as clap::Parser>::parse_from(
        ["tegata", "--public-url", ORIGIN, "--data-dir", dir.to_str().unwrap()]
            .into_iter()
            .chain(args),
    );
    let started = std::time::Instant::now();
    let app = cli.build_on(None, Some(house.shelf.clone()), house.clock.clone()).await;
    (app, started.elapsed(), dir)
}

#[tokio::test]
async fn a_replica_starts_while_openbao_hangs() {
    let house = House::new();
    let (_h, _, fp) = furnished(&house).await;
    let hanging = axum::Router::new().fallback(std::future::pending::<StatusCode>);
    let (app, took, dir) = start_on(&house, hanging).await;
    assert!(took.as_secs() < 30, "{took:?}");
    let h = Harness { app: Arc::new(app.unwrap()), dir, cookie: String::new() };
    assert_eq!(h.authz(&fp).await, StatusCode::OK);
}

#[tokio::test]
async fn a_replica_that_openbao_refuses_does_not_start_on_the_copy() {
    let house = House::new();
    let (first, _, _) = furnished(&house).await;
    let ca = first.app.ca.ca_pem().to_owned();
    let refusing = axum::Router::new()
        .route("/v1/pki/ca/pem", axum::routing::get(|| async { ca }))
        .fallback(|| async { (StatusCode::FORBIDDEN, r#"{"errors":["permission denied"]}"#) });
    let (app, _, dir) = start_on(&house, refusing).await;
    assert!(app.err().expect("refused").to_string().contains("403"));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(start_paused = true)]
async fn a_replica_cut_off_long_ago_never_replaces_a_later_copy() {
    let mut house = House::new();
    let (cut_off, line, fp) = furnished(&house).await;
    let (status, _) = cut_off.json("POST", "/api/devices", Some(json!({"name": "tv"}))).await;
    assert_eq!(status, StatusCode::CREATED);
    line.cut(true);
    house.pass(MINUTE * 30).await;

    let mut restored = house.store.load().await.unwrap().0;
    restored.devices.retain(|d| d.name == "phone");
    restored.devices[0].certs[0].revoked_at = Some(time::OffsetDateTime::now_utc());
    house.store = Arc::new(tegata::store::MemoryStore::default());
    house.store.save(&restored, Some(0)).await.unwrap();
    let (healthy, _) = house.start(false).await.unwrap();
    healthy.app.save_copy().await.unwrap();
    let copy = house.copy().await;
    assert_eq!(copy["state"]["devices"].as_array().unwrap().len(), 1);

    cut_off.app.save_copy().await.unwrap();
    assert_eq!(house.copy().await, copy);
    let (fresh, _) = house.start(true).await.unwrap();
    assert_eq!(fresh.authz(&fp).await, StatusCode::FORBIDDEN);
}

#[tokio::test(start_paused = true)]
async fn a_replica_on_an_equal_copy_takes_over_its_content_and_keeps_sessions() {
    let house = House::new();
    let (h, line, fp) = furnished(&house).await;
    line.cut(true);
    house.pass(MINUTE).await;
    let mut copy: tegata::backup::StateCopy = serde_json::from_value(house.copy().await).unwrap();
    copy.version = h.app.db.confirmed().unwrap().1;
    copy.state.devices[0].certs[0].revoked_at = Some(time::OffsetDateTime::now_utc());
    house.shelve(&copy.seal().unwrap()).await;
    h.app.follow_copy().await.unwrap();
    assert_eq!(h.authz(&fp).await, StatusCode::FORBIDDEN);
    assert_eq!(h.app.db.read().sessions.len(), 1);
}
