//! The UI's API types, rendered from the structs behind the answers.

use ts_rs::{Config, TS};

use crate::account::{PasskeyView, SessionView};
use crate::api::{ConfigView, ThisDevice, ValidityDays};
use crate::apps::AppView;
use crate::devices::{CertState, CertView, Created, DeviceStatus, DeviceView, Seen};
use crate::enroll::{EnrollInfo, Enrollment};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/ui/src/lib/api-types.ts");

fn render() -> String {
    let config = Config::new();
    let types = [
        SessionView::decl(&config),
        PasskeyView::decl(&config),
        DeviceStatus::decl(&config),
        CertState::decl(&config),
        CertView::decl(&config),
        Seen::decl(&config),
        DeviceView::decl(&config),
        Enrollment::decl(&config),
        Created::decl(&config),
        ThisDevice::decl(&config),
        ValidityDays::decl(&config),
        ConfigView::decl(&config),
        EnrollInfo::decl(&config),
        AppView::decl(&config),
    ];
    let mut out =
        "// Generated from the Rust structs: UPDATE_BINDINGS=1 cargo test bindings\n".to_owned();
    for decl in types {
        out.push_str("\nexport ");
        out.push_str(&decl);
        out.push('\n');
    }
    out
}

#[test]
fn bindings_match_the_structs() {
    let rendered = render();
    if std::env::var("UPDATE_BINDINGS").as_deref() == Ok("1") {
        std::fs::write(FILE, &rendered).unwrap();
    }
    let committed = std::fs::read_to_string(FILE).unwrap_or_default();
    assert!(
        committed == rendered,
        "ui/src/lib/api-types.ts is stale: run UPDATE_BINDINGS=1 cargo test bindings"
    );
}
