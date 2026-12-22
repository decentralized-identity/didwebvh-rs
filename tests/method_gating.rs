//! Which `method` values a log may name.
//!
//! - An unknown `method` is refused (it used to fall back to v1.0 silently).
//! - `did:webvh:1.1` and `did:webvh:2.0` are drafts: only a build with
//!   `experimental-pqc` or `experimental-v2_0` accepts them (which includes the former).

use didwebvh_rs::log_entry::LogEntry;
use serde_json::json;

fn entry_with_method(method: &str) -> String {
    json!({
        "versionId": "1-QmTest",
        "versionTime": "2025-04-01T17:39:50Z",
        "parameters": {"method": method, "scid": "QmTest"},
        "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmTest:example.com"},
    })
    .to_string()
}

#[test]
fn unknown_method_is_refused() {
    for method in ["did:webvh:9.9", "did:webvh:1.0.1", "did:tdw:0.4", ""] {
        assert!(
            LogEntry::deserialize_string(&entry_with_method(method), None).is_err(),
            "method {method:?} must be refused"
        );
    }
    let non_string = json!({
        "versionId": "1-QmTest",
        "versionTime": "2025-04-01T17:39:50Z",
        "parameters": {"method": 1.0},
        "state": {},
    });
    assert!(LogEntry::deserialize_string(&non_string.to_string(), None).is_err());
}

#[test]
fn v1_0_method_is_accepted() {
    LogEntry::deserialize_string(&entry_with_method("did:webvh:1.0"), None)
        .expect("did:webvh:1.0 parses");
}

#[cfg(not(feature = "experimental-pqc"))]
#[test]
fn v1_1_is_refused_without_the_feature() {
    let err = LogEntry::deserialize_string(&entry_with_method("did:webvh:1.1"), None)
        .expect_err("did:webvh:1.1 needs experimental-pqc");
    assert!(
        err.to_string().contains("experimental-pqc"),
        "the error names the feature: {err}"
    );
    assert!(didwebvh_rs::Version::try_from("did:webvh:1.1").is_err());
}

#[cfg(not(feature = "experimental-v2_0"))]
#[test]
fn v2_0_is_refused_without_the_feature() {
    let err = LogEntry::deserialize_string(&entry_with_method("did:webvh:2.0"), None)
        .expect_err("did:webvh:2.0 needs experimental-v2_0");
    assert!(
        err.to_string().contains("experimental-v2_0"),
        "the error names the feature: {err}"
    );
    assert!(didwebvh_rs::Version::try_from("did:webvh:2.0").is_err());
}
