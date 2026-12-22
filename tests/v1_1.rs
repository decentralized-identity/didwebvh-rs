//! did:webvh v1.1 (draft, decentralized-identity/didwebvh PR #325) —
//! end-to-end tests for the `experimental-v1_1` feature.

#![cfg(feature = "experimental-v1_1")]

use didwebvh_rs::{Version, log_entry::LogEntry};
use serde_json::{Value, json};

mod key_rules;

/// The version the shared [`key_rules`] tests use.
const VERSION: Version = Version::V1_1;

/// The draft's worked SCID examples (§Generate SCID): a first entry signed by
/// one key, and the same entry signed by two (sorted) keys.
#[test]
fn spec_scid_examples() {
    let one_key = r#"{"versionId": "z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr", "versionTime": "2025-04-01T17:39:50Z", "parameters": {"witness": {"threshold": 2, "witnesses": [{"id": "QmYQ7ZUxT4NLUoPBxJG7w69Wpgs9F9EvoRzL5AF9QmW335"}, {"id": "QmbekaR1pxea3rrUvG6pdnjhwASyG12r2TZvKEN7VUEoFW"}, {"id": "QmRsdfzEGYaUc4xCEo3qhVzXfdE7CHUNxg72cHJAV2qZA8"}]}, "nextKeyHashes": ["QmZreDcjvWEpyRFznQeExWNCsvMLk5i59AcRJJuQC8UodJ"], "method": "did:webvh:1.1", "scid": "{SCID}"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:{SCID}:domain.example"}}"#;
    let value: Value = serde_json::from_str(one_key).unwrap();
    let scid = "Qmd3145FKB89yR9fBVMPQ8sFe2rKhz9BrNEszxJjgRczAE";
    assert_eq!(key_rules::jcs_hash(&value), scid);
    // The crate's own hash of the parsed entry is the same.
    let entry = LogEntry::deserialize_string(one_key, None).unwrap();
    assert!(matches!(entry, LogEntry::Spec1_1(_)));
    assert_eq!(entry.generate_log_entry_hash().unwrap(), scid);

    let mut two_keys = value;
    two_keys["versionId"] = json!(
        "z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr z6MkiVXoF8CySUKnJNLkNMHuxyEy4mQAEUiz4bK5Ae7zguNK"
    );
    assert_eq!(
        key_rules::jcs_hash(&two_keys),
        "QmaVLJ5sDEJCRwWcgbgJsJim5vTgFRbWWJNqZwPNx8WYtg"
    );
}
