//! A build without the `experimental-pqc` feature refuses every
//! post-quantum cryptosuite, in log-entry proofs and in witness proofs.
//!
//! didwebvh 1.0 mandates `eddsa-jcs-2022`. The PQC suites exist only behind
//! the opt-in feature, so this file compiles only without it: run it with a
//! plain `cargo test` (CI runs both that and `cargo test --all-features`).

#![cfg(not(feature = "experimental-pqc"))]

use std::sync::Arc;

use didwebvh_rs::{
    DIDWebVHState, Multibase, did_key::generate_did_key, log_entry::LogEntry,
    parameters::Parameters, prelude::KeyType,
};
use serde_json::json;

/// Every PQC cryptosuite name, JCS and RDFC.
const PQC_SUITES: [&str; 8] = [
    "mldsa44-jcs-2024",
    "mldsa44-rdfc-2024",
    "mldsa65-jcs-2024",
    "mldsa65-rdfc-2024",
    "mldsa87-jcs-2024",
    "slhdsa128-jcs-2024",
    "slhdsa128-rdfc-2024",
    // Not a suite anywhere; refused here as in the feature build.
    "mldsa87-rdfc-2024",
];

/// A valid Ed25519-signed genesis entry, relabelled with each PQC suite, is
/// refused: the entry does not load, so it can never verify.
#[tokio::test]
async fn default_build_refuses_pqc_log_entry_proofs() {
    let (_, key) = generate_did_key(KeyType::Ed25519).expect("generate key");
    let pk = key.get_public_keymultibase().unwrap();
    let doc = json!({
        "id": "did:webvh:{SCID}:example.com",
        "@context": ["https://www.w3.org/ns/did/v1"],
    });
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(&pk)])),
        ..Default::default()
    };
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(None, &doc, &params, &key)
        .await
        .expect("create genesis entry");
    let genesis = serde_json::to_value(&state.log_entries()[0].log_entry).unwrap();

    // The untouched entry loads and verifies.
    LogEntry::deserialize_string(&genesis.to_string(), None)
        .expect("genesis loads")
        .verify_log_entry(None, None)
        .expect("genesis verifies");

    for suite in PQC_SUITES {
        let mut relabelled = genesis.clone();
        relabelled["proof"][0]["cryptosuite"] = json!(suite);
        let result = LogEntry::deserialize_string(&relabelled.to_string(), None)
            .and_then(|entry| entry.verify_log_entry(None, None));
        assert!(
            result.is_err(),
            "a default build must refuse a {suite} log entry proof"
        );
    }
}

/// A witness proof naming a PQC suite does not parse in a default build, so
/// no `WitnessVerifyOptions` can admit it.
///
/// `experimental-v1_1` compiles the ML-DSA suites in (did:webvh v1.1 permits
/// them), so there the suites parse; that build's refusal of PQC proofs on
/// v1.0 entries is checked in `tests/v1_1.rs`.
#[cfg(not(feature = "experimental-v1_1"))]
#[test]
fn default_build_refuses_pqc_witness_proofs() {
    use affinidi_data_integrity::DataIntegrityProof;
    let proof = |suite: &str| {
        json!({
            "type": "DataIntegrityProof",
            "cryptosuite": suite,
            "verificationMethod": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "proofPurpose": "assertionMethod",
            "proofValue": "z1111",
        })
    };
    // The same proof under the spec suite parses, so a refusal below is the
    // suite's alone.
    serde_json::from_value::<DataIntegrityProof>(proof("eddsa-jcs-2022"))
        .expect("an eddsa-jcs-2022 proof parses");
    for suite in PQC_SUITES {
        assert!(
            serde_json::from_value::<DataIntegrityProof>(proof(suite)).is_err(),
            "a default build must refuse a {suite} witness proof"
        );
    }
}
