//! End-to-end tests for the `experimental-pqc` feature.
//!
//! These tests compile-gated on `experimental-pqc` so the stable default
//! build remains unaffected. They exercise the full PQC path that the
//! examples demonstrate:
//!
//! - [`roundtrip_ml_dsa_44_did`] — create a DID signed with ML-DSA-44,
//!   rotate its update keys once, validate end-to-end. Exercises:
//!   `did_key::generate_did_key` + `DataIntegrityProof::sign` +
//!   `proof.verify_with_public_key` on a PQC cryptosuite.
//! - [`witness_pqc_suite_requires_runtime_opt_in`] — proves that a
//!   witness proof signed with `MlDsa44Jcs2024` is rejected by the
//!   spec-strict default `WitnessVerifyOptions` (the spec mandates
//!   `eddsa-jcs-2022` for witnesses) and accepted when the caller
//!   explicitly widens `extra_allowed_suites`.
//! - [`ml_dsa_65_log_creates_updates_and_pre_rotates`] and
//!   [`ml_dsa_87_log_creates_updates_and_pre_rotates`] — a whole log on
//!   `mldsa65-jcs-2024` / `mldsa87-jcs-2024`: create, update the document,
//!   rotate under pre-rotation, and validate.
//! - [`log_entry_suite_is_bound_to_the_key_parameter_set`] and
//!   [`witness_suite_is_bound_to_the_key_parameter_set`] — every pairing of
//!   an ML-DSA key with another parameter set's suite is refused.
//! - [`log_entry_rdfc_suites_are_refused`] — didwebvh 1.0 mandates JCS, so
//!   every RDFC suite stays refused, `mldsa65-rdfc-2024` included.
//!
//! Not gated on any runtime environment — all cryptographic primitives
//! are in-process. Failure here is a clear regression of the PQC surface.

#![cfg(feature = "experimental-pqc")]

#[allow(unused_imports)]
use std::time::{Duration, SystemTime};

use std::sync::Arc;

use affinidi_data_integrity::{DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite};
use affinidi_secrets_resolver::secrets::Secret;
use didwebvh_rs::{
    DIDWebVHError, DIDWebVHState, Multibase,
    did_key::generate_did_key,
    log_entry::{LogEntry, LogEntryMethods, PublicKey},
    parameters::Parameters,
    prelude::KeyType,
    update::{UpdateDIDConfig, update_did},
    witness::WitnessVerifyOptions,
};
use serde_json::json;

/// Creates a minimal signed genesis log entry using an ML-DSA-44 update key,
/// rotates it to a second ML-DSA-44 key, and asserts the whole 2-entry log
/// validates cleanly without any `extra_allowed_suites` runtime override.
///
/// The test covers the entire "create + rotate + validate" path for PQC:
/// key generation via `generate_did_key(KeyType::MlDsa44)`, signing via
/// `DataIntegrityProof::sign` with the default `SignOptions` (which picks
/// the suite from the signer's key type), and verification inside
/// `DIDWebVHState::validate_with`.
#[tokio::test]
async fn roundtrip_ml_dsa_44_did() {
    let (_did1, k1) = generate_did_key(KeyType::MlDsa44).expect("generate K1");
    let pk1 = k1.get_public_keymultibase().unwrap();

    let doc = json!({
        "id": "did:webvh:{SCID}:example.com",
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": "did:webvh:{SCID}:example.com#key-0",
            "type": "Multikey",
            "publicKeyMultibase": pk1,
            "controller": "did:webvh:{SCID}:example.com"
        }],
        "authentication": ["did:webvh:{SCID}:example.com#key-0"],
        "assertionMethod": ["did:webvh:{SCID}:example.com#key-0"],
    });

    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(&pk1)])),
        ..Default::default()
    };

    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(None, &doc, &params, &k1)
        .await
        .expect("create genesis entry");

    // Rotate K1 -> K2 (second ML-DSA-44 key), signed by K1 per the
    // no-pre-rotation spec rule.
    let (_did2, k2) = generate_did_key(KeyType::MlDsa44).expect("generate K2");
    let pk2 = k2.get_public_keymultibase().unwrap();
    let cfg = UpdateDIDConfig::<_, Secret>::builder()
        .state(state)
        .signing_key(k1)
        .update_keys(vec![Multibase::new(&pk2)])
        .build()
        .unwrap();
    let mut state = update_did(cfg).await.expect("rotate to K2").into_state();
    assert_eq!(state.log_entries().len(), 2);

    // Fresh-load path: reset validation status and re-run validate().
    for entry in state.log_entries_mut() {
        entry.validation_status =
            didwebvh_rs::log_entry_state::LogEntryValidationStatus::NotValidated;
    }

    let report = state
        .validate()
        .expect("ML-DSA-44 log must validate end-to-end");
    assert!(
        report.truncated.is_none(),
        "unexpected truncation: {:?}",
        report.truncated
    );
    assert_eq!(state.log_entries().len(), 2);
    assert!(state.validated());
}

/// A witness proof signed with an ML-DSA cryptosuite must be rejected by
/// the spec-strict default `WitnessVerifyOptions`, and accepted once the
/// caller explicitly adds `MlDsa44Jcs2024` to `extra_allowed_suites`.
///
/// Exercises the runtime escape hatch advertised in the "Experimental PQC
/// support" README section — proves it is not dead code.
#[tokio::test]
async fn witness_pqc_suite_requires_runtime_opt_in() {
    // A witness attests to a versionId. The signing document is just
    // {"versionId": "<...>"} per didwebvh 1.0 §"The Witness Proofs File".
    let version_id = "1-QmExampleVersionIdForTest";
    let doc = json!({ "versionId": version_id });

    // Sign the witness proof with an ML-DSA-44 signer + the matching
    // cryptosuite. Default SignOptions picks the suite from the signer's
    // key type, which is MlDsa44 -> MlDsa44Jcs2024.
    let (_did, witness_key) = generate_did_key(KeyType::MlDsa44).expect("generate PQC witness key");
    let proof = DataIntegrityProof::sign(&doc, &witness_key, SignOptions::new())
        .await
        .expect("sign PQC witness proof");
    assert_eq!(proof.cryptosuite, CryptoSuite::MlDsa44Jcs2024);

    // Strict verification rejects the non-`eddsa-jcs-2022` suite even
    // though the underlying signature is cryptographically valid.
    let strict = WitnessVerifyOptions::new();
    let err = strict
        .check_proof_shape(&proof)
        .expect_err("strict defaults must reject ML-DSA witness proofs");
    assert!(
        err.to_string().contains("eddsa-jcs-2022"),
        "error message should explain the spec rule; got: {err}"
    );

    // Runtime opt-in: widen the accepted set, same proof, now passes.
    let lenient = WitnessVerifyOptions::new().with_extra_allowed_suite(CryptoSuite::MlDsa44Jcs2024);
    lenient
        .check_proof_shape(&proof)
        .expect("extra_allowed_suites must admit MlDsa44Jcs2024");
}

/// The ML-DSA parameter sets with their one accepted log-entry suite.
const ML_DSA: [(KeyType, CryptoSuite); 3] = [
    (KeyType::MlDsa44, CryptoSuite::MlDsa44Jcs2024),
    (KeyType::MlDsa65, CryptoSuite::MlDsa65Jcs2024),
    (KeyType::MlDsa87, CryptoSuite::MlDsa87Jcs2024),
];

fn did_doc(did: &str, key: &Secret, service: &str) -> serde_json::Value {
    let pk = key.get_public_keymultibase().unwrap();
    json!({
        "id": did,
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": format!("{did}#key-0"),
            "type": "Multikey",
            "publicKeyMultibase": pk,
            "controller": did
        }],
        "authentication": [format!("{did}#key-0")],
        "assertionMethod": [format!("{did}#key-0")],
        "service": [{
            "id": format!("{did}#svc"),
            "type": "LinkedDomains",
            "serviceEndpoint": service
        }],
    })
}

fn key_param(key: &Secret) -> Arc<Vec<Multibase>> {
    Arc::new(vec![Multibase::new(key.get_public_keymultibase().unwrap())])
}

fn hash_param(key: &Secret) -> Arc<Vec<Multibase>> {
    Arc::new(vec![Multibase::new(
        key.get_public_keymultibase_hash().unwrap(),
    )])
}

/// `key_param` with the key in the base64url (`u`) encoding did:key uses.
fn key_param_u(key: &Secret) -> Arc<Vec<Multibase>> {
    Arc::new(vec![Multibase::new(key.get_public_multikey().unwrap())])
}

/// `hash_param` over the base64url (`u`) encoding of the key.
fn hash_param_u(key: &Secret) -> Arc<Vec<Multibase>> {
    Arc::new(vec![Multibase::new(
        Secret::base58_hash_string(&key.get_public_multikey().unwrap()).unwrap(),
    )])
}

/// Creates a log whose every proof uses `key_type`'s suite: a genesis entry
/// committing to the next key's hash, a pre-rotated key rotation that also
/// changes the document, and a document update under the rotated key — then
/// validates the whole log from scratch.
async fn create_update_pre_rotate_and_validate(key_type: KeyType, suite: CryptoSuite) {
    create_update_pre_rotate_and_validate_with(key_type, suite, key_param, hash_param).await;
}

/// [`create_update_pre_rotate_and_validate`] with the update keys and next
/// key hashes written by `key_param` and `hash_param`.
async fn create_update_pre_rotate_and_validate_with(
    key_type: KeyType,
    suite: CryptoSuite,
    key_param: fn(&Secret) -> Arc<Vec<Multibase>>,
    hash_param: fn(&Secret) -> Arc<Vec<Multibase>>,
) {
    let base_time = SystemTime::now() - Duration::from_secs(100);
    let (_, k1) = generate_did_key(key_type).expect("generate K1");
    let (_, k2) = generate_did_key(key_type).expect("generate K2");
    let (_, k3) = generate_did_key(key_type).expect("generate K3");
    let (_, k4) = generate_did_key(key_type).expect("generate K4");

    // Genesis: K1 signs, and pre-commits to K2.
    let mut state = DIDWebVHState::default();
    let params = Parameters {
        update_keys: Some(key_param(&k1)),
        next_key_hashes: Some(hash_param(&k2)),
        ..Default::default()
    };
    state
        .create_log_entry(
            Some(base_time),
            &did_doc("did:webvh:{SCID}:example.com", &k1, "https://example.com/1"),
            &params,
            &k1,
        )
        .await
        .expect("create genesis entry");
    let did = state.log_entries()[0].get_state()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Pre-rotation: K2 (the committed key) signs its own entry, changes the
    // document and commits to K3.
    let params = Parameters {
        update_keys: Some(key_param(&k2)),
        next_key_hashes: Some(hash_param(&k3)),
        ..Default::default()
    };
    state
        .create_log_entry(
            Some(base_time + Duration::from_secs(1)),
            &did_doc(&did, &k2, "https://example.com/2"),
            &params,
            &k2,
        )
        .await
        .expect("pre-rotate to K2");

    // A further update and rotation, K3 committing to K4.
    let params = Parameters {
        update_keys: Some(key_param(&k3)),
        next_key_hashes: Some(hash_param(&k4)),
        ..Default::default()
    };
    state
        .create_log_entry(
            Some(base_time + Duration::from_secs(2)),
            &did_doc(&did, &k3, "https://example.com/3"),
            &params,
            &k3,
        )
        .await
        .expect("update and pre-rotate to K3");

    assert_eq!(state.log_entries().len(), 3);
    for entry in state.log_entries() {
        assert_eq!(entry.log_entry.get_proofs()[0].cryptosuite, suite);
    }

    // Fresh-load path: reset validation status and re-run validate().
    for entry in state.log_entries_mut() {
        entry.validation_status =
            didwebvh_rs::log_entry_state::LogEntryValidationStatus::NotValidated;
    }
    let report = state.validate().expect("log must validate end-to-end");
    assert!(
        report.truncated.is_none(),
        "unexpected truncation: {:?}",
        report.truncated
    );
    assert_eq!(state.log_entries().len(), 3);
    assert!(state.validated());
    assert_eq!(
        state.log_entries()[2].get_state()["service"][0]["serviceEndpoint"],
        "https://example.com/3"
    );
}

#[tokio::test]
async fn ml_dsa_65_log_creates_updates_and_pre_rotates() {
    create_update_pre_rotate_and_validate(KeyType::MlDsa65, CryptoSuite::MlDsa65Jcs2024).await;
}

#[tokio::test]
async fn ml_dsa_87_log_creates_updates_and_pre_rotates() {
    create_update_pre_rotate_and_validate(KeyType::MlDsa87, CryptoSuite::MlDsa87Jcs2024).await;
}

/// A generated post-quantum did:key is `did:key:u…` and its signer's
/// verification method is `did:key:u…#vm` (w3c-ccg/did-key-spec#78).
#[test]
fn post_quantum_did_keys_use_the_vm_fragment() {
    for key_type in [
        KeyType::MlDsa44,
        KeyType::MlDsa65,
        KeyType::MlDsa87,
        KeyType::SlhDsaSha2_128s,
    ] {
        let (did, key) = generate_did_key(key_type).expect("generate key");
        assert!(did.starts_with("did:key:u"), "{key_type:?}: {did}");
        assert_eq!(key.id, format!("{did}#vm"), "{key_type:?}");
    }
    // A classical did:key keeps the multibase fragment.
    let (did, key) = generate_did_key(KeyType::Ed25519).expect("generate key");
    let mb = did.strip_prefix("did:key:").unwrap();
    assert_eq!(key.id, format!("{did}#{mb}"));
}

/// The update keys and next key hashes may hold the base64url (`u`) form of
/// a post-quantum key, the one its did:key uses, as well as the base58btc
/// one the tests above use: the log validates either way.
#[tokio::test]
async fn post_quantum_logs_validate_with_base64url_update_keys() {
    for (key_type, suite) in ML_DSA {
        create_update_pre_rotate_and_validate_with(key_type, suite, key_param_u, hash_param_u)
            .await;
    }
    create_update_pre_rotate_and_validate_with(
        KeyType::SlhDsaSha2_128s,
        CryptoSuite::SlhDsa128Jcs2024,
        key_param_u,
        hash_param_u,
    )
    .await;
}

/// A signed genesis entry for a fresh key of `key_type`, as JSON.
async fn signed_genesis_json(key_type: KeyType) -> String {
    let (_, key) = generate_did_key(key_type).expect("generate key");
    let params = Parameters {
        update_keys: Some(key_param(&key)),
        ..Default::default()
    };
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(
            None,
            &did_doc("did:webvh:{SCID}:example.com", &key, "https://example.com"),
            &params,
            &key,
        )
        .await
        .expect("create genesis entry");
    serde_json::to_string(&state.log_entries()[0].log_entry).unwrap()
}

/// `entry_json` with its proof's cryptosuite replaced by `suite`.
fn with_cryptosuite(entry_json: &str, suite: &str) -> String {
    let mut value: serde_json::Value = serde_json::from_str(entry_json).unwrap();
    value["proof"][0]["cryptosuite"] = json!(suite);
    value.to_string()
}

fn verify_genesis(entry_json: &str) -> Result<Parameters, DIDWebVHError> {
    LogEntry::deserialize_string(entry_json, None)?.verify_log_entry(None, None)
}

/// An ML-DSA log-entry proof verifies only under its own parameter set's
/// suite. Relabelling it with another ML-DSA suite, the SLH-DSA suite or
/// `eddsa-jcs-2022` — every one of which is otherwise accepted — is refused
/// by the key binding, before any signature verification.
#[tokio::test]
async fn log_entry_suite_is_bound_to_the_key_parameter_set() {
    let other_suites = [
        "mldsa44-jcs-2024",
        "mldsa65-jcs-2024",
        "mldsa87-jcs-2024",
        "slhdsa128-jcs-2024",
        "eddsa-jcs-2022",
    ];
    for (key_type, suite) in ML_DSA {
        let genesis = signed_genesis_json(key_type).await;
        verify_genesis(&genesis)
            .unwrap_or_else(|e| panic!("{key_type:?} under {suite} must verify: {e}"));

        for other in other_suites {
            if other == suite.to_string() {
                continue;
            }
            let err = verify_genesis(&with_cryptosuite(&genesis, other))
                .expect_err("a cross pairing must be refused");
            assert!(
                matches!(&err, DIDWebVHError::ValidationError(msg)
                    if msg.contains("may sign only with") && msg.contains(&suite.to_string())),
                "{key_type:?} key under {other}: expected the key-binding refusal, got {err:?}"
            );
        }
    }
}

/// didwebvh 1.0 mandates JCS canonicalization, so RDFC suites stay refused
/// with the feature on, `mldsa65-rdfc-2024` included, whatever key signed.
#[tokio::test]
async fn log_entry_rdfc_suites_are_refused() {
    for (key_type, _) in ML_DSA {
        let genesis = signed_genesis_json(key_type).await;
        for rdfc in [
            "mldsa44-rdfc-2024",
            "mldsa65-rdfc-2024",
            "slhdsa128-rdfc-2024",
            "eddsa-rdfc-2022",
        ] {
            let err = verify_genesis(&with_cryptosuite(&genesis, rdfc))
                .expect_err("an RDFC suite must be refused");
            assert!(
                matches!(&err, DIDWebVHError::ValidationError(msg)
                    if msg.contains("Invalid cryptosuite") && msg.contains("eddsa-jcs-2022")),
                "{key_type:?} key under {rdfc}: expected the suite refusal, got {err:?}"
            );
        }
    }
}

/// A witness proof's suite is bound to the witness key's parameter set too,
/// even when the caller allowed every ML-DSA suite: an ML-DSA-65 witness key
/// is accepted only with `mldsa65-jcs-2024`, and so on.
#[tokio::test]
async fn witness_suite_is_bound_to_the_key_parameter_set() {
    let options = WitnessVerifyOptions::new()
        .with_extra_allowed_suite(CryptoSuite::MlDsa44Jcs2024)
        .with_extra_allowed_suite(CryptoSuite::MlDsa65Jcs2024)
        .with_extra_allowed_suite(CryptoSuite::MlDsa87Jcs2024);
    let doc = json!({ "versionId": "1-QmExampleVersionIdForTest" });

    for (key_type, suite) in ML_DSA {
        let (_, witness_key) = generate_did_key(key_type).expect("generate witness key");
        let proof = DataIntegrityProof::sign(&doc, &witness_key, SignOptions::new())
            .await
            .expect("sign witness proof");
        assert_eq!(proof.cryptosuite, suite);
        options
            .check_proof_shape(&proof)
            .unwrap_or_else(|e| panic!("{key_type:?} under {suite} must be accepted: {e}"));
        proof
            .verify_with_public_key(
                &doc,
                &proof.get_public_key_bytes().unwrap(),
                affinidi_data_integrity::VerifyOptions::new(),
            )
            .expect("witness signature verifies");

        for (_, other) in ML_DSA {
            if other == suite {
                continue;
            }
            let mut crossed = proof.clone();
            crossed.cryptosuite = other;
            let err = options
                .check_proof_shape(&crossed)
                .expect_err("a cross pairing must be refused");
            assert!(
                matches!(&err, DIDWebVHError::WitnessProofError(msg)
                    if msg.contains("does not take")),
                "{key_type:?} witness key under {other}: expected the key-binding refusal, got {err:?}"
            );
        }
    }
}
