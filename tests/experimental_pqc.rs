//! Post-quantum witness proofs: a cryptosuite follows the version of the
//! entry it covers, and is bound to the signing key's parameter set. The
//! post-quantum rules for log entries are tested in `tests/v1_1.rs`.

#![cfg(feature = "experimental-pqc")]

use affinidi_data_integrity::{DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite};
use didwebvh_rs::{
    DIDWebVHError, Version, did_key::generate_did_key, log_entry::PublicKey, prelude::KeyType,
    witness::WitnessVerifyOptions,
};
use serde_json::json;

/// The ML-DSA parameter sets did:webvh 1.1 permits, with their suite.
const ML_DSA: [(KeyType, CryptoSuite); 2] = [
    (KeyType::MlDsa44, CryptoSuite::MlDsa44Jcs2024),
    (KeyType::MlDsa65, CryptoSuite::MlDsa65Jcs2024),
];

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

/// Witness proofs follow the version of the entry they cover: an ML-DSA
/// witness proof is refused on a v1.0 entry (unless the caller opts the
/// suite in) and accepted on a v1.1 one; `mldsa87-jcs-2024` is refused under
/// both.
#[tokio::test]
async fn witness_suites_follow_the_entry_version() {
    let doc = json!({ "versionId": "1-QmExampleVersionIdForTest" });
    for (key_type, suite) in ML_DSA {
        let (_, witness_key) = generate_did_key(key_type).expect("generate witness key");
        let proof = DataIntegrityProof::sign(&doc, &witness_key, SignOptions::new())
            .await
            .expect("sign witness proof");
        assert_eq!(proof.cryptosuite, suite);
        proof
            .verify_with_public_key(
                &doc,
                &proof.get_public_key_bytes().unwrap(),
                affinidi_data_integrity::VerifyOptions::new(),
            )
            .expect("witness signature verifies");

        let strict = WitnessVerifyOptions::new();
        let err = strict
            .check_proof_shape(&proof)
            .expect_err("v1.0 rejects ML-DSA witness proofs");
        assert!(err.to_string().contains("did:webvh:1.0"), "{err}");
        strict
            .check_proof_shape_for(&proof, Version::V1_1)
            .unwrap_or_else(|e| panic!("v1.1 accepts {suite}: {e}"));
        WitnessVerifyOptions::new()
            .with_extra_allowed_suite(suite)
            .check_proof_shape(&proof)
            .expect("an opted-in suite is accepted under v1.0");
    }

    let (_, k87) = generate_did_key(KeyType::MlDsa87).expect("generate ML-DSA-87 key");
    let proof = DataIntegrityProof::sign(&doc, &k87, SignOptions::new())
        .await
        .expect("sign witness proof");
    for version in [Version::V1_0, Version::V1_1] {
        WitnessVerifyOptions::new()
            .check_proof_shape_for(&proof, version)
            .expect_err("mldsa87-jcs-2024 is pending in v1.1");
    }
}

/// A witness proof's suite is bound to the witness key's parameter set, even
/// when the caller allowed every ML-DSA suite: an ML-DSA-65 witness key is
/// accepted only with `mldsa65-jcs-2024`, and so on.
#[tokio::test]
async fn witness_suite_is_bound_to_the_key_parameter_set() {
    let options = WitnessVerifyOptions::new()
        .with_extra_allowed_suite(CryptoSuite::MlDsa44Jcs2024)
        .with_extra_allowed_suite(CryptoSuite::MlDsa65Jcs2024)
        .with_extra_allowed_suite(CryptoSuite::MlDsa87Jcs2024);
    let doc = json!({ "versionId": "1-QmExampleVersionIdForTest" });

    for (key_type, suite) in [
        (KeyType::MlDsa44, CryptoSuite::MlDsa44Jcs2024),
        (KeyType::MlDsa65, CryptoSuite::MlDsa65Jcs2024),
        (KeyType::MlDsa87, CryptoSuite::MlDsa87Jcs2024),
    ] {
        let (_, witness_key) = generate_did_key(key_type).expect("generate witness key");
        let proof = DataIntegrityProof::sign(&doc, &witness_key, SignOptions::new())
            .await
            .expect("sign witness proof");
        options
            .check_proof_shape(&proof)
            .unwrap_or_else(|e| panic!("{key_type:?} under {suite} must be accepted: {e}"));

        for other in [
            CryptoSuite::MlDsa44Jcs2024,
            CryptoSuite::MlDsa65Jcs2024,
            CryptoSuite::MlDsa87Jcs2024,
        ] {
            if other == suite {
                continue;
            }
            let mut crossed = proof.clone();
            crossed.cryptosuite = other;
            for version in [Version::V1_0, Version::V1_1] {
                let err = options
                    .check_proof_shape_for(&crossed, version)
                    .expect_err("a cross pairing must be refused");
                assert!(
                    matches!(&err, DIDWebVHError::WitnessProofError(msg)
                        if msg.contains("does not take")),
                    "{key_type:?} witness key under {other}: expected the key-binding refusal, got {err:?}"
                );
            }
        }
    }
}
