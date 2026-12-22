//! End-to-end tests for the `experimental-pqc` feature: the post-quantum
//! rules of the did:webvh v1.1 draft (decentralized-identity/didwebvh#324),
//! with post-quantum verification methods as w3c-ccg/did-key-spec#78 defines
//! them (`did:key:u…#vm`).
//!
//! - [`ml_dsa_logs_create_update_pre_rotate_and_validate`] — a whole
//!   `did:webvh:1.1` log on `mldsa44-jcs-2024` / `mldsa65-jcs-2024`: create,
//!   update the document, rotate under pre-rotation, validate. Update keys and
//!   next key hashes are base64url (`u`), as v1.1 requires.
//! - [`base58btc_ml_dsa_update_keys_are_refused`],
//!   [`verification_method_has_one_form`] — "each key has exactly one multikey
//!   string", and failure example 9.
//! - [`proof_sets`], [`upgrade_from_v1_0`],
//!   [`upgrade_from_v1_0_with_pre_rotation`] — v1.1 §"Authorized Keys" and
//!   §"Upgrading from v1.0 to v1.1".
//! - [`post_quantum_keys_need_did_webvh_1_1`] — v1.0 permits `eddsa-jcs-2022`
//!   only (v1.1 failure example 8): creation refuses an ML-DSA signer, and
//!   resolution refuses an ML-DSA proof on a v1.0 entry.
//! - [`pending_and_unlisted_suites_are_refused`] — v1.1 reserves
//!   `mldsa87-jcs-2024` as pending and does not list SLH-DSA.
//! - [`a_post_quantum_proof_cannot_be_dropped`] — v1.1 §"Post-Quantum
//!   Proofs" (failure example 7), on creation and on resolution.
//! - [`log_entry_suite_is_bound_to_the_key_parameter_set`],
//!   [`log_entry_rdfc_suites_are_refused`] and the witness tests — the
//!   suite a proof names must be the one its key's type takes.

#![cfg(feature = "experimental-pqc")]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use affinidi_data_integrity::{DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite};
use affinidi_secrets_resolver::secrets::Secret;
use didwebvh_rs::{
    DIDWebVHError, DIDWebVHState, Multibase, Version,
    did_key::generate_did_key,
    log_entry::{LogEntry, LogEntryMethods, PublicKey},
    log_entry_state::LogEntryValidationStatus,
    parameters::Parameters,
    prelude::KeyType,
    validate::TruncationReason,
    witness::WitnessVerifyOptions,
};
use serde_json::json;

/// The ML-DSA parameter sets did:webvh 1.1 permits, with their suite.
const ML_DSA: [(KeyType, CryptoSuite); 2] = [
    (KeyType::MlDsa44, CryptoSuite::MlDsa44Jcs2024),
    (KeyType::MlDsa65, CryptoSuite::MlDsa65Jcs2024),
];

fn did_doc(did: &str, key: &Secret, service: &str) -> serde_json::Value {
    let pk = key.get_public_multikey().unwrap();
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

/// An update key in the encoding v1.1 requires (`u` for ML-DSA).
fn key_param(key: &Secret) -> Arc<Vec<Multibase>> {
    Arc::new(vec![Multibase::new(key.get_public_multikey().unwrap())])
}

/// A next key hash over the encoding v1.1 requires.
fn hash_param(key: &Secret) -> Arc<Vec<Multibase>> {
    Arc::new(vec![Multibase::new(
        key.get_public_multikey_hash().unwrap(),
    )])
}

/// Marks every entry unvalidated, as a freshly loaded log is.
fn reset(state: &mut DIDWebVHState) {
    for entry in state.log_entries_mut() {
        entry.validation_status = LogEntryValidationStatus::NotValidated;
    }
}

/// Creates a `did:webvh:1.1` log whose every proof uses `key_type`'s suite:
/// a genesis entry committing to the next key's hash, a pre-rotated key
/// rotation that also changes the document, and a further update — then
/// validates the whole log from scratch.
async fn create_update_pre_rotate_and_validate(key_type: KeyType, suite: CryptoSuite) {
    let base_time = SystemTime::now() - Duration::from_secs(100);
    let (_, k1) = generate_did_key(key_type).expect("generate K1");
    let (_, k2) = generate_did_key(key_type).expect("generate K2");
    let (_, k3) = generate_did_key(key_type).expect("generate K3");
    let (_, k4) = generate_did_key(key_type).expect("generate K4");

    // Genesis: K1 signs, and pre-commits to K2.
    let mut state = DIDWebVHState::default();
    let params = Parameters {
        method: Some(Version::V1_1),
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
    // document and commits to K3. The entry states no `method`: it inherits
    // did:webvh:1.1.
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
    let genesis = serde_json::to_value(&state.log_entries()[0].log_entry).unwrap();
    assert_eq!(genesis["parameters"]["method"], "did:webvh:1.1");
    for entry in state.log_entries() {
        let proof = &entry.log_entry.get_proofs()[0];
        assert_eq!(proof.cryptosuite, suite);
        assert!(
            proof.verification_method.starts_with("did:key:u")
                && proof.verification_method.ends_with("#vm"),
            "{}",
            proof.verification_method
        );
        assert_eq!(entry.validated_parameters.method, Some(Version::V1_1));
    }

    reset(&mut state);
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
async fn ml_dsa_logs_create_update_pre_rotate_and_validate() {
    for (key_type, suite) in ML_DSA {
        create_update_pre_rotate_and_validate(key_type, suite).await;
    }
}

/// Each key has exactly one multikey string: an ML-DSA update key, or a next
/// key hash, in the base58btc (`z`) form authorizes nothing. (The crate wrote
/// that form before 0.11.)
#[tokio::test]
async fn base58btc_ml_dsa_update_keys_are_refused() {
    for (key_type, _) in ML_DSA {
        let (_, k1) = generate_did_key(key_type).unwrap();
        let (_, k2) = generate_did_key(key_type).unwrap();
        let z = |k: &Secret| Arc::new(vec![Multibase::new(k.get_public_keymultibase().unwrap())]);
        let mut state = DIDWebVHState::default();
        let template = did_doc("did:webvh:{SCID}:example.com", &k1, "https://example.com");
        let mut params = Parameters {
            method: Some(Version::V1_1),
            update_keys: Some(z(&k1)),
            ..Default::default()
        };
        state
            .create_log_entry(None, &template, &params, &k1)
            .await
            .expect_err("a base58btc ML-DSA update key authorizes nothing");

        params.update_keys = Some(key_param(&k1));
        params.next_key_hashes = Some(Arc::new(vec![Multibase::new(
            k2.get_public_keymultibase_hash().unwrap(),
        )]));
        state
            .create_log_entry(None, &template, &params, &k1)
            .await
            .expect("a hash cannot be checked until its key is revealed");
        let document = state.log_entries()[0].get_state().clone();
        let params = Parameters {
            update_keys: Some(z(&k2)),
            next_key_hashes: Some(hash_param(&k1)),
            ..Default::default()
        };
        state
            .create_log_entry(None, &document, &params, &k2)
            .await
            .expect_err("the committed hash is not of the key's multikey");
    }
}

/// `entry` with its first proof changed by `f`. (The entry hash does not cover
/// proofs, and a proof does not sign its own `verificationMethod` value here:
/// the form check comes before the signature.)
fn with_proof(entry: &str, f: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut value: serde_json::Value = serde_json::from_str(entry).unwrap();
    f(&mut value["proof"][0]);
    value.to_string()
}

/// v1.1 §"Proof Verification Methods" and failure example 9: a proof names an
/// ML-DSA key as `did:key:u…#vm` and an Ed25519 key as `did:key:z…#z…`, and in
/// no other way. v1.1 has no `verificationHash` either (v2.0 does).
#[tokio::test]
async fn verification_method_has_one_form() {
    for key_type in [KeyType::MlDsa44, KeyType::MlDsa65, KeyType::Ed25519] {
        let genesis = signed_genesis_json(key_type).await;
        verify_genesis(&genesis).expect("valid as signed");
        let value: serde_json::Value = serde_json::from_str(&genesis).unwrap();
        let vm = value["proof"][0]["verificationMethod"].as_str().unwrap();
        let (did, fragment) = vm.split_once('#').unwrap();
        let multikey = did.strip_prefix("did:key:").unwrap();
        let other = if fragment == "vm" { multikey } else { "vm" };
        for bad in [
            format!("{did}#{other}"),
            format!("{did}#key-1"),
            did.to_string(),
            multikey.to_string(),
        ] {
            let entry = with_proof(&genesis, |p| p["verificationMethod"] = json!(bad));
            let err = verify_genesis(&entry).expect_err("only one form is valid");
            assert!(
                !err.to_string().contains("Signature"),
                "refused for its form, not its signature: {err}"
            );
        }

        let entry = with_proof(&genesis, |p| {
            let p = p.as_object_mut().unwrap();
            p.remove("verificationMethod");
            p.insert(
                "verificationHash".to_string(),
                json!("QmYQ7ZUxT4NLUoPBxJG7w69Wpgs9F9EvoRzL5AF9QmW335"),
            );
        });
        let err = verify_genesis(&entry).expect_err("v1.1 has no verificationHash");
        assert!(err.to_string().contains("verificationHash"), "{err}");
    }
}

/// The v1.1 schema allows `proof` to be a single object.
#[tokio::test]
async fn a_single_proof_object_is_accepted() {
    let genesis = signed_genesis_json(KeyType::MlDsa44).await;
    let mut value: serde_json::Value = serde_json::from_str(&genesis).unwrap();
    value["proof"] = value["proof"][0].take();
    verify_genesis(&value.to_string()).expect("one proof object");
}

/// The state's log as JSON Lines, read back and validated as a resolver does.
fn resolve(state: &DIDWebVHState) -> DIDWebVHState {
    let mut resolved = DIDWebVHState::default();
    let mut version = None;
    for entry in state.log_entries() {
        let line = serde_json::to_string(&entry.log_entry).unwrap();
        let parsed = LogEntry::deserialize_string(&line, version).unwrap();
        version = Some(parsed.get_webvh_version());
        assert_eq!(serde_json::to_string(&parsed).unwrap(), line);
    }
    let path = std::env::temp_dir().join(format!(
        "didwebvh-v1-1-{}-{}.jsonl",
        std::process::id(),
        state.scid()
    ));
    for entry in state.log_entries() {
        entry
            .log_entry
            .save_to_file(path.to_str().unwrap())
            .unwrap();
    }
    resolved
        .load_log_entries_from_file(path.to_str().unwrap())
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    resolved.validate().unwrap().assert_complete().unwrap();
    resolved
}

/// v1.1 §"Authorized Keys": an entry may have several proofs, each by a
/// different authorized key. Once one is post-quantum, an Ed25519 proof alone
/// is no longer enough (failure example 7), though Ed25519 stays authorized.
#[tokio::test]
async fn proof_sets() {
    let (_, ed) = generate_did_key(KeyType::Ed25519).unwrap();
    let (_, pq) = generate_did_key(KeyType::MlDsa44).unwrap();
    let (_, other) = generate_did_key(KeyType::MlDsa44).unwrap();
    let params = Parameters {
        method: Some(Version::V1_1),
        update_keys: Some(Arc::new(vec![
            Multibase::new(ed.get_public_multikey().unwrap()),
            Multibase::new(pq.get_public_multikey().unwrap()),
        ])),
        ..Default::default()
    };
    let template = did_doc("did:webvh:{SCID}:example.com", &ed, "https://example.com/1");
    let mut state = DIDWebVHState::default();
    for (signers, why) in [
        (vec![&ed, &ed], "twice"),
        (vec![&ed, &other], "does not match any updateKey"),
        (vec![], "at least one"),
    ] {
        let signers: Vec<&dyn didwebvh_rs::prelude::Signer> =
            signers.into_iter().map(|k| k as _).collect();
        let err = state
            .create_log_entry_with_signers(None, &template, &params, &signers)
            .await
            .expect_err(why);
        assert!(err.to_string().contains(why), "{err}");
    }
    state
        .create_log_entry_with_signers(None, &template, &params, &[&ed, &pq])
        .await
        .unwrap();
    let document = state.log_entries()[0].get_state().clone();
    let err = state
        .create_log_entry(None, &document, &Parameters::default(), &ed)
        .await
        .expect_err("the post-quantum proof was dropped");
    assert!(err.to_string().contains("post-quantum"), "{err}");
    state
        .create_log_entry(None, &document, &Parameters::default(), &pq)
        .await
        .unwrap();
    let resolved = resolve(&state);
    assert_eq!(resolved.log_entries()[0].log_entry.get_proofs().len(), 2);
}

/// v1.1 §"Upgrading from v1.0 to v1.1", without pre-rotation: an Ed25519 key
/// signs the upgrading entry, which adds the ML-DSA key to `updateKeys`; that
/// key signs the next one. A later entry cannot go back to v1.0.
#[tokio::test]
async fn upgrade_from_v1_0() {
    let (_, ed) = generate_did_key(KeyType::Ed25519).unwrap();
    let (_, pq) = generate_did_key(KeyType::MlDsa65).unwrap();
    let mut state = DIDWebVHState::default();
    let params = Parameters {
        update_keys: Some(key_param(&ed)),
        ..Default::default()
    };
    state
        .create_log_entry(
            None,
            &did_doc("did:webvh:{SCID}:example.com", &ed, "https://example.com"),
            &params,
            &ed,
        )
        .await
        .unwrap();
    let config = didwebvh_rs::update::UpdateDIDConfig::builder()
        .state(state)
        .signing_key(ed.clone())
        .method(Version::V1_1)
        .update_keys(vec![Multibase::new(pq.get_public_multikey().unwrap())])
        .build()
        .unwrap();
    let mut state = didwebvh_rs::update::update_did(config)
        .await
        .unwrap()
        .into_state();
    state
        .deactivate(&ed)
        .await
        .expect_err("the Ed25519 key was replaced");
    let document = state.log_entries()[1].get_state().clone();
    let downgrade = Parameters {
        method: Some(Version::V1_0),
        ..Default::default()
    };
    state
        .create_log_entry(None, &document, &downgrade, &pq)
        .await
        .expect_err("no downgrade");
    state.deactivate(&pq).await.unwrap();

    let resolved = resolve(&state);
    let versions: Vec<Version> = resolved
        .log_entries()
        .iter()
        .map(|e| e.log_entry.get_webvh_version())
        .collect();
    assert_eq!(versions, [Version::V1_0, Version::V1_1, Version::V1_1]);
}

/// The same with pre-rotation active: the committed Ed25519 key signs the
/// upgrading entry, which commits to the ML-DSA key's hash. Deactivating then
/// takes two entries, as under v1.0.
#[tokio::test]
async fn upgrade_from_v1_0_with_pre_rotation() {
    let (_, k1) = generate_did_key(KeyType::Ed25519).unwrap();
    let (_, k2) = generate_did_key(KeyType::Ed25519).unwrap();
    let (_, pq) = generate_did_key(KeyType::MlDsa44).unwrap();
    let mut state = DIDWebVHState::default();
    let params = Parameters {
        update_keys: Some(key_param(&k1)),
        next_key_hashes: Some(hash_param(&k2)),
        ..Default::default()
    };
    state
        .create_log_entry(
            None,
            &did_doc("did:webvh:{SCID}:example.com", &k1, "https://example.com"),
            &params,
            &k1,
        )
        .await
        .unwrap();
    let next = || Some(vec![hash_param(&pq)[0].clone()]);
    state
        .upgrade_to(Version::V1_1, next(), &[&k1])
        .await
        .expect_err("not the committed key");
    state
        .upgrade_to(Version::V1_1, None, &[&k2])
        .await
        .expect_err("pre-rotation needs new hashes");
    state
        .upgrade_to(Version::V1_1, next(), &[&k2])
        .await
        .unwrap();

    let config = didwebvh_rs::update::UpdateDIDConfig::builder()
        .state(state)
        .signing_key(pq)
        .deactivate(true)
        .build()
        .unwrap();
    let state = didwebvh_rs::update::update_did(config)
        .await
        .unwrap()
        .into_state();
    let resolved = resolve(&state);
    assert_eq!(resolved.log_entries().len(), 4);
    assert!(resolved.deactivated());
}

/// "If the `witness` property is updated from `{}`, the change is immediately
/// active": the entry adding the first witnesses needs their approval.
#[tokio::test]
async fn new_witnesses_approve_the_entry_that_adds_them() {
    let (_, key) = generate_did_key(KeyType::MlDsa44).unwrap();
    let (did, witness) = generate_did_key(KeyType::MlDsa44).unwrap();
    let mut state = DIDWebVHState::default();
    let params = Parameters {
        method: Some(Version::V1_1),
        update_keys: Some(key_param(&key)),
        ..Default::default()
    };
    let template = did_doc("did:webvh:{SCID}:example.com", &key, "https://example.com");
    state
        .create_log_entry(None, &template, &params, &key)
        .await
        .unwrap();
    let document = state.log_entries()[0].get_state().clone();
    let params = Parameters {
        witness: Some(Arc::new(didwebvh_rs::witness::Witnesses::Value {
            threshold: 1,
            witnesses: vec![didwebvh_rs::witness::Witness::new(did)],
        })),
        ..Default::default()
    };
    state
        .create_log_entry(None, &document, &params, &key)
        .await
        .unwrap();

    reset(&mut state);
    let err = state
        .validate()
        .expect_err("the new witness has not approved");
    assert!(err.to_string().contains("threshold"), "{err}");

    let version_id = state.log_entries()[1].get_version_id().to_string();
    let proof = DataIntegrityProof::sign(
        &json!({ "versionId": version_id }),
        &witness,
        SignOptions::new(),
    )
    .await
    .unwrap();
    state
        .witness_proofs_mut()
        .add_proof(&version_id, &proof, false)
        .unwrap();
    reset(&mut state);
    state.validate().unwrap().assert_complete().unwrap();
}

/// v1.1 names witnesses by `did:key`, as v1.0 does; only v2.0 uses hashes.
#[tokio::test]
async fn witness_ids_are_did_keys() {
    let (_, key) = generate_did_key(KeyType::MlDsa44).unwrap();
    let (did, witness) = generate_did_key(KeyType::MlDsa65).unwrap();
    for (id, ok) in [
        (did, true),
        (witness.get_public_multikey_hash().unwrap(), false),
    ] {
        let params = Parameters {
            method: Some(Version::V1_1),
            update_keys: Some(key_param(&key)),
            witness: Some(Arc::new(didwebvh_rs::witness::Witnesses::Value {
                threshold: 1,
                witnesses: vec![didwebvh_rs::witness::Witness::new(id)],
            })),
            ..Default::default()
        };
        let result = DIDWebVHState::default()
            .create_log_entry(
                None,
                &did_doc("did:webvh:{SCID}:example.com", &key, "https://example.com"),
                &params,
                &key,
            )
            .await
            .map(|_| ());
        assert_eq!(result.is_ok(), ok, "{result:?}");
    }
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

/// A signed `did:webvh:1.1` genesis entry for a fresh key of `key_type`, as
/// JSON.
async fn signed_genesis_json(key_type: KeyType) -> String {
    let (_, key) = generate_did_key(key_type).expect("generate key");
    let params = Parameters {
        method: Some(Version::V1_1),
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

/// `entry_json` with its `parameters.method` replaced by `method`.
fn with_method(entry_json: &str, method: &str) -> String {
    let mut value: serde_json::Value = serde_json::from_str(entry_json).unwrap();
    value["parameters"]["method"] = json!(method);
    value.to_string()
}

fn verify_genesis(entry_json: &str) -> Result<Parameters, DIDWebVHError> {
    LogEntry::deserialize_string(entry_json, None)?.verify_log_entry(None, None)
}

/// did:webvh 1.0 permits `eddsa-jcs-2022` only. Creating a v1.0 entry with
/// an ML-DSA signer is refused, and an ML-DSA proof on a v1.0 entry is
/// refused on resolution (v1.1 failure example 8).
#[tokio::test]
async fn post_quantum_keys_need_did_webvh_1_1() {
    for (key_type, _) in ML_DSA {
        let (_, key) = generate_did_key(key_type).expect("generate key");
        let params = Parameters {
            update_keys: Some(key_param(&key)),
            ..Default::default()
        };
        let err = DIDWebVHState::default()
            .create_log_entry(
                None,
                &did_doc("did:webvh:{SCID}:example.com", &key, "https://example.com"),
                &params,
                &key,
            )
            .await
            .expect_err("a v1.0 entry cannot be signed with ML-DSA");
        assert!(err.to_string().contains("does not permit"), "{err}");

        let genesis = signed_genesis_json(key_type).await;
        verify_genesis(&genesis).expect("the v1.1 entry verifies");
        let err = verify_genesis(&with_method(&genesis, "did:webvh:1.0"))
            .expect_err("an ML-DSA proof on a v1.0 entry must be refused");
        assert!(
            matches!(&err, DIDWebVHError::ValidationError(msg)
                if msg.contains("Invalid cryptosuite") && msg.contains("did:webvh:1.0")),
            "{key_type:?}: {err:?}"
        );
    }
}

/// An unknown `method` terminates resolution; it is never read as 1.0.
#[tokio::test]
async fn an_unknown_method_is_refused() {
    let genesis = signed_genesis_json(KeyType::MlDsa65).await;
    let err = verify_genesis(&with_method(&genesis, "did:webvh:9.9"))
        .expect_err("an unknown method must be refused");
    assert!(
        err.to_string().contains("Unsupported parameters.method"),
        "{err}"
    );
}

/// v1.1 reserves `mldsa87-jcs-2024` as pending (resolvers MUST reject it)
/// and does not list SLH-DSA: neither key signs a v1.1 entry.
#[tokio::test]
async fn pending_and_unlisted_suites_are_refused() {
    for key_type in [KeyType::MlDsa87, KeyType::SlhDsaSha2_128s] {
        let (_, key) = generate_did_key(key_type).expect("generate key");
        let params = Parameters {
            method: Some(Version::V1_1),
            update_keys: Some(key_param(&key)),
            ..Default::default()
        };
        let err = DIDWebVHState::default()
            .create_log_entry(
                None,
                &did_doc("did:webvh:{SCID}:example.com", &key, "https://example.com"),
                &params,
                &key,
            )
            .await
            .expect_err("no v1.1 suite takes this key");
        assert!(
            err.to_string().contains("does not permit"),
            "{key_type:?}: {err}"
        );
    }

    let genesis = signed_genesis_json(KeyType::MlDsa65).await;
    for suite in ["mldsa87-jcs-2024", "slhdsa128-jcs-2024"] {
        let err = verify_genesis(&with_cryptosuite(&genesis, suite))
            .expect_err("a suite v1.1 does not permit must be refused");
        assert!(
            matches!(&err, DIDWebVHError::ValidationError(msg) if msg.contains("Invalid cryptosuite")),
            "{suite}: {err:?}"
        );
    }
}

/// An ML-DSA log-entry proof verifies only under its own parameter set's
/// suite. Relabelling it with the other ML-DSA suite or `eddsa-jcs-2022` —
/// each permitted by v1.1 — is refused by the key binding, before any
/// signature verification.
#[tokio::test]
async fn log_entry_suite_is_bound_to_the_key_parameter_set() {
    let permitted = ["mldsa44-jcs-2024", "mldsa65-jcs-2024", "eddsa-jcs-2022"];
    for (key_type, suite) in ML_DSA {
        let genesis = signed_genesis_json(key_type).await;
        verify_genesis(&genesis)
            .unwrap_or_else(|e| panic!("{key_type:?} under {suite} must verify: {e}"));

        for other in permitted {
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

/// didwebvh mandates JCS canonicalization, so RDFC suites stay refused,
/// `mldsa65-rdfc-2024` included, whatever key signed.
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

/// Builds a `did:webvh:1.1` log: a genesis entry signed by an Ed25519 key
/// with update keys `[ML-DSA-65, Ed25519]`, then a second entry signed by
/// `second`, then a third signed by the Ed25519 key. Every entry's content
/// and time are fixed, so two calls differing only in `second` produce the
/// same versionIds. Returns the state, or the third entry's creation error.
async fn three_entry_log(
    pq: &Secret,
    ed: &Secret,
    second_signed_by_pq: bool,
) -> Result<DIDWebVHState, DIDWebVHError> {
    let base_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let mut state = DIDWebVHState::default();
    let params = Parameters {
        method: Some(Version::V1_1),
        update_keys: Some(Arc::new(vec![
            Multibase::new(pq.get_public_multikey().unwrap()),
            Multibase::new(ed.get_public_multikey().unwrap()),
        ])),
        ..Default::default()
    };
    state
        .create_log_entry(
            Some(base_time),
            &did_doc("did:webvh:{SCID}:example.com", ed, "https://example.com/1"),
            &params,
            ed,
        )
        .await
        .expect("create genesis entry");
    let did = state.log_entries()[0].get_state()["id"]
        .as_str()
        .unwrap()
        .to_string();
    state
        .create_log_entry(
            Some(base_time + Duration::from_secs(1)),
            &did_doc(&did, ed, "https://example.com/2"),
            &Parameters::default(),
            if second_signed_by_pq { pq } else { ed },
        )
        .await
        .expect("create second entry");
    state
        .create_log_entry(
            Some(base_time + Duration::from_secs(2)),
            &did_doc(&did, ed, "https://example.com/3"),
            &Parameters::default(),
            ed,
        )
        .await?;
    Ok(state)
}

/// didwebvh 1.1 §"Post-Quantum Proofs" (failure example 7): once an entry
/// has a post-quantum proof, every later entry must have one. Creation
/// refuses to sign such an entry, and resolution stops at one.
#[tokio::test]
async fn a_post_quantum_proof_cannot_be_dropped() {
    let (_, pq) = generate_did_key(KeyType::MlDsa65).expect("generate ML-DSA key");
    let (_, ed) = generate_did_key(KeyType::Ed25519).expect("generate Ed25519 key");

    let err = three_entry_log(&pq, &ed, true)
        .await
        .expect_err("an entry dropping the post-quantum proof is not created");
    assert!(err.to_string().contains("post-quantum"), "{err}");

    // The same log signed by Ed25519 throughout is valid…
    let mut classical = three_entry_log(&pq, &ed, false)
        .await
        .expect("an Ed25519-only v1.1 log is fine");
    reset(&mut classical);
    classical.validate().unwrap().assert_complete().unwrap();

    // …and its third entry chains onto a second entry signed with ML-DSA
    // (proofs are not part of the versionId), which a resolver must refuse.
    let mut mixed = classical;
    let pq_second = {
        let mut state = DIDWebVHState::default();
        // Rebuild the first two entries with the ML-DSA key signing the second.
        let base_time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let params = Parameters {
            method: Some(Version::V1_1),
            update_keys: Some(Arc::new(vec![
                Multibase::new(pq.get_public_multikey().unwrap()),
                Multibase::new(ed.get_public_multikey().unwrap()),
            ])),
            ..Default::default()
        };
        state
            .create_log_entry(
                Some(base_time),
                &did_doc("did:webvh:{SCID}:example.com", &ed, "https://example.com/1"),
                &params,
                &ed,
            )
            .await
            .unwrap();
        let did = state.log_entries()[0].get_state()["id"]
            .as_str()
            .unwrap()
            .to_string();
        state
            .create_log_entry(
                Some(base_time + Duration::from_secs(1)),
                &did_doc(&did, &ed, "https://example.com/2"),
                &Parameters::default(),
                &pq,
            )
            .await
            .unwrap();
        state.log_entries()[1].clone()
    };
    assert_eq!(
        pq_second.get_version_id(),
        mixed.log_entries()[1].get_version_id()
    );
    mixed.log_entries_mut()[1] = pq_second;
    reset(&mut mixed);
    let report = mixed.validate().expect("the first two entries are valid");
    match report.truncated {
        Some(TruncationReason::VerificationFailed { error, .. }) => {
            assert!(error.to_string().contains("post-quantum"), "{error}")
        }
        other => panic!("expected the third entry to be refused, got {other:?}"),
    }
    assert_eq!(mixed.log_entries().len(), 2);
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
