//! did:webvh v1.1 (draft, decentralized-identity/didwebvh PR #325) —
//! end-to-end tests for the `experimental-v1_1` feature.
//!
//! Every positive test round-trips the log through its JSON Lines form and
//! the resolver (`parse_log_entries` + `validate`), so the writer and the
//! verifier are checked against each other. Negative tests either stop the
//! writer or hand-build ("forge") an entry that breaks one rule and check the
//! resolver refuses it — the writer refuses all of these itself, so a forged
//! entry is the only way to reach the resolver's check.
//!
//! The numbered spec examples refer to §"Verification examples" in the PR.

#![cfg(feature = "experimental-v1_1")]

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use affinidi_data_integrity::{DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite};
use base58::ToBase58;
use didwebvh_rs::{
    DIDWebVHError, DIDWebVHState, Multibase, SCID_HOLDER, Version,
    log_entry::{LogEntry, LogEntryMethods},
    parameters::Parameters,
    prelude::{KeyType, Secret, Signer, generate_did_key, generate_did_key_canonical},
    witness::{Witness, Witnesses},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// An hour ago, in whole seconds, so entries can be stamped `at(n)` without
/// waiting for the clock and without being in the future.
fn base() -> SystemTime {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    UNIX_EPOCH + Duration::from_secs(now - 3600)
}

fn at(base: SystemTime, n: u64) -> SystemTime {
    base + Duration::from_secs(n)
}

fn key(kt: KeyType) -> Secret {
    generate_did_key_canonical(kt).expect("generate key").1
}

fn mk(s: &Secret) -> String {
    s.get_public_multikey().unwrap()
}

fn hash(s: &Secret) -> Multibase {
    Multibase::new(s.get_public_multikey_hash().unwrap())
}

fn hashes(keys: &[&Secret]) -> Option<Arc<Vec<Multibase>>> {
    Some(Arc::new(keys.iter().map(|k| hash(k)).collect()))
}

fn doc() -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "did:webvh:{SCID}:example.com",
    })
}

fn v1_1_params(next: &[&Secret]) -> Parameters {
    Parameters {
        method: Some(Version::V1_1),
        next_key_hashes: hashes(next),
        ..Default::default()
    }
}

fn signers<'a>(keys: &[&'a Secret]) -> Vec<&'a dyn Signer> {
    keys.iter().map(|k| *k as &dyn Signer).collect()
}

/// A v1.1 DID created by `creators`, committing to `next`.
async fn genesis(base: SystemTime, creators: &[&Secret], next: &[&Secret]) -> DIDWebVHState {
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry_with_signers(
            Some(at(base, 0)),
            &doc(),
            &v1_1_params(next),
            &signers(creators),
        )
        .await
        .expect("create genesis");
    state
}

/// Appends an entry that keeps the document and sets `params` (diffed
/// against the current ones).
async fn append(
    state: &mut DIDWebVHState,
    n: u64,
    base: SystemTime,
    params: impl FnOnce(&mut Parameters),
    keys: &[&Secret],
) -> Result<(), DIDWebVHError> {
    let last = state.log_entries().last().unwrap();
    let mut p = last.validated_parameters.clone();
    let d = last.get_state().clone();
    params(&mut p);
    state
        .create_log_entry_with_signers(Some(at(base, n)), &d, &p, &signers(keys))
        .await
        .map(|_| ())
}

fn jsonl(state: &DIDWebVHState) -> String {
    state
        .log_entries()
        .iter()
        .map(|e| serde_json::to_string(&e.log_entry).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Resolves a JSON Lines log the way a resolver does: parse every line,
/// validate the whole chain, refuse any truncation.
fn resolve(log: &str) -> Result<DIDWebVHState, DIDWebVHError> {
    let entries = DIDWebVHState::parse_log_entries(log)?;
    let mut state = DIDWebVHState::default();
    state.log_entries_mut().extend(entries);
    state.validate()?.assert_complete()?;
    Ok(state)
}

fn assert_err_contains(result: Result<impl std::fmt::Debug, DIDWebVHError>, needle: &str) {
    match result {
        Ok(v) => panic!("expected an error containing {needle:?}, got Ok({v:?})"),
        Err(e) => assert!(
            e.to_string().contains(needle),
            "expected an error containing {needle:?}, got: {e}"
        ),
    }
}

/// Hand-builds entry `number` after `prev`, bypassing the writer's checks.
async fn forge(
    prev: &LogEntry,
    number: u32,
    time: SystemTime,
    params: Value,
    keys: &[(&Secret, CryptoSuite)],
) -> LogEntry {
    let line = json!({
        "versionId": prev.get_version_id(),
        "versionTime": affinidi_time::format_rfc3339(time).unwrap(),
        "parameters": params,
        "state": prev.get_state(),
    });
    let mut entry = LogEntry::deserialize_string(&line.to_string(), Some(Version::V1_1))
        .expect("forged entry parses");
    let entry_hash = entry.generate_log_entry_hash().unwrap();
    entry.set_version_id(&format!("{number}-{entry_hash}"));
    sign_all(&mut entry, keys).await;
    entry
}

async fn sign_all(entry: &mut LogEntry, keys: &[(&Secret, CryptoSuite)]) {
    let mut proofs = Vec::new();
    for (k, suite) in keys {
        proofs.push(
            DataIntegrityProof::sign(&*entry, *k, SignOptions::new().with_cryptosuite(*suite))
                .await
                .expect("sign"),
        );
    }
    for p in proofs {
        entry.add_proof(p);
    }
}

/// Hand-builds a v1.1 first entry whose SCID uses `scid_version_id` as the
/// `versionId` input, signed by `keys`.
async fn forge_genesis(
    time: SystemTime,
    scid_version_id: &str,
    next: &[&Secret],
    keys: &[(&Secret, CryptoSuite)],
) -> LogEntry {
    let preliminary = json!({
        "versionId": scid_version_id,
        "versionTime": affinidi_time::format_rfc3339(time).unwrap(),
        "parameters": {
            "method": "did:webvh:1.1",
            "scid": SCID_HOLDER,
            "nextKeyHashes": next.iter().map(|k| hash(k).to_string()).collect::<Vec<_>>(),
        },
        "state": doc(),
    });
    let scid = jcs_hash(&preliminary);
    let replaced = preliminary.to_string().replace(SCID_HOLDER, &scid);
    let mut entry = LogEntry::deserialize_string(&replaced, None).unwrap();
    entry.set_version_id(&scid);
    let entry_hash = entry.generate_log_entry_hash().unwrap();
    entry.set_version_id(&format!("1-{entry_hash}"));
    sign_all(&mut entry, keys).await;
    entry
}

/// `base58btc(multihash(sha256(JCS(value))))` — the SCID / entryHash
/// function, computed independently of the crate.
fn jcs_hash(value: &Value) -> String {
    let jcs = serde_json_canonicalizer::to_string(value).unwrap();
    let digest = Sha256::digest(jcs.as_bytes());
    let mut mh = vec![0x12, 0x20];
    mh.extend_from_slice(&digest);
    mh.to_base58()
}

fn line(entry: &LogEntry) -> String {
    serde_json::to_string(entry).unwrap()
}

// ---------------------------------------------------------------------------
// The spec's SCID examples (§Generate SCID)
// ---------------------------------------------------------------------------

/// The PR's worked SCID examples: a first entry signed by one key, and the
/// same entry signed by two (sorted) keys.
#[test]
fn spec_scid_examples() {
    let one_key = r#"{"versionId": "z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr", "versionTime": "2025-04-01T17:39:50Z", "parameters": {"witness": {"threshold": 2, "witnesses": [{"id": "did:key:z6Mkkc51mg2vpQzKWAbWQZupeGYhowaBjYkmvcKMTqteqHB4"}, {"id": "did:key:z6MkuDdJdKLCgwZuQuEi9xG6LVgJJ9Tebr74CXPYPSumqgJs"}, {"id": "did:key:z6MkoSWmQyp4fTk4ZQy4KUsss9dFX51XfEUzKKKj1J1JUsrF"}]}, "nextKeyHashes": ["QmZreDcjvWEpyRFznQeExWNCsvMLk5i59AcRJJuQC8UodJ"], "method": "did:webvh:1.1", "scid": "{SCID}"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:{SCID}:domain.example"}}"#;
    let value: Value = serde_json::from_str(one_key).unwrap();
    assert_eq!(
        jcs_hash(&value),
        "QmcnruTJVdok7VMp3xamryUmtTyCfZLSY5JGBNgikteXUV",
        "spec example SCID (one signing key)"
    );
    // The crate's own hash of the parsed entry is the same.
    let entry = LogEntry::deserialize_string(one_key, None).unwrap();
    assert!(matches!(entry, LogEntry::Spec1_1(_)));
    assert_eq!(
        entry.generate_log_entry_hash().unwrap(),
        "QmcnruTJVdok7VMp3xamryUmtTyCfZLSY5JGBNgikteXUV"
    );

    let mut two_keys = value;
    two_keys["versionId"] = json!(
        "z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr z6MkiVXoF8CySUKnJNLkNMHuxyEy4mQAEUiz4bK5Ae7zguNK"
    );
    assert_eq!(
        jcs_hash(&two_keys),
        "QmRt2rrYUHBUYjqPSp7V5iyHbF3UfBwMMKpCnHx5dU5R2S",
        "spec example SCID (two signing keys)"
    );
}

// ---------------------------------------------------------------------------
// Create, update, resolve
// ---------------------------------------------------------------------------

/// An Ed25519 v1.1 DID: no `updateKeys`, `nextKeyHashes` required, the
/// creator's key bound into the SCID, the next key authorized by hash.
#[tokio::test]
async fn ed25519_create_update_resolve() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let k3 = key(KeyType::Ed25519);
    let mut state = genesis(base, &[&k1], &[&k2]).await;

    let first = serde_json::to_value(&state.log_entries()[0].log_entry).unwrap();
    assert_eq!(first["parameters"]["method"], "did:webvh:1.1");
    assert!(first["parameters"].get("updateKeys").is_none());
    assert_eq!(first["proof"].as_array().unwrap().len(), 1);

    // k2 signs entry 2 and rotates to k3.
    append(
        &mut state,
        1,
        base,
        |p| p.next_key_hashes = hashes(&[&k3]),
        &[&k2],
    )
    .await
    .expect("k2 is authorized by hash");
    // k3 signs entry 3 and keeps the list (omits nextKeyHashes).
    append(&mut state, 2, base, |_| {}, &[&k3]).await.unwrap();
    let third = serde_json::to_value(&state.log_entries()[2].log_entry).unwrap();
    assert!(third["parameters"].get("nextKeyHashes").is_none());
    // ... and can keep signing while that list is in effect.
    append(&mut state, 3, base, |_| {}, &[&k3]).await.unwrap();

    let resolved = resolve(&jsonl(&state)).expect("resolves");
    assert_eq!(resolved.log_entries().len(), 4);
    assert_eq!(resolved.scid(), state.scid());

    // k1 and k2 are no longer authorized.
    assert_err_contains(
        append(&mut state, 4, base, |_| {}, &[&k1]).await,
        "not authorized",
    );
    assert_err_contains(
        append(&mut state, 4, base, |_| {}, &[&k2]).await,
        "not authorized",
    );
}

/// The writer refuses `updateKeys` under v1.1, and a first entry without
/// `nextKeyHashes`.
#[tokio::test]
async fn writer_refuses_update_keys_and_missing_next_key_hashes() {
    let k1 = key(KeyType::Ed25519);
    let mut state = DIDWebVHState::default();
    let mut params = v1_1_params(&[]);
    params.update_keys = Some(Arc::new(vec![Multibase::new(mk(&k1))]));
    assert_err_contains(
        state.create_log_entry(None, &doc(), &params, &k1).await,
        "updateKeys",
    );

    let params = Parameters {
        method: Some(Version::V1_1),
        ..Default::default()
    };
    assert_err_contains(
        state.create_log_entry(None, &doc(), &params, &k1).await,
        "nextKeyHashes must be provided",
    );
}

/// A first entry signed by an Ed25519 and an ML-DSA-65 key (a proof set);
/// the SCID binds both, sorted.
#[tokio::test]
async fn proof_set_genesis_binds_every_key() {
    let base = base();
    let ed = key(KeyType::Ed25519);
    let pq = key(KeyType::MlDsa65);
    let next = key(KeyType::MlDsa65);
    let state = genesis(base, &[&pq, &ed], &[&next]).await;
    let entry = &state.log_entries()[0].log_entry;
    assert_eq!(entry.get_proofs().len(), 2);
    assert!(mk(&pq).starts_with("ukS"));
    resolve(&jsonl(&state)).expect("resolves");

    // Dropping either proof breaks the SCID binding.
    for keep in 0..2 {
        let mut v = serde_json::to_value(entry).unwrap();
        let p = v["proof"][keep].clone();
        v["proof"] = json!([p]);
        assert_err_contains(resolve(&v.to_string()), "SCID");
    }
}

/// Spec example 10: the SCID is generated from the *sorted* signing key
/// string; one built from unsorted keys does not verify.
#[tokio::test]
async fn unsorted_signing_key_string_fails_scid_verification() {
    let base = base();
    let mut a = key(KeyType::Ed25519);
    let mut b = key(KeyType::Ed25519);
    if mk(&a) > mk(&b) {
        std::mem::swap(&mut a, &mut b);
    }
    let next = key(KeyType::Ed25519);
    let keys = [
        (&a, CryptoSuite::EddsaJcs2022),
        (&b, CryptoSuite::EddsaJcs2022),
    ];

    let sorted = forge_genesis(
        at(base, 0),
        &format!("{} {}", mk(&a), mk(&b)),
        &[&next],
        &keys,
    )
    .await;
    resolve(&line(&sorted)).expect("sorted signing key string verifies");

    let unsorted = forge_genesis(
        at(base, 0),
        &format!("{} {}", mk(&b), mk(&a)),
        &[&next],
        &keys,
    )
    .await;
    assert_err_contains(resolve(&line(&unsorted)), "SCID");
}

/// A key that did not create the DID cannot re-sign its first entry.
#[tokio::test]
async fn genesis_signed_by_a_key_not_in_the_scid_fails() {
    let base = base();
    let creator = key(KeyType::Ed25519);
    let other = key(KeyType::Ed25519);
    let next = key(KeyType::Ed25519);
    let entry = forge_genesis(
        at(base, 0),
        &mk(&creator),
        &[&next],
        &[(&other, CryptoSuite::EddsaJcs2022)],
    )
    .await;
    assert_err_contains(resolve(&line(&entry)), "SCID");
}

// ---------------------------------------------------------------------------
// Resolver rules (forged entries)
// ---------------------------------------------------------------------------

/// Spec example 2: a key whose hash is not in the active `nextKeyHashes`
/// cannot sign, even if it signed an earlier entry.
#[tokio::test]
async fn resolver_refuses_unauthorized_key() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let state = genesis(base, &[&k1], &[&k2]).await;
    let prev = &state.log_entries()[0].log_entry;
    let bad = forge(
        prev,
        2,
        at(base, 1),
        json!({}),
        &[(&k1, CryptoSuite::EddsaJcs2022)],
    )
    .await;
    assert_err_contains(
        resolve(&format!("{}\n{}", jsonl(&state), line(&bad))),
        "not authorized",
    );
}

/// Spec example 9: a used key — including one signing this entry — cannot
/// be committed again.
#[tokio::test]
async fn used_key_cannot_be_recommitted() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let mut state = genesis(base, &[&k1], &[&k2]).await;

    // Writer: k2 signs and tries to commit a new list holding itself, or
    // the creator k1. (Re-sending the identical list is not a commitment: it
    // diffs to "unchanged", and a list in effect may keep authorizing.)
    let fresh = key(KeyType::Ed25519);
    for reused in [&k2, &k1] {
        assert_err_contains(
            append(
                &mut state,
                1,
                base,
                |p| p.next_key_hashes = hashes(&[reused, &fresh]),
                &[&k2],
            )
            .await,
            "already been used",
        );
    }

    // Resolver.
    let prev = &state.log_entries()[0].log_entry;
    let bad = forge(
        prev,
        2,
        at(base, 1),
        json!({"nextKeyHashes": [hash(&k2).to_string(), hash(&fresh).to_string()]}),
        &[(&k2, CryptoSuite::EddsaJcs2022)],
    )
    .await;
    assert_err_contains(
        resolve(&format!("{}\n{}", jsonl(&state), line(&bad))),
        "already been used",
    );
}

/// Spec example 7: once an entry has a post-quantum proof, every later one
/// must.
#[tokio::test]
async fn post_quantum_ratchet() {
    let base = base();
    let ed1 = key(KeyType::Ed25519);
    let ed2 = key(KeyType::Ed25519);
    let pq = key(KeyType::MlDsa44);
    let mut state = genesis(base, &[&ed1], &[&ed2, &pq]).await;

    // Ed25519-only entries are fine before any PQ proof.
    append(&mut state, 1, base, |_| {}, &[&ed2]).await.unwrap();
    // A proof set with ML-DSA-44 turns the ratchet on.
    append(&mut state, 2, base, |_| {}, &[&ed2, &pq])
        .await
        .unwrap();
    // Writer: Ed25519 alone is now refused.
    assert_err_contains(
        append(&mut state, 3, base, |_| {}, &[&ed2]).await,
        "post-quantum",
    );
    // PQ alone is fine, and the ML-DSA key can be reused.
    append(&mut state, 3, base, |_| {}, &[&pq]).await.unwrap();
    append(&mut state, 4, base, |_| {}, &[&pq]).await.unwrap();
    resolve(&jsonl(&state)).expect("resolves");

    // Resolver: a forged Ed25519-only entry after the ratchet.
    let prev = &state.log_entries().last().unwrap().log_entry;
    let bad = forge(
        prev,
        6,
        at(base, 5),
        json!({}),
        &[(&ed2, CryptoSuite::EddsaJcs2022)],
    )
    .await;
    assert_err_contains(
        resolve(&format!("{}\n{}", jsonl(&state), line(&bad))),
        "post-quantum",
    );
}

/// `updateKeys` in a v1.1 entry is refused when the log is read.
#[tokio::test]
async fn resolver_refuses_update_keys() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let state = genesis(base, &[&k1], &[&k2]).await;
    let mut v = serde_json::to_value(&state.log_entries()[0].log_entry).unwrap();
    v["parameters"]["updateKeys"] = json!([mk(&k1)]);
    assert_err_contains(resolve(&v.to_string()), "updateKeys");
}

/// Spec example 3: a cryptosuite that does not match the key type is
/// refused; ML-DSA-87 (pending) and non-canonical (base58btc) ML-DSA keys
/// are refused too.
#[tokio::test]
async fn resolver_refuses_bad_suites_and_encodings() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let ed = key(KeyType::Ed25519);
    let state = genesis(base, &[&k1], &[&ed]).await;
    let prev = &state.log_entries()[0].log_entry;
    let log = jsonl(&state);

    // An Ed25519 proof relabelled as mldsa65-jcs-2024.
    let good = forge(
        prev,
        2,
        at(base, 1),
        json!({}),
        &[(&ed, CryptoSuite::EddsaJcs2022)],
    )
    .await;
    resolve(&format!("{log}\n{}", line(&good))).expect("control entry resolves");
    let mut relabelled = serde_json::to_value(&good).unwrap();
    relabelled["proof"][0]["cryptosuite"] = json!("mldsa65-jcs-2024");
    assert_err_contains(
        resolve(&format!("{log}\n{relabelled}")),
        "Invalid cryptosuite",
    );

    // ML-DSA-87 is pending: refused, even when its hash is committed.
    let k87 = key(KeyType::MlDsa87);
    let state87 = genesis(base, &[&k1], &[&k87]).await;
    let prev87 = &state87.log_entries()[0].log_entry;
    let bad = forge(
        prev87,
        2,
        at(base, 1),
        json!({}),
        &[(&k87, CryptoSuite::MlDsa87Jcs2024)],
    )
    .await;
    assert_err_contains(
        resolve(&format!("{}\n{}", jsonl(&state87), line(&bad))),
        "Invalid cryptosuite",
    );

    // An ML-DSA-44 key in base58btc ('z') — the v1.0 experimental encoding —
    // is not the one string v1.1 allows for that key.
    let (_, mut legacy) = generate_did_key(KeyType::MlDsa44).unwrap();
    let z = legacy.get_public_keymultibase().unwrap();
    assert!(z.starts_with('z'));
    legacy.id = format!("did:key:{z}#{z}");
    let z_hash = Multibase::new(Secret::base58_hash_string(&z).unwrap());
    let mut state_z = DIDWebVHState::default();
    state_z
        .create_log_entry(
            Some(at(base, 0)),
            &doc(),
            &Parameters {
                method: Some(Version::V1_1),
                next_key_hashes: Some(Arc::new(vec![z_hash])),
                ..Default::default()
            },
            &k1,
        )
        .await
        .unwrap();
    // Writer refuses it ...
    assert_err_contains(
        append(&mut state_z, 1, base, |_| {}, &[&legacy]).await,
        "not usable",
    );
    // ... and so does the resolver.
    let prev_z = &state_z.log_entries()[0].log_entry;
    let bad = forge(
        prev_z,
        2,
        at(base, 1),
        json!({}),
        &[(&legacy, CryptoSuite::MlDsa44Jcs2024)],
    )
    .await;
    assert_err_contains(
        resolve(&format!("{}\n{}", jsonl(&state_z), line(&bad))),
        "could not resolve did:key",
    );
}

/// `nextKeyHashes: []` stops updates: no entry can follow.
#[tokio::test]
async fn empty_next_key_hashes_stops_updates() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let mut state = genesis(base, &[&k1], &[&k2]).await;
    append(
        &mut state,
        1,
        base,
        |p| p.next_key_hashes = Some(Arc::new(vec![])),
        &[&k2],
    )
    .await
    .unwrap();
    resolve(&jsonl(&state)).expect("stopped DID still resolves");

    assert_err_contains(
        append(&mut state, 2, base, |_| {}, &[&k2]).await,
        "updates to the DID have been stopped",
    );
    let prev = &state.log_entries()[1].log_entry;
    let bad = forge(
        prev,
        3,
        at(base, 2),
        json!({}),
        &[(&k2, CryptoSuite::EddsaJcs2022)],
    )
    .await;
    assert_err_contains(
        resolve(&format!("{}\n{}", jsonl(&state), line(&bad))),
        "stopped",
    );
}

/// A v1.1 DID cannot go back to v1.0.
#[tokio::test]
async fn downgrade_is_refused() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let mut state = genesis(base, &[&k1], &[&k2]).await;
    assert_err_contains(
        append(
            &mut state,
            1,
            base,
            |p| p.method = Some(Version::V1_0),
            &[&k2],
        )
        .await,
        "must be equal or higher",
    );

    let prev = &state.log_entries()[0].log_entry;
    let mut bad = forge(prev, 2, at(base, 1), json!({}), &[]).await;
    // Re-label as a v1.0 entry with updateKeys and re-sign.
    let mut v = serde_json::to_value(&bad).unwrap();
    v["parameters"] = json!({"method": "did:webvh:1.0", "updateKeys": [mk(&k2)]});
    v.as_object_mut().unwrap().remove("proof");
    v["versionId"] = json!(prev.get_version_id());
    bad = LogEntry::deserialize_string(&v.to_string(), None).unwrap();
    let h = bad.generate_log_entry_hash().unwrap();
    bad.set_version_id(&format!("2-{h}"));
    sign_all(&mut bad, &[(&k2, CryptoSuite::EddsaJcs2022)]).await;
    assert_err_contains(
        resolve(&format!("{}\n{}", jsonl(&state), line(&bad))),
        "lower version",
    );
}

/// Deactivating a v1.1 DID sets `nextKeyHashes: []`.
#[tokio::test]
async fn deactivate_v1_1() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let mut state = genesis(base, &[&k1], &[&k2]).await;
    state.deactivate(&k2).await.expect("deactivate");
    let last = serde_json::to_value(&state.log_entries()[1].log_entry).unwrap();
    assert_eq!(last["parameters"]["deactivated"], true);
    assert_eq!(last["parameters"]["nextKeyHashes"], json!([]));
    assert!(last["parameters"].get("updateKeys").is_none());
    let resolved = resolve(&jsonl(&state)).unwrap();
    assert!(resolved.deactivated());
}

// ---------------------------------------------------------------------------
// Upgrading from v1.0
// ---------------------------------------------------------------------------

async fn v1_0_genesis(base: SystemTime, k: &Secret, next: Option<&Secret>) -> DIDWebVHState {
    let mut state = DIDWebVHState::default();
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(mk(k))])),
        next_key_hashes: next.map(|n| Arc::new(vec![hash(n)])),
        ..Default::default()
    };
    state
        .create_log_entry(Some(at(base, 0)), &doc(), &params, k)
        .await
        .expect("v1.0 genesis");
    state
}

/// Upgrading a v1.0 DID that does not use pre-rotation: the upgrading entry
/// is signed by an active `updateKeys` key and must set `nextKeyHashes`;
/// then a post-quantum key takes over.
#[tokio::test]
async fn upgrade_from_v1_0_without_pre_rotation() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let pq = key(KeyType::MlDsa65);
    let mut state = v1_0_genesis(base, &k1, None).await;

    // Must set nextKeyHashes.
    assert_err_contains(
        append(
            &mut state,
            1,
            base,
            |p| {
                p.method = Some(Version::V1_1);
                p.update_keys = None;
            },
            &[&k1],
        )
        .await,
        "nextKeyHashes",
    );
    // A v1.0 update key cannot be committed again (it is a used key).
    assert_err_contains(
        append(
            &mut state,
            1,
            base,
            |p| {
                p.method = Some(Version::V1_1);
                p.update_keys = None;
                p.next_key_hashes = hashes(&[&k1]);
            },
            &[&k1],
        )
        .await,
        "already been used",
    );
    // A key not in updateKeys cannot sign the upgrading entry.
    assert_err_contains(
        append(
            &mut state,
            1,
            base,
            |p| {
                p.method = Some(Version::V1_1);
                p.update_keys = None;
                p.next_key_hashes = hashes(&[&pq]);
            },
            &[&k2],
        )
        .await,
        "updateKeys",
    );

    append(
        &mut state,
        1,
        base,
        |p| {
            p.method = Some(Version::V1_1);
            p.update_keys = None;
            p.next_key_hashes = hashes(&[&pq]);
        },
        &[&k1],
    )
    .await
    .expect("upgrade");
    let upgrading = serde_json::to_value(&state.log_entries()[1].log_entry).unwrap();
    assert_eq!(upgrading["parameters"]["method"], "did:webvh:1.1");
    assert!(upgrading["parameters"].get("updateKeys").is_none());

    append(&mut state, 2, base, |_| {}, &[&pq]).await.unwrap();
    let resolved = resolve(&jsonl(&state)).expect("upgraded DID resolves");
    assert_eq!(resolved.log_entries().len(), 3);
    // The SCID is the v1.0 one, unchanged.
    assert_eq!(resolved.scid(), state.scid());
}

/// Upgrading a v1.0 DID that uses pre-rotation: the upgrading entry is
/// signed by a key hashed in the v1.0 `nextKeyHashes`, which may carry
/// forward.
#[tokio::test]
async fn upgrade_from_v1_0_with_pre_rotation() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let k3 = key(KeyType::Ed25519);
    let mut state = v1_0_genesis(base, &k1, Some(&k2)).await;

    // Via the convenience API, committing to k3 for the next entries.
    state
        .upgrade_to_v1_1(Some(vec![hash(&k3)]), &[&k2 as &dyn Signer])
        .await
        .expect("upgrade signed by the pre-rotated key");
    // The convenience API stamps `now`, so this entry does too.
    let d = state.log_entries().last().unwrap().get_state().clone();
    let p = state
        .log_entries()
        .last()
        .unwrap()
        .validated_parameters
        .clone();
    state
        .create_log_entry(None, &d, &p, &k3)
        .await
        .expect("k3 signs after the upgrade");
    // k2 was used to sign the upgrade, so it is gone.
    assert_err_contains(
        state.create_log_entry(None, &d, &p, &k2).await,
        "not authorized",
    );
    resolve(&jsonl(&state)).expect("resolves");
}

/// The resolver applies the same upgrade rules to a forged upgrading entry.
#[tokio::test]
async fn resolver_refuses_unauthorized_upgrade() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let intruder = key(KeyType::Ed25519);
    let next = key(KeyType::Ed25519);
    let state = v1_0_genesis(base, &k1, None).await;
    let prev = &state.log_entries()[0].log_entry;
    let bad = forge(
        prev,
        2,
        at(base, 1),
        json!({"method": "did:webvh:1.1", "nextKeyHashes": [hash(&next).to_string()]}),
        &[(&intruder, CryptoSuite::EddsaJcs2022)],
    )
    .await;
    assert_err_contains(
        resolve(&format!("{}\n{}", jsonl(&state), line(&bad))),
        "updateKeys",
    );
}

// ---------------------------------------------------------------------------
// Witnesses and v1.0 strictness in this build
// ---------------------------------------------------------------------------

/// A v1.1 DID witnessed by an ML-DSA-44 witness (base64url did:key).
#[tokio::test]
async fn ml_dsa_witness_on_v1_1() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let next = key(KeyType::Ed25519);
    let (wdid, wkey) = generate_did_key_canonical(KeyType::MlDsa44).unwrap();
    assert!(wdid.starts_with("did:key:ukC"));

    let mut params = v1_1_params(&[&next]);
    params.witness = Some(Arc::new(Witnesses::Value {
        threshold: 1,
        witnesses: vec![Witness {
            id: Multibase::new(&wdid),
        }],
    }));
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(Some(at(base, 0)), &doc(), &params, &k1)
        .await
        .unwrap();

    let mut secrets = ahash::HashMap::default();
    secrets.insert(wdid.clone(), wkey);
    let (entries, proofs) = state.log_entries_and_witness_proofs_mut();
    didwebvh_rs::create::sign_witness_proofs(
        proofs,
        &entries[0],
        &entries[0].get_active_witnesses(),
        &secrets,
    )
    .await
    .expect("witness signs");
    let proofs = state.witness_proofs().clone();

    let entries = DIDWebVHState::parse_log_entries(&jsonl(&state)).unwrap();
    let mut resolved = DIDWebVHState::default();
    resolved.log_entries_mut().extend(entries);
    resolved.set_witness_proofs(proofs);
    resolved
        .validate()
        .expect("ML-DSA witness proof accepted under v1.1")
        .assert_complete()
        .unwrap();
}

/// A v1.1 witness list may not name a key type v1.1 does not permit, nor an
/// ML-DSA key in base58btc.
#[tokio::test]
async fn v1_1_witness_ids_are_checked() {
    let k1 = key(KeyType::Ed25519);
    let next = key(KeyType::Ed25519);
    let (_, pq) = generate_did_key(KeyType::MlDsa44).unwrap();
    let legacy_did = format!("did:key:{}", pq.get_public_keymultibase().unwrap());
    let (p256_did, _) = generate_did_key(KeyType::P256).unwrap();
    for (id, needle) in [
        (legacy_did, "could not resolve did:key"),
        (p256_did, "does not permit"),
    ] {
        let mut params = v1_1_params(&[&next]);
        params.witness = Some(Arc::new(Witnesses::Value {
            threshold: 1,
            witnesses: vec![Witness {
                id: Multibase::new(&id),
            }],
        }));
        let mut state = DIDWebVHState::default();
        assert_err_contains(
            state.create_log_entry(None, &doc(), &params, &k1).await,
            needle,
        );
    }
}

/// Spec example 8: in this build, a v1.0 entry still accepts only
/// `eddsa-jcs-2022`, for log-entry proofs and witness proofs alike.
#[cfg(not(feature = "experimental-pqc"))]
#[tokio::test]
async fn v1_0_entries_stay_eddsa_only() {
    let base = base();
    let (_, k1) = generate_did_key(KeyType::Ed25519).unwrap();
    let state = v1_0_genesis(base, &k1, None).await;
    let entry = &state.log_entries()[0];

    let (wdid, wkey) = generate_did_key_canonical(KeyType::MlDsa44).unwrap();
    let proof = DataIntegrityProof::sign(
        &json!({"versionId": entry.get_version_id()}),
        &wkey,
        SignOptions::new(),
    )
    .await
    .unwrap();
    assert!(wdid.starts_with("did:key:u"));
    let options = didwebvh_rs::witness::WitnessVerifyOptions::new();
    assert!(
        options
            .check_proof_shape_for(&proof, Version::V1_0)
            .is_err()
    );
    options
        .check_proof_shape_for(&proof, Version::V1_1)
        .expect("the same proof is fine on a v1.1 entry");
    assert!(
        entry
            .log_entry
            .validate_witness_proof(&proof, &options)
            .is_err()
    );

    // A v1.0 genesis signed with ML-DSA is refused. (Long-form id: v1.0
    // never uses the `#vm` fragment, so the writer would stop a `#vm` key
    // before the resolver is reached.)
    let pq = long_form(&key(KeyType::MlDsa44));
    let mut v1_0 = DIDWebVHState::default();
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(mk(&pq))])),
        ..Default::default()
    };
    v1_0.create_log_entry(Some(at(base, 0)), &doc(), &params, &pq)
        .await
        .unwrap();
    assert!(resolve(&jsonl(&v1_0)).is_err());
}

/// The interop table of `nextKeyHashes` values: the hash of the canonical
/// multikey string.
#[test]
fn next_key_hash_is_over_the_canonical_multikey() {
    let k = key(KeyType::MlDsa44);
    assert_eq!(
        k.get_public_multikey_hash().unwrap(),
        Secret::base58_hash_string(&mk(&k)).unwrap()
    );
    assert_ne!(
        k.get_public_multikey_hash().unwrap(),
        k.get_public_keymultibase_hash().unwrap()
    );
}

/// Fail closed: an entry with no proof, and a first entry without
/// `nextKeyHashes`, are refused.
#[tokio::test]
async fn resolver_refuses_unsigned_entries_and_missing_next_key_hashes() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let state = genesis(base, &[&k1], &[&k2]).await;

    let mut unsigned_genesis = serde_json::to_value(&state.log_entries()[0].log_entry).unwrap();
    unsigned_genesis["proof"] = json!([]);
    assert!(resolve(&unsigned_genesis.to_string()).is_err());
    unsigned_genesis.as_object_mut().unwrap().remove("proof");
    assert!(resolve(&unsigned_genesis.to_string()).is_err());

    let prev = &state.log_entries()[0].log_entry;
    let unsigned = forge(prev, 2, at(base, 1), json!({}), &[]).await;
    assert!(resolve(&format!("{}\n{}", jsonl(&state), line(&unsigned))).is_err());

    let no_next = forge_genesis(
        at(base, 0),
        &mk(&k1),
        &[],
        &[(&k1, CryptoSuite::EddsaJcs2022)],
    )
    .await;
    let mut v = serde_json::to_value(&no_next).unwrap();
    v["parameters"]
        .as_object_mut()
        .unwrap()
        .remove("nextKeyHashes");
    assert!(resolve(&v.to_string()).is_err());
}

/// A v1.0 DID whose updates were stopped with `updateKeys: []` cannot be
/// upgraded (§Upgrading, "DIDs that cannot be upgraded") — nor updated.
#[tokio::test]
async fn stopped_v1_0_did_cannot_be_upgraded() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let pq = key(KeyType::MlDsa65);
    let mut state = v1_0_genesis(base, &k1, None).await;
    append(
        &mut state,
        1,
        base,
        |p| p.update_keys = Some(Arc::new(vec![])),
        &[&k1],
    )
    .await
    .expect("stopping updates is signed by the active key");

    // Writer refuses both a v1.0 update and the upgrade.
    assert!(append(&mut state, 2, base, |_| {}, &[&k1]).await.is_err());
    assert_err_contains(
        append(
            &mut state,
            2,
            base,
            |p| {
                p.method = Some(Version::V1_1);
                p.update_keys = None;
                p.next_key_hashes = hashes(&[&pq]);
            },
            &[&k1],
        )
        .await,
        "updateKeys",
    );

    // Resolver refuses a forged upgrade.
    let prev = &state.log_entries()[1].log_entry;
    let bad = forge(
        prev,
        3,
        at(base, 2),
        json!({"method": "did:webvh:1.1", "nextKeyHashes": [hash(&pq).to_string()]}),
        &[(&k1, CryptoSuite::EddsaJcs2022)],
    )
    .await;
    assert!(resolve(&format!("{}\n{}", jsonl(&state), line(&bad))).is_err());
}

/// The v1.1 schema: `nextKeyHashes` items are unique.
#[tokio::test]
async fn duplicate_next_key_hashes_refused() {
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let mut params = v1_1_params(&[&k2]);
    params.next_key_hashes = hashes(&[&k2, &k2]);
    let mut state = DIDWebVHState::default();
    assert_err_contains(
        state.create_log_entry(None, &doc(), &params, &k1).await,
        "more than once",
    );
}

// ---------------------------------------------------------------------------
// did:key `#vm` fragment (w3c-ccg/did-key-spec#78)
// ---------------------------------------------------------------------------

/// The same key as `key`, with its verification method in the long form
/// `did:key:<mk>#<mk>` (what the did:webvh v1.1 draft writes).
fn long_form(key: &Secret) -> Secret {
    let mut k = key.clone();
    let mk = mk(&k);
    k.id = format!("did:key:{mk}#{mk}");
    k
}

/// ML-DSA keys are written as `did:key:u…#vm`; Ed25519 keeps `#<mk>`.
/// Both forms verify, and mixing them across entries is fine.
#[tokio::test]
async fn vm_fragment_written_and_both_forms_verify() {
    let base = base();
    let ed = key(KeyType::Ed25519);
    let pq = key(KeyType::MlDsa65);
    let next = key(KeyType::MlDsa44);
    let after = key(KeyType::MlDsa65);
    assert_eq!(pq.id, format!("did:key:{}#vm", mk(&pq)));
    assert_eq!(ed.id, format!("did:key:{0}#{0}", mk(&ed)));

    let mut state = genesis(base, &[&ed, &pq], &[&next]).await;
    let first = serde_json::to_value(&state.log_entries()[0].log_entry).unwrap();
    let vms: Vec<&str> = first["proof"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["verificationMethod"].as_str().unwrap())
        .collect();
    assert!(vms.iter().any(|v| v.ends_with("#vm")), "{vms:?}");

    // Entry 2 signed with the long form of an ML-DSA key.
    append(
        &mut state,
        1,
        base,
        |p| p.next_key_hashes = hashes(&[&after]),
        &[&long_form(&next)],
    )
    .await
    .expect("long form #<mk> still accepted");
    append(&mut state, 2, base, |_| {}, &[&after])
        .await
        .unwrap();
    resolve(&jsonl(&state)).expect("mixed #vm and #<mk> log resolves");
}

/// `#vm` is only for base64url keys, and no other fragment is accepted.
#[tokio::test]
async fn vm_fragment_rules() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let ed = key(KeyType::Ed25519);
    let pq = key(KeyType::MlDsa44);
    let state = genesis(base, &[&k1], &[&ed, &pq]).await;
    let prev = &state.log_entries()[0].log_entry;
    let log = jsonl(&state);

    let refused = |vm: String| {
        let mut k = pq.clone();
        k.id = vm;
        k
    };
    // Ed25519 with #vm.
    let mut ed_vm = ed.clone();
    ed_vm.id = format!("did:key:{}#vm", mk(&ed));
    // ML-DSA with some other fragment.
    let other = refused(format!("did:key:{}#key-1", mk(&pq)));
    for (signer, suite) in [
        (&ed_vm, CryptoSuite::EddsaJcs2022),
        (&other, CryptoSuite::MlDsa44Jcs2024),
    ] {
        let bad = forge(prev, 2, at(base, 1), json!({}), &[(signer, suite)]).await;
        assert!(
            resolve(&format!("{log}\n{}", line(&bad))).is_err(),
            "{} must be refused",
            &signer.id[signer.id.len() - 6..]
        );
    }
    // A base58btc (non-canonical) ML-DSA key with #vm.
    let (_, legacy) = generate_did_key(KeyType::MlDsa44).unwrap();
    let mut legacy_vm = legacy.clone();
    legacy_vm.id = format!("did:key:{}#vm", legacy.get_public_keymultibase().unwrap());
    let bad = forge(
        prev,
        2,
        at(base, 1),
        json!({}),
        &[(&legacy_vm, CryptoSuite::MlDsa44Jcs2024)],
    )
    .await;
    assert!(resolve(&format!("{log}\n{}", line(&bad))).is_err());

    // Control: the same ML-DSA key with #vm is accepted.
    let good = forge(
        prev,
        2,
        at(base, 1),
        json!({}),
        &[(&pq, CryptoSuite::MlDsa44Jcs2024)],
    )
    .await;
    resolve(&format!("{log}\n{}", line(&good))).expect("#vm accepted");
}

/// Witness proofs with `#vm` and `#<mk>` count for the same witness; two
/// ML-DSA witnesses, one in each form, meet a threshold of 2.
#[tokio::test]
async fn vm_fragment_witness_proofs_count() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let next = key(KeyType::Ed25519);
    let (w1_did, w1) = generate_did_key_canonical(KeyType::MlDsa44).unwrap();
    let (w2_did, w2) = generate_did_key_canonical(KeyType::MlDsa65).unwrap();
    assert!(w1.id.ends_with("#vm"));

    let mut params = v1_1_params(&[&next]);
    params.witness = Some(Arc::new(Witnesses::Value {
        threshold: 2,
        witnesses: vec![
            Witness {
                id: Multibase::new(&w1_did),
            },
            Witness {
                id: Multibase::new(&w2_did),
            },
        ],
    }));
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(Some(at(base, 0)), &doc(), &params, &k1)
        .await
        .unwrap();

    let mut secrets = ahash::HashMap::default();
    secrets.insert(w1_did, w1);
    secrets.insert(w2_did, long_form(&w2));
    let (entries, proofs) = state.log_entries_and_witness_proofs_mut();
    didwebvh_rs::create::sign_witness_proofs(
        proofs,
        &entries[0],
        &entries[0].get_active_witnesses(),
        &secrets,
    )
    .await
    .unwrap();
    let proofs = state.witness_proofs().clone();
    let entries = DIDWebVHState::parse_log_entries(&jsonl(&state)).unwrap();
    let mut resolved = DIDWebVHState::default();
    resolved.log_entries_mut().extend(entries);
    resolved.set_witness_proofs(proofs);
    resolved
        .validate()
        .expect("both witnesses counted")
        .assert_complete()
        .unwrap();
}

// ---------------------------------------------------------------------------
// Follow-ups: proof shape, proofValue encoding, inherited witnesses
// ---------------------------------------------------------------------------

/// Rewrites line `n` of a JSON Lines log with `f`.
fn edit_line(log: &str, n: usize, f: impl FnOnce(&mut Value)) -> String {
    let mut lines: Vec<String> = log.lines().map(str::to_string).collect();
    let mut v: Value = serde_json::from_str(&lines[n]).unwrap();
    f(&mut v);
    lines[n] = v.to_string();
    lines.join("\n")
}

/// The draft's schema allows `proof` to be one proof object rather than an
/// array. Such an entry resolves; a `proof` that is neither is refused.
#[tokio::test]
async fn single_object_proof_is_accepted() {
    let base = base();
    let (k1, k2, k3) = (
        key(KeyType::Ed25519),
        key(KeyType::Ed25519),
        key(KeyType::Ed25519),
    );
    let mut state = genesis(base, &[&k1], &[&k2]).await;
    append(
        &mut state,
        1,
        base,
        |p| p.next_key_hashes = hashes(&[&k3]),
        &[&k2],
    )
    .await
    .unwrap();
    let log = jsonl(&state);

    for n in [0, 1] {
        let single = edit_line(&log, n, |v| v["proof"] = v["proof"][0].clone());
        assert!(single.lines().nth(n).unwrap().contains("\"proof\":{"));
        resolve(&single).expect("a single proof object resolves");
    }
    let bad = edit_line(&log, 1, |v| v["proof"] = json!("z123"));
    assert_err_contains(resolve(&bad), "proof must be an object or an array");
}

/// Re-encodes a base64url (`u`) proofValue as base58btc (`z`): the same
/// signature bytes, in the encoding 0.10.1 of affinidi-data-integrity wrote.
fn to_base58_proof_value(proof: &mut Value) {
    let u = proof["proofValue"].as_str().unwrap();
    let bytes = affinidi_encoding::decode_base64url(u).unwrap();
    proof["proofValue"] = json!(affinidi_encoding::encode_base58btc(&bytes));
}

/// v1.1 requires each suite's own proofValue encoding: base64url for
/// ML-DSA. A base58btc ML-DSA proof (with a valid signature) is refused.
#[tokio::test]
async fn base58_ml_dsa_proof_value_is_refused() {
    let base = base();
    let pq = key(KeyType::MlDsa44);
    let next = key(KeyType::MlDsa44);
    let state = genesis(base, &[&pq], &[&next]).await;
    let log = jsonl(&state);
    assert!(log.contains("\"proofValue\":\"u"));
    resolve(&log).expect("base64url proofValue resolves");

    let z = edit_line(&log, 0, |v| to_base58_proof_value(&mut v["proof"][0]));
    assert_err_contains(resolve(&z), "proofValue must be multibase 'u'");
}

/// The same rule holds for an ML-DSA witness proof.
#[tokio::test]
async fn base58_ml_dsa_witness_proof_value_is_refused() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let next = key(KeyType::Ed25519);
    let (wdid, wkey) = generate_did_key_canonical(KeyType::MlDsa44).unwrap();
    let mut params = v1_1_params(&[&next]);
    params.witness = Some(Arc::new(Witnesses::Value {
        threshold: 1,
        witnesses: vec![Witness {
            id: Multibase::new(&wdid),
        }],
    }));
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(Some(at(base, 0)), &doc(), &params, &k1)
        .await
        .unwrap();
    let mut secrets = ahash::HashMap::default();
    secrets.insert(wdid, wkey);
    let (entries, proofs) = state.log_entries_and_witness_proofs_mut();
    didwebvh_rs::create::sign_witness_proofs(
        proofs,
        &entries[0],
        &entries[0].get_active_witnesses(),
        &secrets,
    )
    .await
    .unwrap();

    let mut witness_json = serde_json::to_value(state.witness_proofs()).unwrap();
    let record = witness_json
        .as_array_mut()
        .and_then(|records| records.first_mut())
        .expect("one witness record");
    to_base58_proof_value(&mut record["proof"][0]);
    let tampered = serde_json::from_value(witness_json).unwrap();

    let entries = DIDWebVHState::parse_log_entries(&jsonl(&state)).unwrap();
    let mut resolved = DIDWebVHState::default();
    resolved.log_entries_mut().extend(entries);
    resolved.set_witness_proofs(tampered);
    let result = resolved.validate().and_then(|v| v.assert_complete());
    assert_err_contains(result, "proofValue must be multibase 'u'");
}

/// The witnesses active before an entry witness it, so a v1.0 DID upgrades
/// only with witnesses v1.1 permits: one whose witness is a P-256 key is
/// refused, whether the upgrade restates the witnesses or not, and upgrades
/// after a v1.0 entry replaces the witness.
#[tokio::test]
async fn upgrade_checks_inherited_v1_0_witnesses() {
    let base = base();
    let k1 = key(KeyType::Ed25519);
    let k2 = key(KeyType::Ed25519);
    let k3 = key(KeyType::Ed25519);
    let k4 = key(KeyType::Ed25519);
    let (p256_did, _) = generate_did_key(KeyType::P256).unwrap();
    let (ed_did, _) = generate_did_key_canonical(KeyType::Ed25519).unwrap();
    let one = |id: &str| {
        Some(Arc::new(Witnesses::Value {
            threshold: 1,
            witnesses: vec![Witness {
                id: Multibase::new(id),
            }],
        }))
    };
    let mut state = DIDWebVHState::default();
    let params = Parameters {
        update_keys: Some(Arc::new(vec![Multibase::new(mk(&k1))])),
        next_key_hashes: Some(Arc::new(vec![hash(&k2)])),
        witness: one(&p256_did),
        ..Default::default()
    };
    state
        .create_log_entry(Some(at(base, 0)), &doc(), &params, &k1)
        .await
        .expect("v1.0 genesis with a P-256 witness");

    for restate in [false, true] {
        assert_err_contains(
            append(
                &mut state,
                1,
                base,
                |p| {
                    p.method = Some(Version::V1_1);
                    p.update_keys = None;
                    p.next_key_hashes = hashes(&[&k3]);
                    if restate {
                        p.witness = one(&ed_did);
                    }
                },
                &[&k2],
            )
            .await,
            "replace them in a did:webvh:1.0 entry before upgrading",
        );
    }

    // v1.0 entry 2 replaces the witness; entry 3 upgrades.
    append(
        &mut state,
        1,
        base,
        |p| {
            p.update_keys = Some(Arc::new(vec![Multibase::new(mk(&k2))]));
            p.next_key_hashes = hashes(&[&k3]);
            p.witness = one(&ed_did);
        },
        &[&k2],
    )
    .await
    .expect("v1.0 entry replaces the P-256 witness");
    append(
        &mut state,
        2,
        base,
        |p| {
            p.method = Some(Version::V1_1);
            p.update_keys = None;
            p.next_key_hashes = hashes(&[&k4]);
        },
        &[&k3],
    )
    .await
    .expect("the upgrade succeeds with a v1.1 witness");
}

/// Resolves `state`'s log with `resolve_log_owned` and returns its metadata.
async fn resolved_metadata(state: &DIDWebVHState) -> didwebvh_rs::log_entry::MetaData {
    let did = state.log_entries()[0].get_did_document().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, meta) = DIDWebVHState::default()
        .resolve_log_owned(&did, &jsonl(state), None)
        .await
        .expect("resolves");
    meta
}

/// Resolution metadata says when a DID can no longer be updated, and leaves
/// `updatable` out while it can (§Deactivate: "the DID Resolution Metadata
/// indicates that the DID can no longer be updated").
#[tokio::test]
async fn metadata_reports_a_stopped_did() {
    let base = base();
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));

    // v1.1: nextKeyHashes [] stops updates.
    let mut state = genesis(base, &[&k1], &[&k2]).await;
    let meta = resolved_metadata(&state).await;
    assert!(meta.updatable);
    assert!(
        serde_json::to_value(&meta)
            .unwrap()
            .get("updatable")
            .is_none()
    );
    append(
        &mut state,
        1,
        base,
        |p| p.next_key_hashes = Some(Arc::new(vec![])),
        &[&k2],
    )
    .await
    .unwrap();
    let meta = resolved_metadata(&state).await;
    assert!(!meta.updatable);
    assert!(!meta.deactivated);
    assert_eq!(
        serde_json::to_value(&meta).unwrap()["updatable"],
        json!(false)
    );

    // v1.0: updateKeys [] without pre-rotation stops updates.
    let mut state = v1_0_genesis(base, &k1, None).await;
    assert!(resolved_metadata(&state).await.updatable);
    append(
        &mut state,
        1,
        base,
        |p| p.update_keys = Some(Arc::new(vec![])),
        &[&k1],
    )
    .await
    .unwrap();
    assert!(!resolved_metadata(&state).await.updatable);
}
