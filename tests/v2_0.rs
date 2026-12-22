//! did:webvh v2.0 (draft: v2.0-alpha plus decentralized-identity/didwebvh PRs
//! #316, #318, #319, #320, #321 and #329) — end-to-end tests for the
//! `experimental-v2_0` feature.

#![cfg(feature = "experimental-v2_0")]

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use affinidi_data_integrity::{DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite};
use didwebvh_rs::{
    DIDWebVHError, DIDWebVHState, Multibase, Version,
    log_entry::{LogEntry, LogEntryMethods, MetaData},
    parameters::Parameters,
    prelude::{KeyType, Secret},
    update::{UpdateDIDConfig, update_did},
    witness::{Witness, Witnesses},
};
use serde_json::{Value, json};

use key_rules::{
    append, assert_err_contains, at, base, doc, edit_line, forge, genesis, hash, hashes, jsonl,
    key, line, params_committing, resolve, resolve_witnessed, signers, v1_0_genesis,
};

mod key_rules;

/// The version the shared [`key_rules`] tests use.
const VERSION: Version = Version::V2_0;

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;

fn ago(secs: u64) -> SystemTime {
    base() + Duration::from_secs(HOUR) - Duration::from_secs(secs)
}

fn did_of(state: &DIDWebVHState) -> String {
    let id = &state.log_entries().last().unwrap().get_state()["id"];
    id.as_str().unwrap().to_string()
}

/// Resolves `log` for `did` (which may have a query).
async fn query(did: &str, log: &str) -> Result<(LogEntry, MetaData), DIDWebVHError> {
    DIDWebVHState::default()
        .resolve_log_owned(did, log, None)
        .await
}

/// Creates a first entry with `did` as the document's id.
async fn create_did(did: &str, version: Version) -> Result<DIDWebVHState, DIDWebVHError> {
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let mut params = params_committing(&[&k2]);
    params.method = Some(version);
    if version == Version::V1_0 {
        let multikey = k1.get_public_multikey().unwrap();
        params.update_keys = Some(Arc::new(vec![didwebvh_rs::Multibase::new(multikey)]));
    }
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(Some(base()), &json!({ "id": did }), &params, &k1)
        .await?;
    Ok(state)
}

// ---------------------------------------------------------------------------
// Implicit services
// ---------------------------------------------------------------------------

/// v2.0 adds no `#files` / `#whois` services, for did:webvh or did:web; a
/// v1.0 entry of the same DID still gets them.
#[tokio::test]
async fn no_implicit_services() {
    let base = base();
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let mut state = v1_0_genesis(base, &k1, None).await;
    append(
        &mut state,
        1,
        base,
        |p| {
            p.method = Some(VERSION);
            p.update_keys = None;
            p.next_key_hashes = hashes(&[&k2]);
        },
        &[&k1],
    )
    .await
    .unwrap();
    let (log, did) = (jsonl(&state), did_of(&state));

    let (entry, _) = query(&did, &log).await.unwrap();
    assert_eq!(&entry.get_did_document().unwrap(), entry.get_state());
    assert!(state.to_web_did().unwrap().get("service").is_none());

    let (entry, _) = query(&format!("{did}?versionNumber=1"), &log)
        .await
        .unwrap();
    let document = entry.get_did_document().unwrap();
    assert_eq!(document["service"].as_array().unwrap().len(), 2);
}

// ---------------------------------------------------------------------------
// The DID syntax
// ---------------------------------------------------------------------------

#[tokio::test]
async fn state_id_must_follow_the_v2_syntax() {
    let cafe = "did:webvh:{SCID}:café.example";
    create_did(cafe, Version::V1_0)
        .await
        .expect("v1.0 allows a U-label");
    for bad in [
        cafe,
        "did:webvh:{SCID}:localhost%3A8000",
        "did:webvh:{SCID}:example.com:a%2Fb",
        "did:webvh:{SCID}:203.0.113.010",
    ] {
        let err = create_did(bad, VERSION).await.expect_err(bad);
        assert!(
            matches!(err, DIDWebVHError::InvalidMethodIdentifier(_)),
            "{bad}: {err}"
        );
    }
    for good in [
        "did:webvh:{SCID}:xn--caf-dma.example",
        "did:webvh:{SCID}:example.com%3A8443:dids:caf%C3%A9",
    ] {
        let state = create_did(good, VERSION).await.expect(good);
        query(&did_of(&state), &jsonl(&state)).await.expect(good);
    }
}

/// "Identical character for character after the hexadecimal digits of every
/// percent-encoded octet have been converted to uppercase."
#[tokio::test]
async fn did_comparison_is_exact() {
    let state = create_did(
        "did:webvh:{SCID}:Example.com%3A8443:dids:caf%C3%A9",
        VERSION,
    )
    .await
    .unwrap();
    let (did, log) = (did_of(&state), jsonl(&state));
    query(&did, &log).await.expect("the same DID");
    query(&did.replace("%3A", "%3a").replace("%C3%A9", "%c3%a9"), &log)
        .await
        .expect("percent-encoding case does not matter");
    for other in [
        did.replace("Example", "example"),
        did.replace("dids", "Dids"),
        did.replace("8443", "08443"),
        did.replace("caf", "%63af"),
    ] {
        assert_err_contains(query(&other, &log).await, "does not match");
    }
}

/// An IP address needs v2.0: an entry of an earlier version may not have one.
#[tokio::test]
async fn ip_address_dids() {
    for did in [
        "did:webvh:{SCID}:203.0.113.10",
        "did:webvh:{SCID}:%5B2001%3Adb8%3A%3A1%5D%3A3000:dids:issuer",
    ] {
        let state = create_did(did, VERSION).await.unwrap();
        query(&did_of(&state), &jsonl(&state)).await.expect(did);
        // did:web has no IP address DIDs.
        assert_err_contains(state.to_web_did(), "does not permit IP addresses");
        assert_err_contains(create_did(did, Version::V1_0).await, "needs did:webvh:2.0");
    }

    // The resolver refuses a v1.0 log that has one, too.
    let k = key(KeyType::Ed25519);
    let state = v1_0_genesis(base(), &k, None).await;
    let log = edit_line(&jsonl(&state), 0, |v| {
        let id = v["state"]["id"].as_str().unwrap();
        v["state"]["id"] = json!(id.replace("example.com", "203.0.113.10"));
    });
    assert_err_contains(resolve(&log), "needs did:webvh:2.0");
}

/// An international domain name moves to its A-label on the upgrade to v2.0.
#[tokio::test]
async fn u_label_did_is_renamed_on_upgrade() {
    let base = base();
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let mut state = DIDWebVHState::default();
    let params = Parameters {
        update_keys: Some(Arc::new(vec![didwebvh_rs::Multibase::new(
            k1.get_public_multikey().unwrap(),
        )])),
        portable: Some(true),
        ..Default::default()
    };
    let d = json!({"id": "did:webvh:{SCID}:café.example"});
    state
        .create_log_entry(Some(at(base, 0)), &d, &params, &k1)
        .await
        .unwrap();
    let old = did_of(&state);
    let new = old.replace("café", "xn--caf-dma");

    let mut p = state.log_entries()[0].validated_parameters.clone();
    p.method = Some(VERSION);
    p.update_keys = None;
    p.next_key_hashes = hashes(&[&k2]);
    let same = json!({ "id": old });
    let moved = json!({"id": new, "alsoKnownAs": [old]});
    assert_err_contains(
        state
            .create_log_entry(Some(at(base, 1)), &same, &p, &k1)
            .await,
        "xn--",
    );
    state
        .create_log_entry(Some(at(base, 1)), &moved, &p, &k1)
        .await
        .unwrap();
    let log = jsonl(&state);
    query(&new, &log).await.expect("the new name");
    query(&old, &log).await.expect("the old name");
}

// ---------------------------------------------------------------------------
// Optional state
// ---------------------------------------------------------------------------

/// An entry that does not change the document is published without `state`;
/// the document stays active and the metadata is the entry's own.
#[tokio::test]
async fn unchanged_document_is_left_out() {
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
    let mut changed = state.log_entries()[1].get_state().clone();
    assert_eq!(changed["id"], state.log_entries()[0].get_state()["id"]);
    changed["alsoKnownAs"] = json!(["https://example.com/"]);
    let p = state.log_entries()[1].validated_parameters.clone();
    state
        .create_log_entry(Some(at(base, 2)), &changed, &p, &k3)
        .await
        .unwrap();
    // Deactivation leaves the document alone, too.
    append(&mut state, 3, base, |p| p.deactivated = Some(true), &[&k3])
        .await
        .unwrap();

    let log = jsonl(&state);
    let published: Vec<bool> = log
        .lines()
        .map(|l| {
            serde_json::from_str::<Value>(l)
                .unwrap()
                .get("state")
                .is_some()
        })
        .collect();
    assert_eq!(published, [true, false, true, false]);

    let did = did_of(&state);
    let (second, meta) = query(&format!("{did}?versionNumber=2"), &log)
        .await
        .unwrap();
    assert_eq!(second.published_state(), None);
    assert_eq!(
        second.get_did_document().unwrap(),
        *state.log_entries()[0].get_state()
    );
    assert_eq!(meta.version_id, state.log_entries()[1].get_version_id());
    let (last, meta) = query(&did, &log).await.unwrap();
    assert!(meta.deactivated);
    assert_eq!(last.get_did_document().unwrap(), changed);
}

/// The first entry, and the first one under v2.0, need a `state`; one that is
/// present must be a DID document.
#[tokio::test]
async fn state_rules() {
    let base = base();
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let mut state = genesis(base, &[&k1], &[&k2]).await;
    append(&mut state, 1, base, |_| {}, &[&k2]).await.unwrap();
    let log = jsonl(&state);
    for bad in [json!({}), json!(null), json!("x"), json!({"id": 1})] {
        let log = edit_line(&log, 1, |v| v["state"] = bad.clone());
        assert_err_contains(resolve(&log), "state must be a JSON object");
    }
    let first = edit_line(&log, 0, |v| {
        v.as_object_mut().unwrap().remove("state");
    });
    assert_err_contains(resolve(&first), "must have a state");

    // Upgrading.
    let state = v1_0_genesis(base, &k1, None).await;
    let mut upgrade = json!({
        "versionId": state.log_entries()[0].get_version_id(),
        "versionTime": affinidi_time::format_rfc3339(at(base, 1)).unwrap(),
        "parameters": {"method": "did:webvh:2.0", "nextKeyHashes": [hash(&k2).to_string()]},
    });
    let mut entry = LogEntry::deserialize_string(&upgrade.to_string(), None).unwrap();
    upgrade["versionId"] = json!(format!("2-{}", entry.generate_log_entry_hash().unwrap()));
    entry.set_version_id(upgrade["versionId"].as_str().unwrap());
    let proof = DataIntegrityProof::sign(&entry, &k1, SignOptions::new())
        .await
        .unwrap();
    entry.add_proof(proof);
    assert_err_contains(
        resolve(&format!("{}\n{}", jsonl(&state), line(&entry))),
        "must have a state",
    );
}

/// A move is still noticed after an entry without `state`.
#[tokio::test]
async fn portability_applies_across_an_entry_without_state() {
    let base = base();
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let mut state = genesis(base, &[&k1], &[&k2]).await;
    append(&mut state, 1, base, |_| {}, &[&k2]).await.unwrap();
    assert!(state.log_entries()[1].log_entry.published_state().is_none());

    let prev = &state.log_entries()[1].log_entry;
    let signer = [(&k2, CryptoSuite::EddsaJcs2022)];
    let entry = forge(prev, 3, at(base, 2), json!({}), &signer).await;
    let mut moved: Value = serde_json::from_str(&line(&entry)).unwrap();
    let id = did_of(&state).replace("example.com", "example.org");
    moved["state"]["id"] = json!(id);
    moved["versionId"] = json!(prev.get_version_id());
    moved.as_object_mut().unwrap().remove("proof");
    let mut moved = LogEntry::deserialize_string(&moved.to_string(), Some(VERSION)).unwrap();
    let entry_hash = moved.generate_log_entry_hash().unwrap();
    moved.set_version_id(&format!("3-{entry_hash}"));
    key_rules::sign_all(&mut moved, &signer).await;
    assert_err_contains(
        resolve(&format!("{}\n{}", jsonl(&state), line(&moved))),
        "portable is not enabled",
    );
}

// ---------------------------------------------------------------------------
// Heartbeat
// ---------------------------------------------------------------------------

fn with_heartbeat(next: &[&Secret], heartbeat: &str) -> Parameters {
    Parameters {
        heartbeat: Some(Arc::new(heartbeat.to_string())),
        ..params_committing(next)
    }
}

async fn heartbeat_did(
    created: SystemTime,
    heartbeat: &str,
    k1: &Secret,
    next: &Secret,
) -> DIDWebVHState {
    let mut state = DIDWebVHState::default();
    let params = with_heartbeat(&[next], heartbeat);
    state
        .create_log_entry(Some(created), &doc(), &params, k1)
        .await
        .unwrap();
    state
}

/// Kept alive: the metadata shows the heartbeat, and the cached result does
/// not outlive the deadline.
#[tokio::test]
async fn heartbeat_in_time() {
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let created = ago(100 * MINUTE);
    let mut state = heartbeat_did(created, "PT1H", &k1, &k2).await;
    let second = ago(41 * MINUTE);
    append(&mut state, 0, second, |_| {}, &[&k2]).await.unwrap();
    let log = jsonl(&state);
    // Only the entry that sets it carries it.
    assert_eq!(log.matches("heartbeat").count(), 1);

    let mut resolved = DIDWebVHState::default();
    let (entry, meta) = resolved
        .resolve_log(&did_of(&state), &log, None)
        .await
        .unwrap();
    assert!(!entry.is_withheld());
    assert!(!meta.deactivated);
    assert_eq!(meta.heartbeat.as_deref(), Some("PT1H"));
    assert_eq!(resolved.expires(), second + Duration::from_secs(HOUR));
}

/// Nothing published by the deadline: no current document, but not an error,
/// and earlier versions still resolve.
#[tokio::test]
async fn missed_heartbeat_deactivates() {
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let created = ago(3 * HOUR);
    let mut state = heartbeat_did(created, "PT1H", &k1, &k2).await;
    let (log, did) = (jsonl(&state), did_of(&state));

    let mut resolved = DIDWebVHState::default();
    let (entry, meta) = resolved.resolve_log(&did, &log, None).await.unwrap();
    assert!(entry.is_withheld());
    assert_eq!(entry.get_state(), &Value::Null);
    assert!(matches!(
        entry.get_did_document(),
        Err(DIDWebVHError::DeactivatedError(_))
    ));
    assert!(!line(entry).contains("example.com"));
    assert!(meta.deactivated && !meta.updatable);
    assert!(resolved.heartbeat_missed() && resolved.deactivated());
    assert!(resolved.to_web_did().is_err());

    let time = |t| affinidi_time::format_rfc3339_secs(t).unwrap();
    let deadline = created + Duration::from_secs(HOUR);
    let just_before = deadline - Duration::from_secs(1);
    let id = state.log_entries()[0].get_version_id();
    for (q, withheld) in [
        (format!("versionId={id}"), false),
        ("versionNumber=1".to_string(), false),
        (format!("versionTime={}", time(just_before)), false),
        (format!("versionTime={}", time(deadline)), true),
    ] {
        let (entry, meta) = query(&format!("{did}?{q}"), &log).await.unwrap();
        assert_eq!(entry.is_withheld(), withheld, "{q}");
        assert!(meta.deactivated, "{q}");
    }
    assert!(
        query(&format!("{did}?versionNumber=2"), &log)
            .await
            .is_err()
    );

    // It cannot be revived.
    assert_err_contains(
        append(&mut state, 0, ago(MINUTE), |_| {}, &[&k2]).await,
        "heartbeat was missed",
    );
}

/// An entry stamped at or after the deadline is not processed, whatever is in
/// it, and neither is anything after it.
#[tokio::test]
async fn late_entries_are_dropped() {
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let created = ago(3 * HOUR);
    let state = heartbeat_did(created, "PT2H", &k1, &k2).await;
    let deadline = created + Duration::from_secs(2 * HOUR);
    let did = did_of(&state);
    let prev = &state.log_entries()[0].log_entry;
    let signer = [(&k2, CryptoSuite::EddsaJcs2022)];

    let late = forge(prev, 2, deadline, json!({}), &signer).await;
    let log = format!("{}\n{}", jsonl(&state), line(&late));
    let mut resolved = DIDWebVHState::default();
    let (entry, meta) = resolved.resolve_log(&did, &log, None).await.unwrap();
    assert!(entry.is_withheld());
    assert_eq!(meta.version_number, 1);
    assert_eq!(meta.updated, prev.get_version_time_string());
    assert_eq!(resolved.log_entries().len(), 1);
    // The answer is the same when the kept state is validated again.
    let report = resolved.validate().unwrap();
    assert!(report.heartbeat_missed);
    report.assert_complete().unwrap();

    for q in [
        "versionNumber=2".to_string(),
        format!("versionId={}", late.get_version_id()),
    ] {
        let (entry, meta) = query(&format!("{did}?{q}"), &log).await.unwrap();
        assert!(entry.is_withheld() && meta.deactivated, "{q}");
    }
    // Not even a valid signature is needed: the entry is never looked at.
    let unsigned = forge(prev, 2, deadline, json!({}), &[]).await;
    let log = format!("{}\n{}", jsonl(&state), line(&unsigned));
    assert!(query(&did, &log).await.unwrap().0.is_withheld());

    // One second earlier is in time.
    let on_time = deadline - Duration::from_secs(1);
    let entry = forge(prev, 2, on_time, json!({}), &signer).await;
    let log = format!("{}\n{}", jsonl(&state), line(&entry));
    let (entry, meta) = query(&did, &log).await.unwrap();
    assert!(!entry.is_withheld() && !meta.deactivated);
}

/// The resolver's clock may be up to 5 minutes ahead.
#[tokio::test]
async fn heartbeat_tolerance() {
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    for (minutes, missed) in [(63, false), (67, true)] {
        let state = heartbeat_did(ago(minutes * MINUTE), "PT1H", &k1, &k2).await;
        let (entry, _) = query(&did_of(&state), &jsonl(&state)).await.unwrap();
        assert_eq!(entry.is_withheld(), missed, "{minutes} minutes");
    }
}

#[tokio::test]
async fn heartbeat_cannot_change() {
    let base = base();
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let mut state = genesis(base, &[&k1], &[&k2]).await;
    // Any entry may set it.
    let set = |p: &mut Parameters| p.heartbeat = Some(Arc::new("P1D".to_string()));
    append(&mut state, 1, base, set, &[&k2]).await.unwrap();
    let prev = &state.log_entries()[1].log_entry;
    let signer = [(&k2, CryptoSuite::EddsaJcs2022)];
    for (heartbeat, ok) in [("P1D", true), ("P2D", false), ("PT24H", false)] {
        let params = json!({ "heartbeat": heartbeat });
        let entry = forge(prev, 3, at(base, 2), params, &signer).await;
        let result = resolve(&format!("{}\n{}", jsonl(&state), line(&entry)));
        if ok {
            result.expect("the same value may be repeated");
        } else {
            assert_err_contains(result, "cannot be changed");
        }
    }
    let change = |p: &mut Parameters| p.heartbeat = Some(Arc::new("P2D".to_string()));
    assert_err_contains(
        append(&mut state, 2, base, change, &[&k2]).await,
        "cannot be changed",
    );

    for bad in ["", "30D", "P0D", "P1Y3D"] {
        let result = DIDWebVHState::default()
            .create_log_entry(None, &doc(), &with_heartbeat(&[&k2], bad), &k1)
            .await
            .map(|_| ());
        assert_err_contains(result, "duration");
    }
}

/// `heartbeat` is not a parameter of earlier versions.
#[tokio::test]
async fn heartbeat_needs_v2_0() {
    let k1 = key(KeyType::Ed25519);
    let mut state = v1_0_genesis(base(), &k1, None).await;
    let set = |p: &mut Parameters| p.heartbeat = Some(Arc::new("P1D".to_string()));
    assert_err_contains(
        append(&mut state, 1, base(), set, &[&k1]).await,
        "needs did:webvh:2.0",
    );
}

/// A deactivated DID needs no more entries.
#[tokio::test]
async fn heartbeat_has_no_effect_after_deactivation() {
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let created = ago(3 * HOUR);
    let mut state = heartbeat_did(created, "PT1H", &k1, &k2).await;
    let set = |p: &mut Parameters| p.deactivated = Some(true);
    append(&mut state, 1, created, set, &[&k2]).await.unwrap();
    let (entry, meta) = query(&did_of(&state), &jsonl(&state)).await.unwrap();
    assert!(meta.deactivated);
    assert!(!entry.is_withheld());
    entry.get_did_document().expect("the last document");
}

// ---------------------------------------------------------------------------
// Witness proof limit
// ---------------------------------------------------------------------------

/// No entry of a v2.0 DID may have more proofs than witnesses governing it,
/// counting duplicates and proofs that would not verify.
#[tokio::test]
async fn witness_proof_limit() {
    let base = base();
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let (w1, w2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let mut params = params_committing(&[&k2]);
    params.witness = Some(Arc::new(Witnesses::Value {
        threshold: 1,
        witnesses: vec![
            Witness::new(hash(&w1).to_string()),
            Witness::new(hash(&w2).to_string()),
        ],
    }));
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry_with_signers(Some(at(base, 0)), &doc(), &params, &signers(&[&k1]))
        .await
        .unwrap();
    // Entry 2 removes the witnesses, and is still governed by them; entry 3
    // has none.
    let clear = |p: &mut Parameters| p.witness = Some(Arc::new(Witnesses::Empty {}));
    append(&mut state, 1, base, clear, &[&k2]).await.unwrap();
    append(&mut state, 2, base, |_| {}, &[&k2]).await.unwrap();
    let log = jsonl(&state);
    let ids: Vec<&str> = state
        .log_entries()
        .iter()
        .map(|e| e.get_version_id())
        .collect();
    let sign = async |id: &str, w: &Secret| {
        let data = json!({"versionId": id});
        let proof = DataIntegrityProof::sign(&data, w, SignOptions::new()).await;
        serde_json::to_value(proof.unwrap()).unwrap()
    };
    let (a, b) = (sign(ids[1], &w1).await, sign(ids[1], &w2).await);
    let record = |n: usize, proofs: &[&Value]| json!({"versionId": ids[n], "proof": proofs});

    resolve_witnessed(&log, &json!([record(1, &[&a, &b])])).expect("two proofs, two witnesses");
    // Unpublished entries are ignored first.
    let unpublished = json!({"versionId": "4-QmNext", "proof": [a, a, a]});
    resolve_witnessed(&log, &json!([unpublished, record(1, &[&a])])).unwrap();

    let mut broken = b.clone();
    broken["proofValue"] = json!("z1");
    for over in [
        json!([record(1, &[&a, &b, &b])]),
        json!([record(1, &[&a, &a, &broken])]),
        // Spread over several records for the same entry.
        json!([record(1, &[&a, &b]), record(0, &[]), record(1, &[&a])]),
        // No witness governs entry 3.
        json!([record(1, &[&a, &b]), record(2, &[&a])]),
    ] {
        assert_err_contains(resolve_witnessed(&log, &over), "more proofs");
    }
}

// ---------------------------------------------------------------------------
// Upgrading
// ---------------------------------------------------------------------------

/// v1.0 to v1.1 to v2.0. v1.1 keeps `updateKeys`, which authorize the entry
/// that starts v2.0; that entry repeats the document, drops `updateKeys` and
/// must set `nextKeyHashes`. Every key v1.1 listed is a used key, and the
/// post-quantum rule carries over.
#[tokio::test]
async fn upgrade_through_v1_1() {
    let base = base();
    let (ed, pq, next, next_ed) = (
        key(KeyType::Ed25519),
        key(KeyType::MlDsa44),
        key(KeyType::MlDsa65),
        key(KeyType::Ed25519),
    );
    let mut state = v1_0_genesis(base, &ed, None).await;
    let both = Arc::new(vec![
        Multibase::new(ed.get_public_multikey().unwrap()),
        Multibase::new(pq.get_public_multikey().unwrap()),
    ]);
    let to_v1_1 = |p: &mut Parameters| {
        p.method = Some(Version::V1_1);
        p.update_keys = Some(both.clone());
    };
    append(&mut state, 1, base, to_v1_1, &[&ed]).await.unwrap();
    append(&mut state, 2, base, |_| {}, &[&pq]).await.unwrap();

    let upgrade = |next: Option<Arc<Vec<Multibase>>>| {
        move |p: &mut Parameters| {
            p.method = Some(VERSION);
            p.update_keys = None;
            p.next_key_hashes = next;
        }
    };
    assert_err_contains(
        append(&mut state, 3, base, upgrade(None), &[&pq]).await,
        "must set nextKeyHashes",
    );
    assert_err_contains(
        append(&mut state, 3, base, upgrade(hashes(&[&ed])), &[&pq]).await,
        "already been used",
    );
    assert_err_contains(
        append(&mut state, 3, base, upgrade(hashes(&[&next])), &[&next]).await,
        "not in the active updateKeys",
    );
    assert_err_contains(
        append(&mut state, 3, base, upgrade(hashes(&[&next])), &[&ed]).await,
        "post-quantum",
    );
    let committed = hashes(&[&next, &next_ed]);
    append(&mut state, 3, base, upgrade(committed), &[&pq])
        .await
        .unwrap();
    assert_err_contains(
        append(&mut state, 4, base, |_| {}, &[&next_ed]).await,
        "post-quantum",
    );
    append(&mut state, 4, base, |_| {}, &[&next]).await.unwrap();
    let log = jsonl(&state);
    let entry = |n: usize| -> Value { serde_json::from_str(log.lines().nth(n).unwrap()).unwrap() };
    assert!(entry(3)["parameters"].get("updateKeys").is_none());
    assert!(entry(3).get("state").is_some());
    assert!(entry(4).get("state").is_none());

    let resolved = resolve(&log).expect("resolves");
    let versions: Vec<Version> = resolved
        .log_entries()
        .iter()
        .map(|e| e.log_entry.get_webvh_version())
        .collect();
    assert_eq!(
        versions,
        [
            Version::V1_0,
            Version::V1_1,
            Version::V1_1,
            VERSION,
            VERSION
        ]
    );
}

/// A v1.1 DID's `did:key` witnesses stay in effect after the upgrade to v2.0,
/// though a list set in a v2.0 entry must name them by hash.
#[tokio::test]
async fn upgrade_from_v1_1_keeps_its_witnesses() {
    let base = base();
    let (pq, next, wit) = (
        key(KeyType::MlDsa44),
        key(KeyType::MlDsa44),
        key(KeyType::MlDsa44),
    );
    let did_key = format!("did:key:{}", wit.get_public_multikey().unwrap());
    let mut state = DIDWebVHState::default();
    let params = Parameters {
        method: Some(Version::V1_1),
        update_keys: Some(Arc::new(vec![Multibase::new(
            pq.get_public_multikey().unwrap(),
        )])),
        witness: Some(Arc::new(Witnesses::Value {
            threshold: 1,
            witnesses: vec![Witness::new(&did_key)],
        })),
        ..Default::default()
    };
    state
        .create_log_entry(Some(at(base, 0)), &doc(), &params, &pq)
        .await
        .unwrap();
    state
        .upgrade_to(VERSION, Some(vec![hash(&next)]), &[&pq])
        .await
        .unwrap();
    let log = jsonl(&state);
    let version_id = state.log_entries()[1].get_version_id().to_string();
    let proof =
        DataIntegrityProof::sign(&json!({"versionId": version_id}), &wit, SignOptions::new())
            .await
            .unwrap();
    let file = json!([{"versionId": version_id, "proof": [proof]}]);
    let resolved = resolve_witnessed(&log, &file).expect("resolves");
    assert_eq!(resolved.log_entries().len(), 2);
    assert_err_contains(resolve_witnessed(&log, &json!([])), "threshold");
}

/// The high-level update API: an upgrade that also sets the heartbeat, then a
/// deactivation in a single entry.
#[tokio::test]
async fn update_did_upgrades_and_deactivates() {
    let (k1, k2) = (key(KeyType::Ed25519), key(KeyType::Ed25519));
    let state = v1_0_genesis(base(), &k1, None).await;
    let config = UpdateDIDConfig::builder()
        .state(state)
        .signing_key(k1)
        .method(VERSION)
        .next_key_hashes(vec![hash(&k2)])
        .heartbeat("P1Y")
        .build()
        .unwrap();
    let result = update_did(config).await.unwrap();
    let entry = serde_json::to_value(result.log_entry()).unwrap();
    assert_eq!(entry["parameters"]["method"], "did:webvh:2.0");
    assert_eq!(entry["parameters"]["heartbeat"], "P1Y");
    assert_eq!(entry["state"]["id"], json!(result.did()));

    let config = UpdateDIDConfig::builder()
        .state(result.into_state())
        .signing_key(k2)
        .deactivate(true)
        .build()
        .unwrap();
    let result = update_did(config).await.unwrap();
    assert_eq!(result.state().log_entries().len(), 3);
    let (_, meta) = query(result.did(), &jsonl(result.state())).await.unwrap();
    assert!(meta.deactivated);
}
