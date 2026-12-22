/*!
 *   Validating LogEntries using Witness Proofs
 *
 *   # Witness proof version semantics
 *
 *   A witness proof attests that a witness observed a particular version of
 *   the DID log. The spec rule (§ "Verifying Witness Proofs During
 *   Resolution") is "current or any later" — a proof at version K covers
 *   entries ≤ K. During validation, proofs are matched against log entries
 *   with the following rules, applied per witness against the witness's
 *   highest-versioned stored proof:
 *
 *   - **Future proofs** (proof version > highest published version) are
 *     **skipped** entirely, preventing premature acceptance of proofs for
 *     unpublished entries.
 *   - **Later-but-published proofs** (proof version > current entry version,
 *     ≤ highest published) are **cryptographically verified against the
 *     proof's own versionId** before counting. They cover the current entry
 *     transitively per spec.
 *   - **Current proofs** (proof version == current entry version) are
 *     **cryptographically verified** against the current entry's data before
 *     counting.
 *   - **Older proofs** (proof version < current entry version) **do NOT
 *     count** toward this entry's threshold (spec § "current or any later").
 *     They are silently skipped at debug level — if too few witnesses have
 *     a current-or-later proof, the threshold check surfaces as
 *     "threshold not met", which is the correct semantic error rather than
 *     a misleading "signature invalid" from trying to verify a proof against
 *     the wrong payload.
 *
 *   This design means a resolver cannot be tricked by proofs referencing
 *   unpublished future entries, while still allowing witnesses to attest in
 *   batches (one proof covering multiple older entries) rather than
 *   per-entry.
 */

use crate::{
    DIDWebVHError, key_auth,
    log_entry::{PublicKey, enforce_witness_proof_shape},
    log_entry_state::LogEntryState,
    witness::{WitnessVerifyOptions, proofs::WitnessProofCollection},
};
use affinidi_data_integrity::VerifyOptions;
use serde_json::json;
use tracing::{debug, warn};

impl WitnessProofCollection {
    /// Validates if a LogEntry was correctly witnessed
    /// highest_version_number is required so we don't mistakenly use future witness proofs
    /// for unpublished LogEntries.
    ///
    /// `options` controls spec-strictness: the default [`WitnessVerifyOptions::new`]
    /// accepts only the witness cryptosuites the version of the witnessed
    /// entry permits ([`crate::Version::suite_for_key`]).
    /// Widen the allowed set via [`WitnessVerifyOptions::with_extra_allowed_suite`].
    pub fn validate_log_entry(
        &mut self,
        log_entry: &LogEntryState,
        highest_version_number: u32,
        options: &WitnessVerifyOptions,
    ) -> Result<(), DIDWebVHError> {
        // Determine witnesses for this LogEntry
        let Some(witnesses) = &log_entry.validated_parameters.active_witness else {
            // There are no active witnesses for this LogEntry
            return Ok(());
        };

        let Some(witness_nodes) = witnesses.witnesses() else {
            // There are no active witnesses for this LogEntry
            return Ok(());
        };

        // Get the version_number for this LogEntry
        let version_number = log_entry.log_entry.get_version_id_fields()?.0;

        // For each witness, check if there is a proof available
        let mut valid_proofs = 0;
        for w in witness_nodes {
            let witness_key = w.key_hash();
            let Some((proof_version_id, oldest_id, proof)) = self.witness_version.get(&witness_key)
            else {
                // No proof available for this witness, threshold will catch if too few proofs
                debug!("No Witness proofs exist for witness ({})", w.id);
                continue;
            };

            debug!(
                "oldest_id ({}) >  highest_version_number ({})",
                oldest_id, highest_version_number
            );
            if oldest_id > &highest_version_number {
                // This proof is for a future LogEntry, skip it
                debug!(
                    "LogEntry ({}): Skipping witness proof from {} (oldest: {oldest_id}, highest: {})",
                    log_entry.get_version_id(),
                    w.id,
                    highest_version_number
                );
                continue;
            }

            // The version of the entry the proof covers, whose rules apply to it.
            let version = options.version_of(
                proof_version_id,
                log_entry
                    .validated_parameters
                    .method
                    .unwrap_or_else(|| log_entry.log_entry.get_webvh_version()),
            );
            if version.is_v1_1_or_later()
                && !key_auth::did_key_multikey(&proof.verification_method)
                    .is_ok_and(|key| w.names_key(key))
            {
                debug!("Witness proof key is not the one witness ({}) names", w.id);
                continue;
            }

            debug!("oldest_id ({oldest_id}) vs. version_number ({version_number})",);
            match oldest_id.cmp(&version_number) {
                std::cmp::Ordering::Greater => {
                    // This proof is for a *later* published LogEntry. It
                    // transitively attests this earlier entry, but we cannot
                    // assume it will be verified later: if the witness was
                    // rotated out before that version, no entry will ever
                    // check it. Verify the signature here against the
                    // versionId the proof actually covers before counting
                    // it toward the threshold.
                    enforce_witness_proof_shape(proof, version, options)?;
                    if self.verified.contains(&witness_key) {
                        valid_proofs += 1;
                        continue;
                    }
                    proof
                        .verify_with_public_key(
                            &json!({ "versionId": &**proof_version_id }),
                            proof.get_public_key_bytes()?.as_slice(),
                            VerifyOptions::new(),
                        )
                        .map_err(|e| {
                            DIDWebVHError::WitnessProofError(format!(
                                "LogEntry ({}): Witness proof for later version ({}) failed verification: {}",
                                log_entry.get_version_id(),
                                proof_version_id,
                                e
                            ))
                        })?;
                    debug!(
                        "LogEntry ({}): later witness proof from {} (for {oldest_id}) verified ok",
                        log_entry.get_version_id(),
                        w.id,
                    );
                    self.verified.insert(witness_key);
                    valid_proofs += 1;
                    continue;
                }
                std::cmp::Ordering::Equal => {
                    // witness proof is for this version of the LogEntry —
                    // verify against this entry's versionId.
                    log_entry
                        .log_entry
                        .validate_witness_proof(proof, options)
                        .map_err(|e| {
                            DIDWebVHError::WitnessProofError(format!(
                                "LogEntry ({}): Witness proof validation failed: {}",
                                log_entry.get_version_id(),
                                e
                            ))
                        })?;
                    valid_proofs += 1;
                    debug!(
                        "LogEntry ({}): Witness proof ({}) verified ok",
                        log_entry.get_version_id(),
                        w.id
                    );
                }
                std::cmp::Ordering::Less => {
                    // The stored proof is for an *earlier* published entry
                    // than the one we are validating. Per didwebvh 1.0
                    // § "Verifying Witness Proofs During Resolution", a
                    // proof at version K only counts for entries ≤ K (the
                    // "current or any later" rule — equivalently, a valid
                    // proof carries the implication that all prior log
                    // entries are also approved). So this proof does NOT
                    // approve the current entry and MUST NOT be counted
                    // toward the threshold. We silently skip it; if too
                    // few witnesses have a current-or-later proof the
                    // threshold check at the bottom of this function will
                    // surface as "threshold not met", which is the correct
                    // semantic error (rather than attempting to verify the
                    // proof against the current versionId and surfacing a
                    // misleading "signature invalid" failure when the
                    // bytes simply don't match).
                    debug!(
                        "LogEntry ({}): older witness proof from {} (for {oldest_id}) does not approve current entry per spec; not counted toward threshold",
                        log_entry.get_version_id(),
                        w.id,
                    );
                    continue;
                }
            }
        }

        let Some(threshold) = witnesses.threshold() else {
            // No threshold set, so we consider this as a state error
            return Err(DIDWebVHError::ValidationError(
                "Witness threshold not defined when witnessing seems to be enabled!".to_string(),
            ));
        };

        if valid_proofs < threshold {
            // Not enough valid proofs to consider this LogEntry as witnessed
            warn!(
                "LogEntry ({}): Witness threshold ({threshold}) not met. Only ({valid_proofs} valid proofs!",
                log_entry.get_version_id(),
            );
            Err(DIDWebVHError::WitnessProofError(format!(
                "Witness proof threshold ({threshold}) was not met. Only ({valid_proofs}) proofs were validated",
            )))
        } else {
            debug!(
                "LogEntry ({}): Witness proofs fully passed",
                log_entry.get_version_id()
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use std::time::{Duration, SystemTime};
    #[allow(dead_code)]
    fn ts(t: SystemTime) -> affinidi_time::Rfc3339Timestamp {
        affinidi_time::Rfc3339Timestamp::from_system_time_secs(t).unwrap()
    }
    use std::sync::Arc;

    use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
    use serde_json::json;

    use crate::{
        Multibase,
        log_entry::{LogEntry, spec_1_0::LogEntry1_0},
        log_entry_state::{LogEntryState, LogEntryValidationStatus},
        parameters::{Parameters, spec_1_0::Parameters1_0},
        witness::proofs::WitnessProofCollection,
        witness::{Witness, WitnessVerifyOptions, Witnesses},
    };

    /// Tests that validation succeeds when `active_witness` is `None`.
    ///
    /// This represents the case where no witness configuration exists at all in the
    /// DID document parameters. The `active_witness` field is `None`, meaning
    /// witnessing was never configured for this DID. Validation should return `Ok`
    /// immediately because there is nothing to verify.
    ///
    /// This matters for DID WebVH because witnessing is optional. DIDs that do not
    /// use witnesses must still pass validation without error.
    #[test]
    fn test_no_witnesses_configured() {
        let mut proofs = WitnessProofCollection::default();

        let log_entry = LogEntryState {
            version_number: 1,
            log_entry: LogEntry::Spec1_0(LogEntry1_0 {
                proof: vec![],
                parameters: Parameters1_0::default(),
                version_id: "1-abcd".to_string(),
                version_time: ts(SystemTime::now()),
                state: json!({}),
            }),
            validated_parameters: Parameters {
                active_witness: None,
                heartbeat: None,
                key_history: crate::parameters::KeyHistory::default(),
                post_quantum_proof_seen: false,
                ..Default::default()
            },
            validation_status: LogEntryValidationStatus::Ok,
        };

        proofs
            .validate_log_entry(&log_entry, 1, &WitnessVerifyOptions::new())
            .expect("Couldn't validate witness proofs");
    }

    /// Creates a `LogEntryState` pre-configured with a given witness setup.
    ///
    /// Parses the version number from the `version_id` string (e.g. "3-hash" yields
    /// version number 3). The resulting entry has empty proofs, default parameters
    /// (aside from `active_witness`), and an `Ok` validation status. This helper
    /// exists so individual tests can focus on witness validation logic without
    /// duplicating `LogEntryState` construction boilerplate.
    fn make_witnessed_entry(version_id: &str, witnesses: Witnesses) -> LogEntryState {
        LogEntryState {
            version_number: version_id
                .split_once('-')
                .map(|(n, _)| n.parse().unwrap())
                .unwrap_or(1),
            log_entry: LogEntry::Spec1_0(LogEntry1_0 {
                proof: vec![],
                parameters: Parameters1_0::default(),
                version_id: version_id.to_string(),
                version_time: ts(SystemTime::now()),
                state: json!({}),
            }),
            validated_parameters: Parameters {
                active_witness: Some(Arc::new(witnesses)),
                heartbeat: None,
                key_history: crate::parameters::KeyHistory::default(),
                post_quantum_proof_seen: false,
                ..Default::default()
            },
            validation_status: LogEntryValidationStatus::Ok,
        }
    }

    /// Tests that validation succeeds when `active_witness` is `Some(Witnesses::Empty{})`.
    ///
    /// Unlike `test_no_witnesses_configured` where `active_witness` is `None` (witnessing
    /// was never configured), here `active_witness` is `Some` but wraps the
    /// `Witnesses::Empty{}` variant. This means a witness parameter was present in the
    /// DID log but contained no actual witness nodes. The `witnesses()` method on
    /// `Witnesses::Empty{}` returns `None`, so validation exits early with `Ok`.
    ///
    /// This distinction matters because `None` vs `Some(Empty)` represent different
    /// states in the DID document lifecycle: `None` means witnessing is entirely absent,
    /// while `Some(Empty)` means a witness block existed but was empty (e.g. witnesses
    /// were cleared in a parameter update). Both must pass validation, but through
    /// different code paths.
    #[test]
    fn test_witnesses_empty_variant_returns_ok() {
        let mut proofs = WitnessProofCollection::default();
        let entry = make_witnessed_entry("1-abcd", Witnesses::Empty {});
        // Witnesses::Empty{} → witnesses() returns None → returns Ok
        proofs
            .validate_log_entry(&entry, 1, &WitnessVerifyOptions::new())
            .expect("Empty witnesses should return Ok");
    }

    /// Tests that validation fails when witness proofs are missing for configured witnesses.
    ///
    /// Two witnesses are configured with a threshold of 1, but no proofs are added to
    /// the `WitnessProofCollection`. Because zero valid proofs is below the threshold,
    /// validation must return a threshold error.
    ///
    /// This matters for DID WebVH because it ensures that a resolver cannot accept a
    /// log entry as valid when the required witness attestations are absent.
    #[test]
    fn test_witness_proof_missing_for_witness() {
        let mut proofs = WitnessProofCollection::default();
        let witnesses = Witnesses::Value {
            threshold: 1,
            witnesses: vec![
                Witness {
                    id: Multibase::new("z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7lL8N8AC4Pp6"),
                },
                Witness {
                    id: Multibase::new("z6MkqUa1LbqZ7EpevqrFC7XHAWM8CE49AKFWVjyu543NfVAp"),
                },
            ],
        };
        let entry = make_witnessed_entry("1-abcd", witnesses);
        // No proofs added — threshold is 1, so this should fail
        let err = proofs
            .validate_log_entry(&entry, 1, &WitnessVerifyOptions::new())
            .unwrap_err();
        assert!(err.to_string().contains("threshold"));
    }

    /// Tests that witness proofs referencing a future log entry version are skipped.
    ///
    /// A proof is added for version 5 but the `highest_version_number` is 1. The
    /// validation logic detects that the proof's `oldest_id` exceeds the highest
    /// published version and skips it. With no remaining valid proofs, the threshold
    /// of 1 is not met and validation fails.
    ///
    /// This matters for DID WebVH because it prevents premature acceptance of witness
    /// proofs that attest to log entries not yet published, which could be used in a
    /// replay or pre-computation attack.
    #[test]
    fn test_witness_proof_from_future_skipped() {
        use crate::test_utils::make_test_proof;
        let mut proofs = WitnessProofCollection::default();
        let raw_key = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7lL8N8AC4Pp6";
        let witness_id = format!("did:key:{raw_key}");
        let vm = format!("{witness_id}#{raw_key}");
        let proof = make_test_proof(&vm);
        // Add proof for version 5 (future relative to highest_version_number=1)
        proofs.add_proof("5-future", &proof, false).unwrap();

        let witnesses = Witnesses::Value {
            threshold: 1,
            witnesses: vec![Witness {
                id: Multibase::new(&witness_id),
            }],
        };
        let entry = make_witnessed_entry("1-abcd", witnesses);
        // highest_version_number=1, proof is for version 5 → skipped → threshold not met
        let err = proofs
            .validate_log_entry(&entry, 1, &WitnessVerifyOptions::new())
            .unwrap_err();
        assert!(err.to_string().contains("threshold"));
    }

    /// Tests that a witness proof for a version newer than the current entry still
    /// counts as valid when it is within the published range.
    ///
    /// A proof is added for version 3. The current entry is version 1 and the
    /// `highest_version_number` is 5. Because `oldest_id` (3) is within the published
    /// range (at most 5) but is greater than the current version (1), the proof takes
    /// the "older proof" branch and is counted as valid. The threshold of 1 is met.
    ///
    /// This matters for DID WebVH because witness proofs may cover a range of versions.
    /// A proof attesting to a later (but still published) version should still satisfy
    /// the witness requirement for earlier entries, supporting efficient batched
    /// witnessing.
    #[tokio::test]
    async fn test_witness_proof_older_than_current_counts() {
        let mut proofs = WitnessProofCollection::default();
        let secret = affinidi_secrets_resolver::secrets::Secret::generate_ed25519(None, None);
        let pk = secret.get_public_keymultibase().unwrap();
        let mut witness_secret = secret.clone();
        witness_secret.id = format!("did:key:{pk}#{pk}");

        // A genuine signature over version 3 — must verify when counted toward version 1.
        let signed_proof = DataIntegrityProof::sign(
            &json!({"versionId": "3-hash"}),
            &witness_secret,
            SignOptions::new(),
        )
        .await
        .unwrap();
        proofs.add_proof("3-hash", &signed_proof, false).unwrap();

        let witnesses = Witnesses::Value {
            threshold: 1,
            witnesses: vec![Witness {
                id: Multibase::new(format!("did:key:{pk}")),
            }],
        };
        let entry = make_witnessed_entry("1-abcd", witnesses);
        // highest_version_number=5, proof is for version 3
        // oldest_id(3) <= highest(5) but oldest_id(3) > version_number(1) → verified, then counted
        proofs
            .validate_log_entry(&entry, 5, &WitnessVerifyOptions::new())
            .expect("Older proof should still count as valid");
    }

    /// Tests that a *forged* witness proof for a later-but-published version is
    /// rejected and does not count toward the threshold.
    ///
    /// This is the security regression test for the threshold bypass: previously,
    /// a proof for version N > current was counted without signature verification,
    /// on the assumption it would be checked when version N was processed. But if
    /// the witness had been rotated out before version N, the forged proof was
    /// never verified anywhere.
    #[test]
    fn test_witness_proof_later_version_forged_rejected() {
        use crate::test_utils::make_test_proof;
        let mut proofs = WitnessProofCollection::default();
        let raw_key = "z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7lL8N8AC4Pp6";
        let witness_id = format!("did:key:{raw_key}");
        let vm = format!("{witness_id}#{raw_key}");
        // Unsigned/garbage proof claiming to attest version 3.
        let proof = make_test_proof(&vm);
        proofs.add_proof("3-hash", &proof, false).unwrap();

        let witnesses = Witnesses::Value {
            threshold: 1,
            witnesses: vec![Witness {
                id: Multibase::new(&witness_id),
            }],
        };
        let entry = make_witnessed_entry("1-abcd", witnesses);
        // highest=5, proof claims version 3 (>1, ≤5): must be verified, and verification must fail.
        let err = proofs
            .validate_log_entry(&entry, 5, &WitnessVerifyOptions::new())
            .expect_err("forged later-version proof must not satisfy threshold");
        assert!(err.to_string().contains("Witness"));
    }

    /// Tests the happy path where a valid, cryptographically signed witness proof
    /// meets the configured threshold.
    ///
    /// A real Ed25519 key pair is generated, a proof is signed over the log entry
    /// data, and added to the collection. With one valid proof and a threshold of 1,
    /// validation succeeds. This is the only test that exercises the actual
    /// `validate_witness_proof` signature verification path.
    ///
    /// This matters for DID WebVH because it validates the end-to-end witness proof
    /// flow: key generation, proof signing, proof storage, lookup, cryptographic
    /// verification, and threshold checking.
    #[tokio::test]
    async fn test_witness_threshold_met() {
        let mut proofs = WitnessProofCollection::default();
        // Use a real signing key for the witness proof
        let secret = affinidi_secrets_resolver::secrets::Secret::generate_ed25519(None, None);
        let pk = secret.get_public_keymultibase().unwrap();

        // Set the secret id so the signed proof's verification_method matches
        // the lookup key format: "did:key:{pk}#{pk}"
        let mut witness_secret = secret.clone();
        witness_secret.id = format!("did:key:{pk}#{pk}");

        let signed_proof = DataIntegrityProof::sign(
            &json!({"versionId": "1-abcd"}),
            &witness_secret,
            SignOptions::new(),
        )
        .await
        .unwrap();
        proofs.add_proof("1-abcd", &signed_proof, false).unwrap();

        // The validate_log_entry lookup key is: w.id + "#" + w.id[8..]
        // With w.id = "did:key:{pk}", split_at(8) gives ("did:key:", pk)
        // So lookup = "did:key:{pk}" + "#" + pk = "did:key:{pk}#{pk}" ✓
        let witness_id = format!("did:key:{pk}");
        let witnesses = Witnesses::Value {
            threshold: 1,
            witnesses: vec![Witness {
                id: Multibase::new(witness_id),
            }],
        };
        let entry = make_witnessed_entry("1-abcd", witnesses);

        proofs
            .validate_log_entry(&entry, 1, &WitnessVerifyOptions::new())
            .expect("Threshold should be met");
    }

    /// Tests that validation fails when the number of valid proofs is below the
    /// configured threshold.
    ///
    /// Two witnesses are configured with a threshold of 2, but no proofs are provided.
    /// With zero valid proofs, the threshold check fails and a `WitnessProofError` is
    /// returned containing the word "threshold".
    ///
    /// This matters for DID WebVH because the threshold mechanism is a core security
    /// property: it ensures that a minimum number of independent witnesses must attest
    /// to a log entry before it is considered valid.
    #[test]
    fn test_witness_threshold_not_met() {
        let mut proofs = WitnessProofCollection::default();
        let witnesses = Witnesses::Value {
            threshold: 2,
            witnesses: vec![
                Witness {
                    id: Multibase::new("z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7lL8N8AC4Pp6"),
                },
                Witness {
                    id: Multibase::new("z6MkqUa1LbqZ7EpevqrFC7XHAWM8CE49AKFWVjyu543NfVAp"),
                },
            ],
        };
        let entry = make_witnessed_entry("1-abcd", witnesses);
        // No proofs → 0 valid, threshold is 2
        let err = proofs
            .validate_log_entry(&entry, 1, &WitnessVerifyOptions::new())
            .unwrap_err();
        assert!(err.to_string().contains("threshold"));
    }

    /// Tests the edge case where a threshold of zero allows validation to pass even
    /// with no proofs.
    ///
    /// A single witness is configured but the threshold is set to 0. Since
    /// `valid_proofs (0) < threshold (0)` is false, validation succeeds. This exercises
    /// the boundary condition of the threshold comparison.
    ///
    /// This matters for DID WebVH because it confirms the threshold logic handles the
    /// zero boundary correctly. While a threshold of zero is unlikely in production, the
    /// validation code must behave predictably for all values.
    #[test]
    fn test_witness_no_threshold_error() {
        // This tests the edge case where witnesses() returns Some but threshold() returns None
        // Can only happen with Witnesses::Empty {} that somehow passes the witnesses() check
        // In practice, this path is guarded, but we test the error path
        let mut proofs = WitnessProofCollection::default();
        let witnesses = Witnesses::Value {
            threshold: 0,
            witnesses: vec![Witness {
                id: Multibase::new("z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7lL8N8AC4Pp6"),
            }],
        };
        let entry = make_witnessed_entry("1-abcd", witnesses);
        // threshold is 0, so valid_proofs(0) < threshold(0) is false → passes threshold check
        // But threshold() returns Some(0), not None, so the "no threshold" path isn't hit
        // We need to test that 0 valid proofs still pass with threshold 0
        proofs
            .validate_log_entry(&entry, 1, &WitnessVerifyOptions::new())
            .expect("0 threshold with 0 proofs should pass");
    }
}
