/*!
 *  Reads a JSON Log file, all functions related to reading and verifying Log Entries are here
 */

use super::LogEntry;
use crate::{
    DIDWebVHError, Multibase, SCID_HOLDER, Version, key_auth,
    log_entry::{LogEntryMethods, resolve_proof_key},
    parameters::Parameters,
};
use affinidi_data_integrity::{DataIntegrityProof, VerifyOptions, did_vm::ResolvedKey};
use std::{
    borrow::Cow,
    fs::File,
    io::{self, BufRead},
    sync::Arc,
};

use tracing::{debug, warn};

impl LogEntry {
    /// Load all LogEntries from a file and return them as a vector
    /// Returns an error if the file cannot be read or if the entries are invalid.
    pub(crate) fn load_from_file(file_path: &str) -> Result<Vec<LogEntry>, DIDWebVHError> {
        let file = File::open(file_path)
            .map_err(|e| DIDWebVHError::LogEntryError(format!("Failed to open log file: {e}")))?;
        let buf_reader = io::BufReader::new(file);

        let mut entries = Vec::new();
        let mut version = None;
        for line in buf_reader.lines() {
            match line {
                Ok(line) => {
                    let log_entry = LogEntry::deserialize_string(&line, version)?;
                    version = Some(log_entry.get_webvh_version());
                    entries.push(log_entry);
                }
                Err(e) => {
                    return Err(DIDWebVHError::LogEntryError(format!(
                        "Failed to read line from log file: {e}",
                    )));
                }
            }
        }

        Ok(entries)
    }

    /// Returns the version number the successor of `previous_id` must carry.
    ///
    /// `previous_id` is parsed from an untrusted `versionId` string and can be
    /// any `u32`, so a bare `previous_id + 1` overflows at `u32::MAX` — a
    /// panic in debug builds, and a silent wrap to `0` in release builds that
    /// would let a chain restart its numbering. `verify_log_entry` is public
    /// and takes `previous_log_entry` from the caller, and the `arbitrary`
    /// fuzz harness builds entries directly, so this is reachable without
    /// going through normal chain resolution.
    fn expected_next_version_id(previous_id: u32) -> Result<u32, DIDWebVHError> {
        previous_id.checked_add(1).ok_or_else(|| {
            DIDWebVHError::ValidationError(format!(
                "Previous LogEntry version ID ({previous_id}) is at the maximum value; \
                 no valid successor exists",
            ))
        })
    }

    /// Verify a LogEntry against a previous entry if it exists
    /// NOTE: THIS DOES NOT VERIFY WITNESS PROOFS!
    /// NOTE: You must validate witness proofs separately
    /// Returns validated current-state Parameters and MetaData
    pub fn verify_log_entry(
        &self,
        previous_log_entry: Option<&LogEntry>,
        previous_parameters: Option<&Parameters>,
    ) -> Result<Parameters, DIDWebVHError> {
        debug!("Verifiying LogEntry: {}", self.get_version_id());

        let version = self.get_webvh_version();
        if version.is_v2_0_or_later() {
            return self.verify_log_entry_v2_0(version, previous_log_entry, previous_parameters);
        }
        crate::url::check_state_id(version, self.get_state())?;

        // Ensure we are dealing with a signed LogEntry
        let proofs = self.get_proofs();
        if proofs.is_empty() {
            return Err(DIDWebVHError::ValidationError(
                "Missing proof in the signed LogEntry!".to_string(),
            ));
        }

        // Every proof's shape, before anything else is read from the entry.
        let mut signing_keys = Vec::with_capacity(proofs.len());
        for proof in proofs {
            // Ensure proofPurpose is assertionMethod as required by the spec
            if proof.proof_purpose != "assertionMethod" {
                return Err(DIDWebVHError::ValidationError(format!(
                    "Invalid proofPurpose '{}': must be 'assertionMethod'",
                    proof.proof_purpose
                )));
            }

            // The cryptosuite must be the one the active version binds to
            // the signing key's type (`Version::suite_for_key`): v1.0 permits
            // eddsa-jcs-2022 only; v1.1 adds mldsa44-jcs-2024 and
            // mldsa65-jcs-2024, and requires rejecting mldsa87-jcs-2024 while
            // it is pending. Binding the suite to the key blocks algorithm
            // substitution: the key bytes are decoded from the did:key
            // independently of the suite, so a proof that names another suite
            // would feed them to a verifier they were not made for. RDFC
            // suites are never permitted: didwebvh mandates JCS.
            let permitted = version.permitted_suites();
            if !permitted.contains(&proof.cryptosuite) {
                return Err(DIDWebVHError::ValidationError(format!(
                    "Invalid cryptosuite {}: {version} log entry proofs must use {}",
                    proof.cryptosuite,
                    permitted
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(" or "),
                )));
            }
            let signing_key = if version.is_v1_1_or_later() {
                // v1.1 §"Key Types and Encodings" and §"Proof Verification
                // Methods": one encoding per key type, and the did:key URL
                // in the one form its key type takes. (For the Ed25519 keys
                // of v1.0, `check_signing_key_authorized` covers both.)
                let key = key_auth::ProofKey::from_proof(proof)?;
                key.require_canonical()?;
                ResolvedKey::new(key.key_type, key.public_key_bytes)
            } else {
                resolve_proof_key(proof)?
            };
            let bound_suite = version.suite_for_key(signing_key.key_type);
            if bound_suite != Some(proof.cryptosuite) {
                return Err(DIDWebVHError::ValidationError(match bound_suite {
                    Some(bound) => format!(
                        "Invalid cryptosuite {}: under {version} the signing key {} is {:?}, \
                         which a proof may sign only with {bound}",
                        proof.cryptosuite, proof.verification_method, signing_key.key_type,
                    ),
                    None => format!(
                        "Invalid cryptosuite {}: {version} permits no proof by the {:?} \
                         key {}",
                        proof.cryptosuite, signing_key.key_type, proof.verification_method,
                    ),
                }));
            }
            if version.is_v1_1_or_later() {
                key_auth::require_canonical_proof_value(proof)?;
            }
            signing_keys.push(signing_key);
        }

        // Ensure the Parameters are correctly setup
        let entry_parameters = self.get_parameters();
        let mut parameters = match entry_parameters.validate(previous_parameters) {
            Ok(params) => params,
            Err(e) => {
                return Err(DIDWebVHError::LogEntryError(format!(
                    "Failed to validate parameters: {e}",
                )));
            }
        };
        debug!("Validated parameters: {parameters:#?}");

        // The keys that may sign this entry.
        //
        // didwebvh 1.0 §"Authorized Keys for the New DID Log Entry":
        // - Pre-rotation mode (previous entry declared `nextKeyHashes`): the current
        //   entry's own `updateKeys` are pre-committed and self-authorize its proof.
        // - Plain rotation: the current entry's proof must come from the PREVIOUS
        //   entry's `updateKeys` — newly-declared keys do not activate until N+1.
        // - Genesis entry: self-authorizing against its own `updateKeys`.
        //
        // `active_update_keys` is "keys active for the next entry" (forward-looking),
        // which is exactly what we need for the plain-rotation read rule when applied
        // to the previous entry. See also the mirror logic in `DIDWebVHState::verify_log_entry_state`.
        let authorized = match (previous_log_entry, previous_parameters) {
            (Some(_), Some(previous_params)) if !previous_params.pre_rotation_active => {
                &previous_params.active_update_keys
            }
            (Some(_), Some(previous_params)) => {
                // Pre-rotation self-authorisation: trust this arm only if
                // the previous entry actually committed `nextKeyHashes` —
                // otherwise `Parameters::validate` has diverged from
                // `pre_rotation_active`, which would silently admit
                // unauthorised keys. Cheap local invariant on a hot path.
                debug_assert!(
                    previous_params.next_key_hashes.is_some(),
                    "pre_rotation_active=true implies next_key_hashes.is_some(); \
                     Parameters::validate invariant broken",
                );
                if previous_params.next_key_hashes.is_none() {
                    return Err(DIDWebVHError::ValidationError(
                        "previous entry claims pre-rotation but has no nextKeyHashes: \
                         refusing to self-authorise"
                            .to_string(),
                    ));
                }
                &parameters.active_update_keys
            }
            _ => &parameters.active_update_keys,
        };

        // Verify Signature
        let mut verify_doc = self.clone();
        verify_doc.clear_proofs();

        // An entry may carry more than one proof (a Data Integrity proof
        // set). Every proof must pass every check, and no key may sign
        // more than one of them.
        let mut signers: Vec<Vec<u8>> = Vec::with_capacity(proofs.len());
        let mut has_post_quantum_proof = false;
        for (proof, signing_key) in proofs.iter().zip(signing_keys) {
            if signers.contains(&signing_key.public_key_bytes) {
                return Err(DIDWebVHError::ValidationError(format!(
                    "The key {} signs more than one of this entry's proofs",
                    proof.verification_method
                )));
            }

            if !LogEntry::check_signing_key_authorized(authorized, &proof.verification_method) {
                warn!(
                    "Signing key {} is not authorized",
                    &proof.verification_method
                );
                return Err(DIDWebVHError::ValidationError(format!(
                    "Signing key ({}) is not authorized",
                    proof.verification_method
                )));
            }

            proof
                .verify_with_public_key(
                    &verify_doc,
                    signing_key.public_key_bytes.as_slice(),
                    VerifyOptions::new(),
                )
                .map_err(|e| {
                    DIDWebVHError::LogEntryError(format!("Signature verification failed: {e}"))
                })?;

            has_post_quantum_proof |= key_auth::is_post_quantum_suite(proof.cryptosuite);
            signers.push(signing_key.public_key_bytes);
        }

        // As a version of this LogEntry gets modified to recalculate hashes,
        // we create a clone once and reuse it for verification
        let mut working_entry = self.clone();
        working_entry.clear_proofs();

        // Verify the version ID
        working_entry.verify_version_id(previous_log_entry)?;

        // Validate the version timestamp
        self.verify_version_time(previous_log_entry)?;

        // Check DID portability: if the DID document `id` changed, `portable` must be true
        // and the previous DID must appear in `alsoKnownAs` (per spec)
        if let Some(previous) = previous_log_entry {
            self.verify_portability(previous, &parameters)?;
        }

        // Do we need to calculate the SCID for the first logEntry?
        if previous_log_entry.is_none() {
            // First LogEntry and we must validate the SCID
            working_entry.verify_scid(None)?;
        }

        // The v1.1 rule that a post-quantum proof cannot be dropped, and the
        // used keys, for a later upgrade to v2.0.
        // `check_signing_key_authorized` above has already required each
        // verificationMethod to be a did:key one.
        let signers = proofs
            .iter()
            .map(|p| {
                crate::did_key::vm_multikey(&p.verification_method).map(key_auth::canonical_or_raw)
            })
            .collect::<Result<Vec<_>, _>>()?;
        parameters.record_proof_keys(&entry_parameters, &signers, has_post_quantum_proof)?;

        debug!("LogEntry {} successfully verified", self.get_version_id());

        Ok(parameters)
    }

    /// Verifies a did:webvh v2.0 entry (draft,
    /// decentralized-identity/didwebvh PRs #316 + #319 + #320).
    ///
    /// 1. `state`: a v2.0 entry may leave it out, unless it is the first
    ///    entry or the first one under v2.0. Its `id` must be one the version
    ///    permits.
    /// 2. Each proof: a `verificationHash` is first replaced by the
    ///    verificationMethod of the revealed key it names. Then:
    ///    `assertionMethod`; the cryptosuite for its key type
    ///    ([`Version::suite_for_key`]); a did:key verificationMethod in the
    ///    one form its key type takes; a valid signature; no key signing
    ///    twice.
    /// 3. Parameters: [`Parameters::validate`] (no `updateKeys`, first entry
    ///    sets `nextKeyHashes`, no downgrade, ...).
    /// 4. Authorization: the first entry's keys are bound into the SCID (step
    ///    6); a later entry's keys hash into the active `nextKeyHashes`; the
    ///    entry upgrading a DID from an earlier version follows §Upgrading ([`Self::authorize_v2_0_keys`]).
    /// 5. Used keys and the post-quantum ratchet
    ///    ([`Parameters::record_proof_keys`]).
    /// 6. versionId / entryHash, versionTime, portability, and — for the
    ///    first entry — the SCID computed with the signing key string as the
    ///    `versionId` input.
    fn verify_log_entry_v2_0(
        &self,
        version: Version,
        previous_log_entry: Option<&LogEntry>,
        previous_parameters: Option<&Parameters>,
    ) -> Result<Parameters, DIDWebVHError> {
        version.ensure_supported()?;
        match self.published_state() {
            Some(state) => crate::url::check_state_id(version, state)?,
            None if previous_log_entry.is_some_and(|p| p.get_webvh_version() == version) => {}
            None => {
                return Err(DIDWebVHError::ValidationError(format!(
                    "the first {version} log entry must have a state"
                )));
            }
        }

        let proofs = self.get_proofs();
        if proofs.is_empty() {
            return Err(DIDWebVHError::ValidationError(
                "Missing proof in the signed LogEntry!".to_string(),
            ));
        }

        let mut verify_doc = self.clone();
        verify_doc.clear_proofs();

        let mut signing_keys: Vec<String> = Vec::with_capacity(proofs.len());
        let mut has_post_quantum_proof = false;
        for stored in proofs {
            let proof = &Self::restore_verification_method(stored, version, previous_parameters)?;
            if proof.proof_purpose != "assertionMethod" {
                return Err(DIDWebVHError::ValidationError(format!(
                    "Invalid proofPurpose '{}': must be 'assertionMethod'",
                    proof.proof_purpose
                )));
            }
            if !version.permitted_suites().contains(&proof.cryptosuite) {
                return Err(DIDWebVHError::ValidationError(format!(
                    "Invalid cryptosuite {}: {version} log entry proofs must use \
                     eddsa-jcs-2022, mldsa44-jcs-2024 or mldsa65-jcs-2024",
                    proof.cryptosuite
                )));
            }
            let key = key_auth::ProofKey::from_proof(proof)?;
            let bound_suite = version.suite_for_key(key.key_type);
            if bound_suite != Some(proof.cryptosuite) {
                return Err(DIDWebVHError::ValidationError(format!(
                    "Invalid cryptosuite {}: the signing key is {:?}, which a {version} \
                     proof may sign only with {}",
                    proof.cryptosuite,
                    key.key_type,
                    bound_suite.map_or_else(|| "no cryptosuite".to_string(), |s| s.to_string()),
                )));
            }
            key.require_canonical()?;
            key_auth::require_canonical_proof_value(proof)?;
            if signing_keys.contains(&key.multikey) {
                return Err(DIDWebVHError::ValidationError(
                    "a key must not sign more than one proof of a log entry".to_string(),
                ));
            }
            proof
                .verify_with_public_key(
                    &verify_doc,
                    key.public_key_bytes.as_slice(),
                    VerifyOptions::new(),
                )
                .map_err(|e| {
                    DIDWebVHError::LogEntryError(format!("Signature verification failed: {e}"))
                })?;
            has_post_quantum_proof |= key_auth::is_post_quantum_suite(proof.cryptosuite);
            signing_keys.push(key.multikey);
        }

        let entry_parameters = self.get_parameters();
        let mut parameters = entry_parameters
            .validate(previous_parameters)
            .map_err(|e| {
                DIDWebVHError::LogEntryError(format!("Failed to validate parameters: {e}"))
            })?;

        match (previous_log_entry, previous_parameters) {
            // First entry: authorized by the SCID binding, checked below.
            (None, _) => {}
            (Some(_), Some(previous)) => {
                Self::authorize_v2_0_keys(version, previous, &signing_keys)?;
            }
            (Some(_), None) => {
                return Err(DIDWebVHError::ValidationError(
                    "the previous entry's validated parameters are required".to_string(),
                ));
            }
        }

        parameters.record_proof_keys(&entry_parameters, &signing_keys, has_post_quantum_proof)?;

        let mut working_entry = verify_doc;
        working_entry.verify_version_id(previous_log_entry)?;
        self.verify_version_time(previous_log_entry)?;
        if let Some(previous) = previous_log_entry {
            self.verify_portability(previous, &parameters)?;
        }
        if previous_log_entry.is_none() {
            let signing_key_string = key_auth::signing_key_string(&signing_keys)?;
            working_entry.verify_scid(Some(&signing_key_string))?;
        }

        debug!("LogEntry {} successfully verified", self.get_version_id());
        Ok(parameters)
    }

    /// The proof to verify for a `stored` one: unchanged if it has a
    /// `verificationMethod`; if it has a `verificationHash`, with that
    /// replaced by the verificationMethod of the key it names.
    ///
    /// The key must be *revealed*: named by the `verificationMethod` of a
    /// proof on an earlier entry. A key only known by its hash in
    /// `nextKeyHashes` is not, and neither is one that first appears in
    /// another proof of this entry. The restored proof is then checked like
    /// any other, so `verificationHash` never authorizes a key.
    fn restore_verification_method<'a>(
        stored: &'a DataIntegrityProof,
        version: Version,
        previous: Option<&Parameters>,
    ) -> Result<Cow<'a, DataIntegrityProof>, DIDWebVHError> {
        let Some(hash) = key_auth::proof_verification_hash(stored) else {
            return Ok(Cow::Borrowed(stored));
        };
        let Some(previous) = previous else {
            return Err(DIDWebVHError::ValidationError(
                "a proof on the first log entry must have a verificationMethod, not a \
                 verificationHash"
                    .to_string(),
            ));
        };
        if !key_auth::is_key_hash(hash) {
            return Err(DIDWebVHError::ValidationError(format!(
                "verificationHash is not a base58btc SHA-256 multihash, as {version} requires"
            )));
        }
        let Some(multikey) = previous.key_history.revealed(hash) else {
            return Err(DIDWebVHError::ValidationError(format!(
                "verificationHash ({hash}) names no key from the verificationMethod of an \
                 earlier entry's proof"
            )));
        };
        let mut restored = stored.clone();
        restored.verification_method = key_auth::did_key_verification_method(multikey);
        Ok(Cow::Owned(restored))
    }

    /// Are `signing_keys` (canonical multikeys) authorized to sign a v2.0
    /// entry that follows an entry whose validated parameters are `previous`?
    ///
    /// - After a v2.0 entry: each key's hash must be in the active
    ///   `nextKeyHashes`. An empty list authorizes nothing: updates stopped.
    /// - Upgrading from v1.x with pre-rotation active: the same, against the
    ///   v1.x `nextKeyHashes`.
    /// - Upgrading from v1.x without pre-rotation: each key must be in the
    ///   active `updateKeys` — the keys that could have signed the entry
    ///   under v1.x.
    pub(crate) fn authorize_v2_0_keys(
        version: Version,
        previous: &Parameters,
        signing_keys: &[String],
    ) -> Result<(), DIDWebVHError> {
        let upgrading = !previous.method.unwrap_or_default().is_v2_0_or_later();
        if upgrading && !previous.pre_rotation_active {
            for key in signing_keys {
                if !previous
                    .active_update_keys
                    .iter()
                    .any(|k| k.as_str() == key)
                {
                    return Err(DIDWebVHError::ValidationError(format!(
                        "Signing key ({key}) is not in the active updateKeys, so it cannot \
                         sign the entry upgrading the DID to {version}"
                    )));
                }
            }
            return Ok(());
        }

        let hashes = match &previous.next_key_hashes {
            Some(hashes) if !hashes.is_empty() => hashes,
            _ => {
                return Err(DIDWebVHError::ValidationError(
                    "no key is authorized to sign this entry: the active nextKeyHashes is empty \
                     (updates to the DID have been stopped)"
                        .to_string(),
                ));
            }
        };
        for key in signing_keys {
            let hash = key_auth::key_hash(key);
            if !hashes.iter().any(|h| h.as_str() == hash) {
                warn!("Signing key {key} is not authorized");
                return Err(DIDWebVHError::ValidationError(format!(
                    "Signing key ({key}) is not authorized: its hash ({hash}) is not in the \
                     active nextKeyHashes"
                )));
            }
        }
        Ok(())
    }

    /// Ensures that the signing key exists in the currently aothorized keys
    ///
    /// Format of authorized keys will be a multikey E.g. z6Mkr46vzpmne5FJTE1TgRHrWkoc5j9Kb1suMYtxkdvgMu15
    /// Format of proof_key will be a DID (only supports DID:key)
    /// Returns true if key is authorized or false if not
    fn check_signing_key_authorized(
        authorized_keys: &Arc<Vec<Multibase>>,
        proof_key: &str,
    ) -> bool {
        if authorized_keys.is_empty() {
            warn!("No authorized keys found, skipping signing key check");
            return false;
        }

        // The proof's verificationMethod must be the did:key verification method of
        // an authorized key `{mb}`: `did:key:{mb}#{mb}`. Signature verification later
        // decodes the public key from the DID *body* (before `#`) via
        // `resolve_did_key`, so authorization is decided on the body too: checking
        // the fragment would let `did:key:<attacker>#<authorized>` pass
        // authorization here while verifying against the attacker's key — a full
        // forgery. `vm_multikey` refuses a fragment that isn't the spec's.
        let Ok(body) = crate::did_key::vm_multikey(proof_key) else {
            return false;
        };
        authorized_keys.iter().any(|k| k.as_str() == body)
    }

    /// Checks the version ID of a LogEntry against the previous LogEntry
    fn verify_version_id(&mut self, previous: Option<&LogEntry>) -> Result<(), DIDWebVHError> {
        let (current_id, current_hash) = self.get_version_id_fields()?;

        // Check if the version number is incremented correctly
        if let Some(previous) = previous {
            let (id, _) = previous.get_version_id_fields()?;

            let expected_id = LogEntry::expected_next_version_id(id)?;

            if current_id != expected_id {
                return Err(DIDWebVHError::ValidationError(format!(
                    "Current LogEntry version ID ({current_id}) must be one greater than previous version ID ({id})",
                )));
            }
            // Set the versionId to the previous versionId to calculate the hash
            self.set_version_id(previous.get_version_id());
        } else if current_id != 1 {
            return Err(DIDWebVHError::ValidationError(format!(
                "First LogEntry must have version ID 1, got {current_id}",
            )));
        } else {
            let scid = self
                .get_scid()
                .ok_or_else(|| {
                    DIDWebVHError::ValidationError(
                        "First LogEntry must have a valid SCID".to_string(),
                    )
                })?
                .to_string();
            self.set_version_id(&scid);
        };

        // Validate the entryHash
        let entry_hash = self.generate_log_entry_hash()?;
        if entry_hash != current_hash {
            return Err(DIDWebVHError::ValidationError(format!(
                "Current LogEntry version ID ({current_id}) hash ({current_hash}) does not match calculated hash ({entry_hash})",
            )));
        }

        Ok(())
    }

    /// Verifies that DID portability rules are respected.
    /// If the DID document `id` has changed from the previous entry, the `portable` parameter
    /// must be `true`, and the previous DID must appear in the `alsoKnownAs` array.
    fn verify_portability(
        &self,
        previous: &LogEntry,
        parameters: &Parameters,
    ) -> Result<(), DIDWebVHError> {
        // An entry without a `state` changes nothing about the document.
        let Some(state) = self.published_state() else {
            return Ok(());
        };
        let current_id = state.get("id").and_then(|v| v.as_str());
        let previous_id = previous.get_state().get("id").and_then(|v| v.as_str());
        if previous_id.is_none() && previous.published_state().is_none() {
            // Without the active document a move could not be detected.
            return Err(DIDWebVHError::ValidationError(
                "the previous entry has no state of its own; call LogEntry::inherit_state on it \
                 first"
                    .to_string(),
            ));
        }

        // Portability lets the host/path change; the SCID never does. Without
        // this, a portable DID could set entry N's state.id to
        // `did:webvh:<anything>:new-host` (with the old DID in alsoKnownAs)
        // and resolve_state would then accept a request for that arbitrary
        // SCID — the same self-certifying bypass verify_scid() closes for the
        // genesis entry, reopened at N>1. parameters.scid is carried forward
        // unchanged from genesis, so it is the authoritative anchor.
        if let Some(current) = current_id {
            let scid = parameters.scid.as_deref().map(String::as_str);
            let doc_scid = current
                .strip_prefix("did:webvh:")
                .and_then(|rest| rest.split_once(':'))
                .map(|(s, _)| s);
            if doc_scid.is_none() || doc_scid != scid {
                return Err(DIDWebVHError::ValidationError(format!(
                    "DID document id SCID ({doc_scid:?}) does not match parameters.scid ({scid:?})",
                )));
            }
        }

        if let (Some(current), Some(previous_did)) = (current_id, previous_id)
            && current != previous_did
        {
            // DID identifier changed — this is a move/rename
            if parameters.portable != Some(true) {
                return Err(DIDWebVHError::ValidationError(
                    "DID document id has changed but portable is not enabled".to_string(),
                ));
            }

            // Per spec: the previous DID string MUST appear in alsoKnownAs
            let has_previous_in_also_known_as = state
                .get("alsoKnownAs")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|v| v.as_str().is_some_and(|s| s == previous_did))
                });

            if !has_previous_in_also_known_as {
                return Err(DIDWebVHError::ValidationError(format!(
                    "DID has been moved but previous DID ({previous_did}) is not in alsoKnownAs",
                )));
            }
        }

        Ok(())
    }

    /// Verifies everything is ok with the versionTime LogEntry field
    fn verify_version_time(&self, previous: Option<&LogEntry>) -> Result<(), DIDWebVHError> {
        if self.get_version_time() > affinidi_time::now() {
            return Err(DIDWebVHError::ValidationError(format!(
                "versionTime ({}) cannot be in the future",
                self.get_version_time_string()
            )));
        }

        if let Some(previous) = previous {
            // Current time must be strictly greater than the previous time (per spec)
            if self.get_version_time() <= previous.get_version_time() {
                return Err(DIDWebVHError::ValidationError(format!(
                    "Current versionTime ({}) must be greater than previous versionTime ({})",
                    self.get_version_time_string(),
                    previous.get_version_time_string()
                )));
            }
        }

        Ok(())
    }

    /// Verifies that the SCID is correct for the first log entry.
    ///
    /// The `versionId` input to the SCID is the literal `{SCID}` for a v1.0
    /// entry (`signing_key_string` = `None`) and the signing key string for a
    /// v1.1 or v2.0 entry: the sorted, space-joined multikeys of every key that
    /// signed it, so the SCID binds who created the DID.
    fn verify_scid(&mut self, signing_key_string: Option<&str>) -> Result<(), DIDWebVHError> {
        self.set_version_id(SCID_HOLDER);

        let scid = self
            .get_scid()
            .ok_or_else(|| {
                DIDWebVHError::ValidationError("First LogEntry must have a valid SCID".to_string())
            })?
            .to_string();

        // Convert the SCID value to holder
        let temp = serde_json::to_string(&self).map_err(|e| {
            DIDWebVHError::LogEntryError(format!("Failed to serialize log entry: {e}"))
        })?;

        let replaced = temp.replace(&scid, SCID_HOLDER);
        let parse_err = |e: serde_json::Error| {
            DIDWebVHError::LogEntryError(format!("Failed to deserialize log entry: {e}"))
        };
        let mut scid_entry: LogEntry = match self {
            LogEntry::Spec1_0(_) => {
                LogEntry::Spec1_0(serde_json::from_str(&replaced).map_err(parse_err)?)
            }
            LogEntry::Spec1_0Pre(_) => {
                LogEntry::Spec1_0Pre(serde_json::from_str(&replaced).map_err(parse_err)?)
            }
            LogEntry::Spec1_1(_) => {
                LogEntry::Spec1_1(serde_json::from_str(&replaced).map_err(parse_err)?)
            }
            LogEntry::Spec2_0(_) => {
                LogEntry::Spec2_0(serde_json::from_str(&replaced).map_err(parse_err)?)
            }
        };
        if let Some(signing_key_string) = signing_key_string {
            scid_entry.set_version_id(signing_key_string);
        }

        let verify_scid = scid_entry.generate_first_scid()?;
        if scid != verify_scid {
            return Err(DIDWebVHError::ValidationError(format!(
                "SCID ({scid}) does not match calculated SCID ({verify_scid})",
            )));
        }

        // The check above proves `parameters.scid` is the genesis self-hash.
        // It does NOT prove the SCID embedded in the DID document's `id` is
        // that same value — `state["id"]` is attacker-authored and the
        // string-replace above only targets `parameters.scid`. Without this
        // check an attacker can set `state.id = "did:webvh:<anything>:host"`
        // and `parameters.scid = <real-hash>`; verify_scid passes, and a
        // resolver requesting `did:webvh:<anything>:host` matches it against
        // `state["id"]` and accepts. The "self-certifying" in SCID would then
        // certify nothing about the DID the user actually resolved.
        let doc_scid = self
            .get_state()
            .get("id")
            .and_then(|v| v.as_str())
            .and_then(|id| id.strip_prefix("did:webvh:"))
            .and_then(|rest| rest.split_once(':'))
            .map(|(s, _)| s);
        if doc_scid != Some(scid.as_str()) {
            return Err(DIDWebVHError::ValidationError(format!(
                "DID document id SCID ({doc_scid:?}) does not match parameters.scid ({scid})",
            )));
        }

        Ok(())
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

    use crate::DIDWebVHError;
    use crate::Multibase;
    use crate::log_entry::LogEntry;
    use crate::log_entry::spec_1_0::LogEntry1_0;
    use crate::parameters::Parameters;
    use crate::parameters::spec_1_0::Parameters1_0;
    use affinidi_data_integrity::{DataIntegrityProof, crypto_suites::CryptoSuite};
    use serde_json::json;

    /// Helper to create a minimal Spec1_0 LogEntry with a given DID document state.
    /// Uses a fixed versionId of "1-abc123", the current timestamp, default parameters,
    /// and an empty proof list. Useful for tests that focus on state-level behavior
    /// (e.g. portability checks) without needing valid cryptographic proofs.
    fn make_log_entry(state: serde_json::Value) -> LogEntry {
        LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc123".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state,
            proof: vec![],
        })
    }

    /// Validated-parameters fixture for `verify_portability` tests: `scid` is
    /// set to match the `did:webvh:abc123:...` doc ids used throughout, so the
    /// SCID-immutability check passes and the test exercises only the
    /// portability rule it names.
    fn portability_params(portable: Option<bool>) -> Parameters {
        Parameters {
            portable,
            scid: Some(Arc::new("abc123".to_string())),
            ..Default::default()
        }
    }

    /// Helper to create a minimal Spec1_0 LogEntry with a specific timestamp.
    /// Uses a fixed versionId of "1-abc123", a default DID document state with a
    /// valid id field, default parameters, and an empty proof list. Useful for tests
    /// that focus on versionTime ordering without needing valid cryptographic proofs.
    fn make_log_entry_with_time(time: SystemTime) -> LogEntry {
        LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc123".to_string(),
            version_time: ts(time),
            parameters: Parameters1_0::default(),
            state: json!({"id": "did:webvh:abc123:example.com"}),
            proof: vec![],
        })
    }

    /// Tests that the successor-version computation errors at `u32::MAX`
    /// instead of overflowing.
    ///
    /// The versionId is attacker-controlled (it is parsed straight out of the
    /// log), so the old bare `id + 1` panicked in debug builds and silently
    /// wrapped to `0` in release builds. The wrap is the dangerous case: it
    /// would accept a successor numbered `0` and let a chain restart its
    /// numbering.
    #[test]
    fn expected_next_version_id_errors_at_u32_max() {
        let Err(DIDWebVHError::ValidationError(msg)) = LogEntry::expected_next_version_id(u32::MAX)
        else {
            panic!("expected a ValidationError at u32::MAX");
        };
        assert!(
            msg.contains("maximum value"),
            "unexpected error message: {msg}"
        );
    }

    /// The normal path must still increment by exactly one, including at the
    /// boundary just below the overflow.
    #[test]
    fn expected_next_version_id_increments_normally() {
        assert_eq!(LogEntry::expected_next_version_id(0).unwrap(), 1);
        assert_eq!(LogEntry::expected_next_version_id(1).unwrap(), 2);
        assert_eq!(
            LogEntry::expected_next_version_id(u32::MAX - 1).unwrap(),
            u32::MAX
        );
    }

    /// Tests that verify_log_entry rejects proofs with any proofPurpose other
    /// than "assertionMethod", including "authentication", "keyAgreement",
    /// "capabilityInvocation", and an empty string.
    /// Expected: Each invalid purpose returns a ValidationError mentioning "assertionMethod".
    /// This matters because the WebVH spec mandates that log entry proofs use
    /// "assertionMethod"; accepting other purposes would weaken the trust model.
    #[test]
    fn test_invalid_proof_purpose_rejected() {
        for bad_purpose in ["authentication", "keyAgreement", "capabilityInvocation", ""] {
            let entry = LogEntry::Spec1_0(LogEntry1_0 {
                version_id: "1-abcdef".to_string(),
                version_time: ts(SystemTime::now()),
                parameters: Parameters1_0::default(),
                state: json!({}),
                proof: vec![DataIntegrityProof::new(
                    CryptoSuite::EddsaJcs2022,
                    "did:key:z6Mk#z6Mk".to_string(), // verification_method
                    bad_purpose.to_string(),         // proof_purpose
                    Some("zDummy".to_string()),      // proof_value
                    None,                            // created
                    None,                            // context
                )],
            });

            let result = entry.verify_log_entry(None, None);
            assert!(
                matches!(result, Err(DIDWebVHError::ValidationError(ref msg)) if msg.contains("assertionMethod")),
                "Expected assertionMethod error for proofPurpose '{bad_purpose}', got: {result:?}",
            );
        }
    }

    /// Tests that verify_log_entry rejects a proof whose cryptosuite is not
    /// eddsa-jcs-2022. The spec mandates this suite; accepting eddsa-rdfc-2022
    /// would feed the same did:key bytes into a different canonicalization
    /// pipeline and break interop/signature-domain separation.
    #[test]
    fn test_invalid_cryptosuite_rejected() {
        let entry = LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abcdef".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({}),
            proof: vec![DataIntegrityProof::new(
                CryptoSuite::EddsaRdfc2022,
                "did:key:z6Mk#z6Mk".to_string(), // verification_method
                "assertionMethod".to_string(),   // proof_purpose
                Some("zDummy".to_string()),      // proof_value
                None,                            // created
                None,                            // context
            )],
        });

        let result = entry.verify_log_entry(None, None);
        assert!(
            matches!(result, Err(DIDWebVHError::ValidationError(ref msg)) if msg.contains("eddsa-jcs-2022")),
            "Expected eddsa-jcs-2022 error, got: {result:?}",
        );
    }

    /// Tests that verify_portability passes when the DID document id has not
    /// changed between entries and portable is false.
    /// Expected: Returns Ok because no move occurred.
    /// This matters because most DID updates do not change the identifier;
    /// portability checks should not interfere with normal non-move updates.
    #[test]
    fn test_portability_same_id_not_portable() {
        // Same DID id between entries, portable=false → should pass
        let previous = make_log_entry(json!({"id": "did:webvh:abc123:example.com"}));
        let current = make_log_entry(json!({"id": "did:webvh:abc123:example.com"}));
        let params = portability_params(Some(false));

        assert!(current.verify_portability(&previous, &params).is_ok());
    }

    /// Tests that verify_portability fails when the DID document id has changed
    /// but the portable parameter is false.
    /// Expected: Returns an error indicating "portable is not enabled".
    /// This matters because the spec requires portable=true for DID moves;
    /// allowing identifier changes without the flag would break DID resolution.
    #[test]
    fn test_portability_different_id_not_portable() {
        // DID id changed, portable=false → must fail
        let previous = make_log_entry(json!({"id": "did:webvh:abc123:example.com"}));
        let current = make_log_entry(json!({"id": "did:webvh:abc123:newdomain.com"}));
        let params = portability_params(Some(false));

        let result = current.verify_portability(&previous, &params);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("portable is not enabled")
        );
    }

    /// Tests that verify_portability fails when the DID document id has changed
    /// and the portable parameter is None (defaults to false).
    /// Expected: Returns an error indicating "portable is not enabled".
    /// This matters because an unset portable flag must default to non-portable
    /// behavior, preventing accidental DID moves.
    #[test]
    fn test_portability_different_id_portable_none() {
        // DID id changed, portable=None (defaults to false) → must fail
        let previous = make_log_entry(json!({"id": "did:webvh:abc123:example.com"}));
        let current = make_log_entry(json!({"id": "did:webvh:abc123:newdomain.com"}));
        let params = portability_params(None);

        let result = current.verify_portability(&previous, &params);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("portable is not enabled")
        );
    }

    /// Tests that verify_portability fails when the DID id has changed,
    /// portable is true, but the alsoKnownAs array is missing from the state.
    /// Expected: Returns an error indicating the previous DID is "not in alsoKnownAs".
    /// This matters because the spec requires the previous DID to appear in
    /// alsoKnownAs after a move, establishing a verifiable chain of identity.
    #[test]
    fn test_portability_different_id_portable_missing_also_known_as() {
        // DID id changed, portable=true, but no alsoKnownAs → must fail
        let previous = make_log_entry(json!({"id": "did:webvh:abc123:example.com"}));
        let current = make_log_entry(json!({"id": "did:webvh:abc123:newdomain.com"}));
        let params = portability_params(Some(true));

        let result = current.verify_portability(&previous, &params);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not in alsoKnownAs")
        );
    }

    /// Tests that verify_portability fails when the DID id has changed,
    /// portable is true, and alsoKnownAs exists but does not contain the
    /// previous DID identifier.
    /// Expected: Returns an error indicating the previous DID is "not in alsoKnownAs".
    /// This matters because an alsoKnownAs array that references a different DID
    /// does not satisfy the spec's requirement to link back to the original identity.
    #[test]
    fn test_portability_different_id_portable_wrong_also_known_as() {
        // DID id changed, portable=true, alsoKnownAs exists but doesn't contain previous DID
        let previous = make_log_entry(json!({"id": "did:webvh:abc123:example.com"}));
        let current = make_log_entry(json!({
            "id": "did:webvh:abc123:newdomain.com",
            "alsoKnownAs": ["did:webvh:abc123:other.com"]
        }));
        let params = portability_params(Some(true));

        let result = current.verify_portability(&previous, &params);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not in alsoKnownAs")
        );
    }

    /// Tests that verify_portability succeeds when the DID id has changed,
    /// portable is true, and alsoKnownAs correctly contains the previous DID.
    /// Expected: Returns Ok, allowing the DID move.
    /// This matters because this is the happy path for portable DIDs; the spec
    /// allows identifier changes only when all three conditions are met.
    #[test]
    fn test_portability_different_id_portable_with_also_known_as() {
        // DID id changed, portable=true, alsoKnownAs contains previous DID → should pass
        let previous = make_log_entry(json!({"id": "did:webvh:abc123:example.com"}));
        let current = make_log_entry(json!({
            "id": "did:webvh:abc123:newdomain.com",
            "alsoKnownAs": ["did:webvh:abc123:example.com"]
        }));
        let params = portability_params(Some(true));

        assert!(current.verify_portability(&previous, &params).is_ok());
    }

    /// Regression: portability lets the host change, never the SCID. Before
    /// this check a portable DID could set entry N's `state.id` to
    /// `did:webvh:<anything>:new-host` (with the old DID in alsoKnownAs) and
    /// pass — the same self-certifying bypass `verify_scid` closes for the
    /// genesis, reopened at N>1. `parameters.scid` is the genesis hash carried
    /// forward unchanged, so any entry whose doc-id SCID differs is rejected.
    #[test]
    fn test_portability_rejects_scid_change() {
        let previous = make_log_entry(json!({"id": "did:webvh:abc123:example.com"}));
        let current = make_log_entry(json!({
            "id": "did:webvh:DIFFERENTSCID:newdomain.com",
            "alsoKnownAs": ["did:webvh:abc123:example.com"]
        }));
        let params = portability_params(Some(true));

        let err = current.verify_portability(&previous, &params).unwrap_err();
        assert!(
            err.to_string().contains("does not match parameters.scid"),
            "got: {err}"
        );
    }

    /// Tests that verify_portability succeeds when the DID id has not changed,
    /// even if portable is set to true.
    /// Expected: Returns Ok because no move actually occurred.
    /// This matters because enabling portability should not break normal updates
    /// where the identifier stays the same; only actual moves trigger the checks.
    #[test]
    fn test_portability_same_id_portable_enabled() {
        // Same DID id, portable=true → should pass (no move happened)
        let previous = make_log_entry(json!({"id": "did:webvh:abc123:example.com"}));
        let current = make_log_entry(json!({"id": "did:webvh:abc123:example.com"}));
        let params = portability_params(Some(true));

        assert!(current.verify_portability(&previous, &params).is_ok());
    }

    /// Tests that verify_portability passes when neither the previous nor the
    /// current log entry states contain an "id" field.
    /// Expected: Returns Ok because no comparison is possible.
    /// This matters because edge cases with missing id fields should not cause
    /// false-positive portability failures during validation.
    #[test]
    fn test_portability_missing_id_fields() {
        // Missing id fields in state → should pass (no comparison possible)
        let previous = make_log_entry(json!({}));
        let current = make_log_entry(json!({}));
        let params = Parameters {
            portable: Some(false),
            ..Default::default()
        };

        assert!(current.verify_portability(&previous, &params).is_ok());
    }

    /// Tests that verify_version_time passes when the current entry's timestamp
    /// is strictly after the previous entry's timestamp.
    /// Expected: Returns Ok.
    /// This matters because the spec requires monotonically increasing timestamps
    /// across log entries to maintain a consistent and tamper-evident version history.
    #[test]
    fn test_version_time_strictly_after_previous() {
        // Current versionTime is after previous → should pass
        let now = SystemTime::now();
        let previous = make_log_entry_with_time(now - Duration::from_secs(10));
        let current = make_log_entry_with_time(now);

        assert!(current.verify_version_time(Some(&previous)).is_ok());
    }

    /// Tests that verify_version_time fails when the current and previous entries
    /// have identical timestamps.
    /// Expected: Returns an error about versionTime needing to be greater.
    /// This matters because the spec requires strictly increasing timestamps;
    /// equal times would make version ordering ambiguous.
    #[test]
    fn test_version_time_equal_to_previous() {
        // Current versionTime equals previous → must fail (spec requires strictly greater)
        let now = SystemTime::now();
        let previous = make_log_entry_with_time(now);
        let current = make_log_entry_with_time(now);

        let result = current.verify_version_time(Some(&previous));
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("must be greater than previous versionTime")
        );
    }

    /// Tests that verify_version_time fails when the current entry's timestamp
    /// is earlier than the previous entry's timestamp.
    /// Expected: Returns an error about versionTime needing to be greater.
    /// This matters because a backwards timestamp would indicate log tampering
    /// or an out-of-order entry, violating the append-only log invariant.
    #[test]
    fn test_version_time_before_previous() {
        // Current versionTime is before previous → must fail
        let now = SystemTime::now();
        let previous = make_log_entry_with_time(now);
        let current = make_log_entry_with_time(now - Duration::from_secs(10));

        let result = current.verify_version_time(Some(&previous));
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("must be greater than previous versionTime")
        );
    }

    /// Tests that verify_version_time passes for the first log entry (no previous
    /// entry to compare against).
    /// Expected: Returns Ok.
    /// This matters because the first entry in a DID log has no predecessor, so
    /// the time-ordering check must be skipped for the genesis entry.
    #[test]
    fn test_version_time_no_previous() {
        // First entry (no previous) → should pass
        let now = SystemTime::now();
        let current = make_log_entry_with_time(now);

        assert!(current.verify_version_time(None).is_ok());
    }

    /// Tests that check_signing_key_authorized returns false when the authorized
    /// keys list is empty, even if the proof key format is valid.
    /// Expected: Returns false.
    /// This matters because an empty authorized key set means no key is trusted;
    /// allowing any key through would be a critical security vulnerability.
    #[test]
    fn test_authorized_keys_fail() {
        let authorized_keys: Vec<Multibase> = Vec::new();
        assert!(!LogEntry::check_signing_key_authorized(
            &Arc::new(authorized_keys),
            "did:key:z6Mkr46vzpmne5FJTE1TgRHrWkoc5j9Kb1suMYtxkdvgMu15#z6Mkr46vzpmne5FJTE1TgRHrWkoc5j9Kb1suMYtxkdvgMu15"
        ));
    }

    /// Tests that check_signing_key_authorized returns false when the proof key
    /// is missing the fragment separator (#), making key extraction impossible.
    /// Expected: Returns false.
    /// This matters because the multikey identifier is extracted from the fragment
    /// after '#'; without it, the key cannot be matched against authorized keys.
    #[test]
    fn test_authorized_keys_missing_key_id_fail() {
        let authorized_keys: Vec<Multibase> = Vec::new();
        assert!(!LogEntry::check_signing_key_authorized(
            &Arc::new(authorized_keys),
            "did:key:z6Mkr46vzpmne5FJTE1TgRHrWkoc5j9Kb1suMYtxkdvgMu15"
        ));
    }

    /// Tests that check_signing_key_authorized returns true when the proof key's
    /// fragment matches one of the authorized multikey identifiers.
    /// Expected: Returns true.
    /// This matters because only keys listed in updateKeys are allowed to sign
    /// log entries; this is the core authorization check for DID updates.
    #[test]
    fn test_authorized_keys_ok() {
        let authorized_keys: Vec<Multibase> = vec![Multibase::new(
            "z6Mkr46vzpmne5FJTE1TgRHrWkoc5j9Kb1suMYtxkdvgMu15",
        )];

        assert!(LogEntry::check_signing_key_authorized(
            &Arc::new(authorized_keys),
            "did:key:z6Mkr46vzpmne5FJTE1TgRHrWkoc5j9Kb1suMYtxkdvgMu15#z6Mkr46vzpmne5FJTE1TgRHrWkoc5j9Kb1suMYtxkdvgMu15"
        ));
    }

    /// Regression: a verificationMethod whose fragment names an authorized key but whose
    /// did:key body names a *different* key must be rejected. Signature verification
    /// decodes the public key from the body, so accepting this would allow anyone to
    /// forge log entries by signing with their own key and pointing the fragment at an
    /// authorized one.
    #[test]
    fn test_authorized_keys_mismatched_body_and_fragment_rejected() {
        let authorized = "z6Mkr46vzpmne5FJTE1TgRHrWkoc5j9Kb1suMYtxkdvgMu15";
        let attacker = "z6MktKQzZyzDTccPxQR1vQfYHrXUmyDkBkJ7nFjTuqmas5Z2";
        let authorized_keys: Vec<Multibase> = vec![Multibase::new(authorized)];

        assert!(!LogEntry::check_signing_key_authorized(
            &Arc::new(authorized_keys.clone()),
            &format!("did:key:{attacker}#{authorized}"),
        ));
        // and the mirror: authorized body with attacker fragment must also fail
        assert!(!LogEntry::check_signing_key_authorized(
            &Arc::new(authorized_keys),
            &format!("did:key:{authorized}#{attacker}"),
        ));
    }

    /// A verificationMethod that isn't a did:key URI at all must be rejected even if
    /// its fragment matches an authorized key.
    #[test]
    fn test_authorized_keys_non_did_key_rejected() {
        let authorized = "z6Mkr46vzpmne5FJTE1TgRHrWkoc5j9Kb1suMYtxkdvgMu15";
        let authorized_keys: Vec<Multibase> = vec![Multibase::new(authorized)];
        assert!(!LogEntry::check_signing_key_authorized(
            &Arc::new(authorized_keys),
            &format!("did:web:example.com#{authorized}"),
        ));
    }

    /// Tests that verify_log_entry fails when the log entry has no proof at all.
    /// Expected: Returns an error mentioning "Missing proof".
    /// This matters because every log entry must be signed with a data integrity
    /// proof; unsigned entries cannot be trusted and must be rejected.
    #[test]
    fn test_verify_log_entry_missing_proof() {
        let entry = make_log_entry(json!({"id": "did:webvh:scid:example.com"}));
        let result = entry.verify_log_entry(None, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Missing proof"));
    }

    /// Tests that verify_version_id fails when the first log entry (no previous)
    /// has a version number other than 1.
    /// Expected: Returns an error about the first entry needing version ID 1.
    /// This matters because the DID log must start at version 1; any other
    /// starting version indicates a missing or truncated log history.
    #[test]
    fn test_verify_version_id_first_entry_not_one() {
        let mut entry = LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "5-abc123".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({"id": "did:webvh:scid:example.com"}),
            proof: vec![DataIntegrityProof::new(
                CryptoSuite::EddsaJcs2022,
                "did:key:z6Mk#z6Mk".to_string(), // verification_method
                "assertionMethod".to_string(),   // proof_purpose
                Some("zDummy".to_string()),      // proof_value
                None,                            // created
                None,                            // context
            )],
        });
        // verify_version_id checks first entry must have version ID 1
        let result = entry.verify_version_id(None);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("must have version ID 1")
        );
    }

    /// Tests that verify_version_id fails when the current entry's version number
    /// is not exactly one greater than the previous entry's version number (e.g.
    /// jumping from 1 to 5 instead of 1 to 2).
    /// Expected: Returns an error about the version needing to be "one greater".
    /// This matters because the spec requires sequential version numbering to
    /// ensure no log entries have been skipped or inserted out of order.
    #[test]
    fn test_verify_version_id_not_incremented() {
        let previous = LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc123".to_string(),
            version_time: ts(SystemTime::now() - Duration::from_secs(10)),
            parameters: Parameters1_0 {
                scid: Some(Arc::new("scidtest".to_string())),
                ..Parameters1_0::default()
            },
            state: json!({"id": "did:webvh:scidtest:example.com"}),
            proof: vec![],
        });
        let mut current = LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "5-xyz789".to_string(), // should be 2, not 5
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({"id": "did:webvh:scidtest:example.com"}),
            proof: vec![],
        });
        let result = current.verify_version_id(Some(&previous));
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("must be one greater")
        );
    }

    // ===== File I/O error tests =====

    /// Tests that load_from_file returns an error when the file does not exist.
    /// Expected: Returns a LogEntryError mentioning "Failed to open".
    #[test]
    fn test_load_from_file_missing_file() {
        let result = LogEntry::load_from_file("/nonexistent/path/did.jsonl");
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Failed to open log file")
        );
    }

    /// Tests that load_from_file returns an error when the file contains invalid JSON.
    /// Expected: Returns an error during deserialization.
    #[test]
    fn test_load_from_file_corrupted_content() {
        let temp_dir = std::env::temp_dir();
        let file_path = temp_dir
            .join(format!(
                "test_corrupted_{}.jsonl",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
            .to_string_lossy()
            .to_string();

        std::fs::write(&file_path, "this is not valid json\n").unwrap();
        let result = LogEntry::load_from_file(&file_path);
        assert!(result.is_err());
        let _ = std::fs::remove_file(&file_path);
    }

    /// Tests that load_from_file returns an empty vec for an empty file.
    /// Expected: Returns Ok with an empty Vec since there are no lines to parse.
    #[test]
    fn test_load_from_file_empty_file() {
        let temp_dir = std::env::temp_dir();
        let file_path = temp_dir
            .join(format!(
                "test_empty_{}.jsonl",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ))
            .to_string_lossy()
            .to_string();

        std::fs::write(&file_path, "").unwrap();
        let result = LogEntry::load_from_file(&file_path);
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
        let _ = std::fs::remove_file(&file_path);
    }

    /// Tests that verify_version_time rejects a log entry whose timestamp is
    /// in the future (1 hour ahead of the current time).
    /// Expected: Returns an error indicating the time is "in the future".
    /// This matters because future-dated entries could be used to pre-commit
    /// changes or manipulate version ordering; the spec prohibits them.
    #[test]
    fn test_verify_version_time_future_error() {
        let future_time = SystemTime::now() + Duration::from_secs(3600);
        let entry = make_log_entry_with_time(future_time);
        let result = entry.verify_version_time(None);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("in the future"));
    }
}
