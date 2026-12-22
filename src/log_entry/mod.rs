/*!
 *   Webvh utilizes Log Entries for each version change of the DID Document.
 */
use crate::{
    DIDWebVHError, Version,
    log_entry::{
        spec_1_0::LogEntry1_0, spec_1_0_pre::LogEntry1_0Pre, spec_1_1::LogEntry1_1,
        spec_2_0::LogEntry2_0,
    },
    parameters::Parameters,
    witness::Witnesses,
};
use affinidi_data_integrity::{DataIntegrityProof, VerifyOptions, did_vm::ResolvedKey};
use affinidi_time::Rfc3339Timestamp;
use base58::ToBase58;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::{Value, json};
use serde_json_canonicalizer::to_string;
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, io::Write, sync::Arc};
use tracing::debug;

pub mod read;
pub mod spec_1_0;
pub mod spec_1_0_pre;
pub mod spec_1_1;
pub mod spec_2_0;
pub(crate) mod stored_proof;

/// Encodes a SHA-256 digest as a multihash byte array.
/// Multihash format: [hash_function_code, digest_length, ...digest_bytes]
/// SHA-256 code = 0x12, digest length = 0x20 (32 bytes)
pub(crate) fn encode_sha256_multihash(digest: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(2 + digest.len());
    buf.push(0x12); // SHA-256 hash function code
    buf.push(0x20); // 32 bytes digest length
    buf.extend_from_slice(digest);
    buf
}

/// Resolved Document MetaData
/// Returned as resolved Document MetaData on a successful resolve
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetaData {
    /// The `<version_number>-<hash>` identifier for this log entry.
    pub version_id: String,
    /// Integer version number parsed from `version_id` (e.g. `2` for
    /// `"2-Qm..."`). Exposed as a sibling of `version_id` for consumers
    /// that want the integer without parsing the string.
    pub version_number: u32,
    /// RFC 3339 timestamp when this version was created.
    pub version_time: String,
    /// RFC 3339 timestamp when the DID was first created.
    pub created: String,
    /// RFC 3339 timestamp of the most recent update.
    pub updated: String,
    /// Self-Certifying Identifier (SCID) for the DID.
    pub scid: String,
    /// Whether the DID is portable (can change its web address).
    pub portable: bool,
    /// Whether the DID has been deactivated.
    pub deactivated: bool,
    /// Active witness configuration, if any.
    pub witness: Option<Witnesses>,
    /// Watcher endpoints configured for this DID.
    pub watchers: Option<Vec<String>>,
    /// Whether the DID can still be updated: `false` once no key is
    /// authorized to sign a later entry (v1.1 `nextKeyHashes: []`, v1.0
    /// `updateKeys: []` without pre-rotation) or it is deactivated. The
    /// did:webvh v1.1 draft has resolution metadata say a DID "can no longer
    /// be updated" without naming the property; this crate writes
    /// `"updatable": false`, and leaves it out while the DID is updatable.
    #[serde(default = "updatable_default", skip_serializing_if = "is_true")]
    pub updatable: bool,
    /// The DID's v2.0 `heartbeat`, if set: how long after an entry the next
    /// one must be published, as an ISO 8601 duration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<String>,
}

fn updatable_default() -> bool {
    true
}

impl Default for MetaData {
    fn default() -> Self {
        MetaData {
            version_id: String::new(),
            version_number: 0,
            version_time: String::new(),
            created: String::new(),
            updated: String::new(),
            scid: String::new(),
            portable: false,
            deactivated: false,
            witness: None,
            watchers: None,
            updatable: true,
            heartbeat: None,
        }
    }
}

// serde's skip_serializing_if takes the field by reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_true(value: &bool) -> bool {
    *value
}

/// Extracts raw public key bytes from a data integrity proof.
pub trait PublicKey {
    /// Decode the verification method into raw public key bytes.
    fn get_public_key_bytes(&self) -> Result<Vec<u8>, DIDWebVHError>;
}

/// Enforces the didwebvh shape constraints on a witness proof before
/// cryptographic verification, for an entry whose active version is
/// `version`: `proofPurpose` must be `assertionMethod`, and the cryptosuite
/// must be the one `version` binds to the witness key's type
/// ([`crate::Version::suite_for_key`]: `eddsa-jcs-2022` for Ed25519; under
/// `did:webvh:1.1` and later also `mldsa44-jcs-2024` / `mldsa65-jcs-2024` for ML-DSA-44
/// / -65) — or a suite the caller opted into through [`WitnessVerifyOptions`],
/// which still has to take the key's type. Returns an error mentioning the
/// exact violation — the spec is unambiguous here, so silent acceptance would
/// hide real interop bugs.
///
/// [`WitnessVerifyOptions`]: crate::witness::WitnessVerifyOptions
pub(crate) fn enforce_witness_proof_shape(
    proof: &DataIntegrityProof,
    version: crate::Version,
    options: &crate::witness::WitnessVerifyOptions,
) -> Result<(), DIDWebVHError> {
    if proof.proof_purpose != "assertionMethod" {
        return Err(DIDWebVHError::WitnessProofError(format!(
            "witness proof has proofPurpose '{}', but the didwebvh spec \
             requires 'assertionMethod'",
            proof.proof_purpose
        )));
    }
    // Bind the suite to the witness key's type. The key bytes come from the
    // did:key independently of the suite, so without this a proof could pair
    // an ML-DSA-65 key with `mldsa87-jcs-2024` (or any other suite the caller
    // allowed) and hand the bytes to a verifier they were not made for.
    let key = resolve_proof_key(proof)?;
    if version.suite_for_key(key.key_type) == Some(proof.cryptosuite) {
        // Later versions: the did:key URL has the one form its key type
        // takes, in the key type's one multikey encoding.
        if version.is_v1_1_or_later() {
            crate::key_auth::ProofKey::from_proof(proof)
                .and_then(|k| k.require_canonical())
                .and_then(|()| crate::key_auth::require_canonical_proof_value(proof))
                .map_err(|e| DIDWebVHError::WitnessProofError(format!("witness proof: {e}")))?;
        }
        return Ok(());
    }
    if !options.extra_allowed_suites.contains(&proof.cryptosuite) {
        return Err(DIDWebVHError::WitnessProofError(format!(
            "witness proof uses cryptosuite {:?} with a {:?} key, which {version} \
             does not permit (add to WitnessVerifyOptions::extra_allowed_suites \
             to accept non-spec suites explicitly)",
            proof.cryptosuite, key.key_type
        )));
    }
    proof
        .cryptosuite
        .validate_key_type(key.key_type)
        .map_err(|e| {
            DIDWebVHError::WitnessProofError(format!(
                "witness proof cryptosuite {} does not take the {:?} key of {}: {e}",
                proof.cryptosuite, key.key_type, proof.verification_method
            ))
        })?;
    Ok(())
}

/// Decodes a proof's did:key verificationMethod into its key type and bytes.
pub(crate) fn resolve_proof_key(proof: &DataIntegrityProof) -> Result<ResolvedKey, DIDWebVHError> {
    // Delegate to the upstream resolver: it knows every multicodec
    // registered for public keys (Ed25519, secp256k1, P-256/384/521,
    // and — with feature gates — the ML-DSA / SLH-DSA variants) and
    // validates the decoded length.
    affinidi_data_integrity::did_vm::resolve_did_key(&proof.verification_method).map_err(|e| {
        DIDWebVHError::InvalidMethodIdentifier(format!(
            "could not resolve did:key verificationMethod: {e}"
        ))
    })
}

impl PublicKey for DataIntegrityProof {
    fn get_public_key_bytes(&self) -> Result<Vec<u8>, DIDWebVHError> {
        Ok(resolve_proof_key(self)?.public_key_bytes)
    }
}

/// Each version of the DID gets a new log entry
/// [Log Entries](https://identity.foundation/didwebvh/v1.0/#the-did-log-file)
#[non_exhaustive]
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum LogEntry {
    /// Official v1.0 specification
    Spec1_0(LogEntry1_0),

    /// Interim 1.0 spec where nulls were used instead of empty arrays and objects
    Spec1_0Pre(LogEntry1_0Pre),

    /// did:webvh v1.1 (draft). Only produced with the `experimental-pqc`
    /// feature: without it `did:webvh:1.1` does not parse.
    Spec1_1(LogEntry1_1),

    /// did:webvh v2.0 (draft). Only produced with the `experimental-v2_0`
    /// feature: without it `did:webvh:2.0` does not parse.
    Spec2_0(LogEntry2_0),
}

/// Reads an entry under its own `parameters.method`, or as did:webvh v1.0 if
/// it has none. An entry that inherits a later version from the entry before
/// it needs [`LogEntry::deserialize_string`], which takes that version.
impl<'de> Deserialize<'de> for LogEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let values = Value::deserialize(deserializer)?;
        LogEntry::from_value(values, None).map_err(D::Error::custom)
    }
}

/// Common accessors shared by all log entry versions.
pub trait LogEntryMethods {
    /// LogEntry Parameters versionTime
    fn get_version_time_string(&self) -> String;

    /// LogEntry Parameters versionTime, as the instant it names.
    fn get_version_time(&self) -> std::time::SystemTime;

    /// Returns the versionId for this log entry.
    fn get_version_id(&self) -> &str;

    /// Set the versionId to an updated value.
    fn set_version_id(&mut self, version_id: &str);

    /// Get Parameters
    fn get_parameters(&self) -> Parameters;

    /// Add a proof for this log entry.
    fn add_proof(&mut self, proof: DataIntegrityProof);

    /// Get proofs for this log entry.
    fn get_proofs(&self) -> &[DataIntegrityProof];

    /// Resets all proofs for this LogEntry
    fn clear_proofs(&mut self);

    /// Returns the SCID if present in this log entry's parameters.
    fn get_scid(&self) -> Option<&str>;

    /// Get the raw DID Document state
    /// Does NOT include implied services
    ///
    /// For a did:webvh v2.0 entry published without `state`, this is the
    /// document still active from an earlier entry, or `null` if that has not
    /// been worked out (see [`LogEntry::inherit_state`]).
    fn get_state(&self) -> &Value;

    /// Returns a full DID Document including implied services
    /// (`#files` / `#whois`). did:webvh v2.0 entries have none, so theirs is
    /// the document as published.
    ///
    /// This builds a fresh `Value` by cloning `state` and appending any
    /// missing implicit services — the LogEntry itself is **not** mutated.
    /// The returned document is for **resolution / display only**.
    ///
    /// # ⚠ DO NOT feed this back into [`create_log_entry`] or [`update`]
    ///
    /// The hash chain (`versionId`, SCID, `eddsa-jcs-2022` proofs) is
    /// computed over the LogEntry's stored `state`, which by spec excludes
    /// the implicit services. Passing the augmented document from
    /// `get_did_document()` as the new `state` would bake `#files` and
    /// `#whois` into the canonical bytes, breaking interop with every other
    /// didwebvh implementation. If you need the document for an update, use
    /// [`get_state`](Self::get_state) instead.
    ///
    /// [`create_log_entry`]: crate::DIDWebVHState::create_log_entry
    /// [`update`]: crate::update::update_did
    fn get_did_document(&self) -> Result<Value, DIDWebVHError>;
}

/// Where-ever we need to create a LogEntry across versions
pub(crate) trait LogEntryCreate {
    fn create(
        version_id: String,
        version_time: Rfc3339Timestamp,
        parameters: Parameters,
        state: Value,
    ) -> Result<LogEntry, DIDWebVHError>;
}

/// Shared helper: split a versionId into (number, hash)
pub fn parse_version_id_fields(version_id: &str) -> Result<(u32, String), DIDWebVHError> {
    let Some((id, hash)) = version_id.split_once('-') else {
        return Err(DIDWebVHError::ValidationError(format!(
            "versionID ({version_id}) doesn't match format <int>-<hash>",
        )));
    };
    let id = id.parse::<u32>().map_err(|e| {
        DIDWebVHError::ValidationError(format!("Failed to parse version ID ({id}) as u32: {e}",))
    })?;
    Ok((id, hash.to_string()))
}

/// Implements the common inherent methods and `LogEntryMethods` trait for a log entry struct.
///
/// The struct must have fields: `version_id`, `version_time`, `parameters`, `state`, `proof`.
/// The parameters type must implement `Into<Parameters>` and `Clone`.
macro_rules! impl_log_entry_common {
    ($type:ty, $version:expr) => {
        impl_log_entry_common!($type, $version, |entry| &entry.state);
    };
    ($type:ty, $version:expr, |$entry:ident| $state:expr) => {
        impl $type {
            /// Calculates a Log Entry hash
            pub fn generate_log_entry_hash(&self) -> Result<String, DIDWebVHError> {
                let jcs = serde_json_canonicalizer::to_string(self).map_err(|e| {
                    DIDWebVHError::SCIDError(format!(
                        "Couldn't generate JCS from LogEntry. Reason: {e}",
                    ))
                })?;
                tracing::debug!("JCS for LogEntry hash: {}", jcs);

                let digest = <sha2::Sha256 as sha2::Digest>::digest(jcs.as_bytes());
                let multihash_bytes = crate::log_entry::encode_sha256_multihash(digest.as_slice());
                Ok(base58::ToBase58::to_base58(multihash_bytes.as_slice()))
            }

            /// Verifies a witness data integrity proof against this log entry's versionId.
            pub fn validate_witness_proof(
                &self,
                witness_proof: &affinidi_data_integrity::DataIntegrityProof,
                options: &crate::witness::WitnessVerifyOptions,
            ) -> Result<bool, DIDWebVHError> {
                use crate::log_entry::PublicKey;
                let version = options.version_of(&self.version_id, $version);
                crate::log_entry::enforce_witness_proof_shape(witness_proof, version, options)?;
                witness_proof
                    .verify_with_public_key(
                        &serde_json::json!({"versionId": &self.version_id}),
                        witness_proof.get_public_key_bytes()?.as_slice(),
                        affinidi_data_integrity::VerifyOptions::new(),
                    )
                    .map_err(|e| {
                        DIDWebVHError::LogEntryError(format!(
                            "Data Integrity Proof verification failed: {e}"
                        ))
                    })?;
                Ok(true)
            }

            /// Splits the version number and the version hash for a DID versionId
            pub fn get_version_id_fields(&self) -> Result<(u32, String), DIDWebVHError> {
                crate::log_entry::parse_version_id_fields(&self.version_id)
            }

            /// Splits the version number and the version hash for a DID versionId
            pub fn parse_version_id_fields(
                version_id: &str,
            ) -> Result<(u32, String), DIDWebVHError> {
                crate::log_entry::parse_version_id_fields(version_id)
            }
        }

        impl crate::log_entry::LogEntryMethods for $type {
            fn get_version_time_string(&self) -> String {
                self.version_time.as_str().to_string()
            }

            fn get_version_time(&self) -> std::time::SystemTime {
                self.version_time.system_time()
            }

            fn get_version_id(&self) -> &str {
                &self.version_id
            }

            fn set_version_id(&mut self, version_id: &str) {
                self.version_id = version_id.to_string();
            }

            fn get_parameters(&self) -> crate::parameters::Parameters {
                self.parameters.clone().into()
            }

            fn add_proof(&mut self, proof: affinidi_data_integrity::DataIntegrityProof) {
                self.proof.push(proof);
            }

            fn get_proofs(&self) -> &[affinidi_data_integrity::DataIntegrityProof] {
                &self.proof
            }

            fn clear_proofs(&mut self) {
                self.proof.clear();
            }

            fn get_scid(&self) -> Option<&str> {
                self.parameters.scid.as_deref().map(String::as_str)
            }

            fn get_state(&self) -> &serde_json::Value {
                let $entry = self;
                $state
            }

            fn get_did_document(&self) -> Result<serde_json::Value, DIDWebVHError> {
                let state = crate::log_entry::LogEntryMethods::get_state(self);
                if let Some(id) = state.get("id")
                    && let Some(id) = id.as_str()
                {
                    let mut document = state.clone();
                    let version: crate::Version = $version;
                    if version.has_implicit_services() {
                        crate::resolve::implicit::update_implicit_services(
                            state.get("service"),
                            &mut document,
                            id,
                        )?;
                    }
                    Ok(document)
                } else {
                    Err(DIDWebVHError::ValidationError(
                        "DID Document is missing 'id' field or it's not a string".to_string(),
                    ))
                }
            }
        }
    };
}

pub(crate) use impl_log_entry_common;

impl LogEntry {
    /// Reading in a LogEntry and converting it requires custom logic.
    /// `deserialize_string` handles detecting the version and deserializing the LogEntry correctly
    /// Attributes:
    /// - input: The input string to deserialize
    /// - version: If you want to override the default latest version, specify the previous
    ///   LogEntry version here
    pub fn deserialize_string(
        input: &str,
        version: Option<Version>,
    ) -> Result<LogEntry, DIDWebVHError> {
        // Step 1: Parse the String to generic JSON Values
        let values: Value = serde_json::from_str(input).map_err(|e| {
            DIDWebVHError::LogEntryError(format!("Couldn't deserialize LogEntry. Reason: {e}"))
        })?;
        Self::from_value(values, version)
    }

    /// [`Self::deserialize_string`] for JSON that is already parsed.
    pub(crate) fn from_value(
        values: Value,
        version: Option<Version>,
    ) -> Result<LogEntry, DIDWebVHError> {
        // Step 2: Detect method version.
        //
        // An entry that sets `method` is processed under that version; one
        // that omits it inherits the previous entry's (`version`). A `method`
        // this build does not recognise is an error, never a silent fallback:
        // "unrecognised values are rejected and never silently downgraded"
        // (didwebvh §Verification examples). Falling back would also let a
        // build without `experimental-pqc` process a `did:webvh:1.1` entry
        // under the 1.0 rules.
        let version = match values.get("parameters").and_then(|p| p.get("method")) {
            None => version.unwrap_or_default(),
            Some(Value::String(method)) => Version::try_from(method.as_str()).map_err(|e| {
                DIDWebVHError::LogEntryError(format!(
                    "Unsupported parameters.method ({method}): {e}"
                ))
            })?,
            Some(other) => {
                return Err(DIDWebVHError::LogEntryError(format!(
                    "parameters.method must be a string, got {other}"
                )));
            }
        };

        // Step 3: Deserialize using the LogEntry method version

        match version {
            Version::V1_0 => {
                // There is a pre-ratified difference in the v1.0 spec where nulls were used
                // instead of empty arrays and objects
                let Some(parameters) = values.get("parameters") else {
                    return Err(DIDWebVHError::LogEntryError(
                        "No parameters exist in the LogEntry!".to_string(),
                    ));
                };

                // Check if there are JSON nulls in the parameters
                let mut pre_version = false;
                if let Some(v) = parameters.get("updateKeys")
                    && v.is_null()
                {
                    pre_version = true;
                }
                if let Some(v) = parameters.get("nextKeyHashes")
                    && v.is_null()
                {
                    pre_version = true;
                }
                if let Some(v) = parameters.get("witness")
                    && v.is_null()
                {
                    pre_version = true;
                }
                if let Some(v) = parameters.get("watchers")
                    && v.is_null()
                {
                    pre_version = true;
                }
                if let Some(v) = parameters.get("ttl")
                    && v.is_null()
                {
                    pre_version = true;
                }

                if pre_version {
                    Ok(LogEntry::Spec1_0Pre(
                        serde_json::from_value::<LogEntry1_0Pre>(values).map_err(|e| {
                            DIDWebVHError::LogEntryError(format!("Failed to parse LogEntry: {e}"))
                        })?,
                    ))
                } else {
                    Ok(LogEntry::Spec1_0(
                        serde_json::from_value::<LogEntry1_0>(values).map_err(|e| {
                            DIDWebVHError::LogEntryError(format!("Failed to parse LogEntry: {e}"))
                        })?,
                    ))
                }
            }
            Version::V1_1 | Version::V2_0 => Self::from_value_v1_1_or_later(values, version),
            _ => Err(DIDWebVHError::LogEntryError(format!(
                "Version ({version}) is not supported!"
            ))),
        }
    }

    /// Reads a v1.1 or v2.0 entry. A v2.0 entry must not include
    /// `updateKeys`: its parameter type has no such field, so without this
    /// check serde would silently drop it.
    fn from_value_v1_1_or_later(
        values: Value,
        version: Version,
    ) -> Result<LogEntry, DIDWebVHError> {
        version.ensure_supported()?;
        if version == Version::V1_1 {
            return serde_json::from_value(values)
                .map(LogEntry::Spec1_1)
                .map_err(|e| {
                    DIDWebVHError::LogEntryError(format!("Failed to parse LogEntry: {e}"))
                });
        }
        if values
            .get("parameters")
            .is_some_and(|p| p.get("updateKeys").is_some())
        {
            return Err(DIDWebVHError::LogEntryError(format!(
                "updateKeys must not appear in a {version} log entry"
            )));
        }
        serde_json::from_value(values)
            .map(LogEntry::Spec2_0)
            .map_err(|e| DIDWebVHError::LogEntryError(format!("Failed to parse LogEntry: {e}")))
    }

    /// Get the WebVH Specification version for this LogEntry
    pub fn get_webvh_version(&self) -> Version {
        match self {
            LogEntry::Spec1_0(_) => Version::V1_0,
            LogEntry::Spec1_0Pre(_) => Version::V1_0Pre,
            LogEntry::Spec1_1(_) => Version::V1_1,
            LogEntry::Spec2_0(_) => Version::V2_0,
        }
    }

    /// Converts a string into the correct version when version is known
    pub fn from_string_to_known_version(
        input: &str,
        version: Version,
    ) -> Result<LogEntry, DIDWebVHError> {
        match version {
            Version::V1_0 => serde_json::from_str::<LogEntry1_0>(input)
                .map(LogEntry::Spec1_0)
                .map_err(|e| {
                    DIDWebVHError::LogEntryError(format!("Failed to parse LogEntry: {e}"))
                }),
            Version::V1_0Pre => serde_json::from_str::<LogEntry1_0Pre>(input)
                .map(LogEntry::Spec1_0Pre)
                .map_err(|e| {
                    DIDWebVHError::LogEntryError(format!("Failed to parse LogEntry: {e}"))
                }),
            Version::V1_1 | Version::V2_0 => {
                let values: Value = serde_json::from_str(input).map_err(|e| {
                    DIDWebVHError::LogEntryError(format!("Failed to parse LogEntry: {e}"))
                })?;
                Self::from_value_v1_1_or_later(values, version)
            }
        }
    }

    /// Append a valid LogEntry to a file
    pub fn save_to_file(&self, file_path: &str) -> Result<(), DIDWebVHError> {
        let append = if self.get_version_id_fields()?.0 == 1 {
            false // Don't append to the file if this is the first version
        } else {
            true // Append to the file for all subsequent versions
        };

        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(!append)
            .append(append)
            .open(file_path)
            .map_err(|e| {
                DIDWebVHError::LogEntryError(format!("Couldn't open file {file_path}: {e}"))
            })?;

        file.write_all(
            serde_json::to_string(self)
                .map_err(|e| {
                    DIDWebVHError::LogEntryError(format!(
                        "Couldn't serialize LogEntry to JSON. Reason: {e}",
                    ))
                })?
                .as_bytes(),
        )
        .map_err(|e| {
            DIDWebVHError::LogEntryError(format!(
                "Couldn't append LogEntry to file({file_path}). Reason: {e}",
            ))
        })?;
        file.write_all("\n".as_bytes()).map_err(|e| {
            DIDWebVHError::LogEntryError(format!(
                "Couldn't append LogEntry to file({file_path}). Reason: {e}",
            ))
        })?;

        Ok(())
    }

    /// Generates a SCID from a preliminary LogEntry
    /// This only needs to be called once when the DID is first created.
    pub(crate) fn generate_first_scid(&self) -> Result<String, DIDWebVHError> {
        self.generate_log_entry_hash().map_err(|e| {
            DIDWebVHError::SCIDError(format!(
                "Couldn't generate SCID from preliminary LogEntry. Reason: {e}",
            ))
        })
    }

    /// Calculates a Log Entry hash
    pub fn generate_log_entry_hash(&self) -> Result<String, DIDWebVHError> {
        let jcs = to_string(self).map_err(|e| {
            DIDWebVHError::SCIDError(format!("Couldn't generate JCS from LogEntry. Reason: {e}",))
        })?;
        debug!("JCS for LogEntry hash: {}", jcs);

        let digest = Sha256::digest(jcs.as_bytes());
        let multihash_bytes = encode_sha256_multihash(digest.as_slice());
        Ok(multihash_bytes.to_base58())
    }

    /// Validates a witness proof against the log entry
    pub fn validate_witness_proof(
        &self,
        witness_proof: &DataIntegrityProof,
        options: &crate::witness::WitnessVerifyOptions,
    ) -> Result<bool, DIDWebVHError> {
        let version = options.version_of(self.get_version_id(), self.get_webvh_version());
        enforce_witness_proof_shape(witness_proof, version, options)?;
        // Verify the Data Integrity Proof against the Signing Document
        witness_proof
            .verify_with_public_key(
                &json!({"versionId": self.get_version_id()}),
                witness_proof.get_public_key_bytes()?.as_slice(),
                VerifyOptions::new(),
            )
            .map_err(|e| {
                DIDWebVHError::LogEntryError(format!(
                    "Data Integrity Proof verification failed: {e}"
                ))
            })?;

        Ok(true)
    }

    /// Splits the version number and the version hash for a DID versionId
    pub fn get_version_id_fields(&self) -> Result<(u32, String), DIDWebVHError> {
        parse_version_id_fields(self.get_version_id())
    }

    /// Splits the version number and the version hash for a DID versionId
    pub fn parse_version_id_fields(version_id: &str) -> Result<(u32, String), DIDWebVHError> {
        parse_version_id_fields(version_id)
    }

    /// Create a new LogEntry depending on the WebVH Version
    pub(crate) fn create(
        version_id: String,
        version_time: Rfc3339Timestamp,
        parameters: Parameters,
        state: Value,
        webvh_version: Version,
    ) -> Result<LogEntry, DIDWebVHError> {
        match webvh_version {
            Version::V1_0 => LogEntry1_0::create(version_id, version_time, parameters, state),
            Version::V1_0Pre => Err(DIDWebVHError::LogEntryError(
                "WebVH Version must be 1.0 or higher".to_string(),
            )),
            Version::V1_1 => {
                webvh_version.ensure_supported()?;
                LogEntry1_1::create(version_id, version_time, parameters, state)
            }
            Version::V2_0 => {
                webvh_version.ensure_supported()?;
                LogEntry2_0::create(version_id, version_time, parameters, state)
            }
        }
    }

    /// The DID document this entry itself publishes, or `None` for a v2.0
    /// entry with no `state`. See [`LogEntryMethods::get_state`] for the
    /// document active at the entry.
    pub fn published_state(&self) -> Option<&Value> {
        match self {
            LogEntry::Spec2_0(entry) => entry.state.as_deref(),
            _ => Some(self.get_state()),
        }
    }

    /// Carries the DID document active at `previous` into this entry, if it
    /// is a did:webvh v2.0 entry published without `state`. Nothing changes
    /// for any other entry.
    ///
    /// Validating a log through [`crate::DIDWebVHState`] does this. Call it
    /// when verifying entries one at a time with
    /// [`verify_log_entry`](Self::verify_log_entry), before an entry is used
    /// as the previous one.
    pub fn inherit_state(&mut self, previous: &LogEntry) {
        if let LogEntry::Spec2_0(entry) = self {
            entry.inherited_state = match (&entry.state, previous) {
                (None, LogEntry::Spec2_0(previous)) => previous.active_state().cloned(),
                (None, _) => Some(Arc::new(previous.get_state().clone())),
                (Some(_), _) => None,
            };
        }
    }

    /// Leaves `state` out of a new v2.0 entry when it repeats the document
    /// already active at `previous`. An entry that starts v2.0 keeps it.
    pub(crate) fn omit_unchanged_state(&mut self, previous: &LogEntry) {
        if let (LogEntry::Spec2_0(entry), LogEntry::Spec2_0(before)) = (&mut *self, previous)
            && let Some(active) = before.active_state()
            && entry.state.as_ref() == Some(active)
        {
            entry.state = None;
            entry.inherited_state = Some(active.clone());
        }
    }

    /// Does this entry stand for a DID whose `heartbeat` was missed?
    ///
    /// Resolving the current document of such a DID is not an error: the
    /// metadata says `deactivated`, and the entry returned with it is the
    /// last one published in time, with its document removed.
    /// `get_state()` is then `null` and `get_did_document()` returns
    /// [`DIDWebVHError::DeactivatedError`].
    pub fn is_withheld(&self) -> bool {
        matches!(self, LogEntry::Spec2_0(entry) if entry.withheld)
    }

    /// This entry without its document. See [`Self::is_withheld`].
    pub(crate) fn withhold(&self) -> LogEntry {
        let mut entry = self.clone();
        if let LogEntry::Spec2_0(entry) = &mut entry {
            entry.state = None;
            entry.inherited_state = None;
            entry.withheld = true;
        }
        entry
    }
}

/// Runs `$body` with `$entry` bound to whichever version's entry `$self` is.
macro_rules! each_version {
    ($self:expr, $entry:ident => $body:expr) => {
        match $self {
            LogEntry::Spec1_0($entry) => $body,
            LogEntry::Spec1_0Pre($entry) => $body,
            LogEntry::Spec1_1($entry) => $body,
            LogEntry::Spec2_0($entry) => $body,
        }
    };
}

impl LogEntryMethods for LogEntry {
    fn get_version_time_string(&self) -> String {
        each_version!(self, e => e.get_version_time_string())
    }

    fn get_version_id(&self) -> &str {
        each_version!(self, e => e.get_version_id())
    }

    fn set_version_id(&mut self, version_id: &str) {
        each_version!(self, e => e.set_version_id(version_id));
    }

    fn get_parameters(&self) -> Parameters {
        each_version!(self, e => e.get_parameters())
    }

    fn add_proof(&mut self, proof: DataIntegrityProof) {
        each_version!(self, e => e.add_proof(proof));
    }

    fn get_proofs(&self) -> &[DataIntegrityProof] {
        each_version!(self, e => e.get_proofs())
    }

    fn clear_proofs(&mut self) {
        each_version!(self, e => e.clear_proofs());
    }

    fn get_scid(&self) -> Option<&str> {
        each_version!(self, e => e.get_scid())
    }

    fn get_version_time(&self) -> std::time::SystemTime {
        each_version!(self, e => e.get_version_time())
    }

    fn get_state(&self) -> &Value {
        each_version!(self, e => e.get_state())
    }

    fn get_did_document(&self) -> Result<Value, DIDWebVHError> {
        if self.is_withheld() {
            return Err(DIDWebVHError::DeactivatedError(
                "the DID's heartbeat was missed, so it has no current DID document".to_string(),
            ));
        }
        each_version!(self, e => e.get_did_document())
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
    use super::*;
    use crate::{Version, parameters::spec_1_0::Parameters1_0};
    use affinidi_data_integrity::{DataIntegrityProof, crypto_suites::CryptoSuite};
    use serde_json::json;

    // ===== MetaData tests =====

    /// `MetaData::version_number` serialises as `versionNumber` alongside
    /// `versionId`. Required for TS-interop parity with didwebvh-ts resolver
    /// output.
    #[test]
    fn metadata_serialises_version_number_as_camel_case_integer() {
        let meta = MetaData {
            version_id: "42-QmExample".to_string(),
            version_number: 42,
            version_time: "2000-01-01T00:00:00Z".to_string(),
            created: "2000-01-01T00:00:00Z".to_string(),
            updated: "2000-01-01T00:00:00Z".to_string(),
            scid: "QmExample".to_string(),
            portable: false,
            deactivated: false,
            witness: None,
            watchers: None,
            updatable: true,
            heartbeat: None,
        };
        let v = serde_json::to_value(&meta).unwrap();
        assert_eq!(v.get("versionNumber"), Some(&serde_json::json!(42)));
        assert_eq!(v.get("versionId"), Some(&serde_json::json!("42-QmExample")));
        let round_tripped: MetaData = serde_json::from_value(v).unwrap();
        assert_eq!(round_tripped.version_number, 42);
    }

    // ===== PublicKey trait tests =====

    /// Tests that extracting a public key from a proof whose verification method
    /// does not start with "did:key:" returns an error.
    /// Expected: Returns an error mentioning "did:key:".
    /// This matters because WebVH log entry proofs must use did:key verification
    /// methods; rejecting other DID methods prevents invalid key extraction.
    #[test]
    fn test_public_key_not_did_key_error() {
        let proof = DataIntegrityProof::new(
            CryptoSuite::EddsaJcs2022,
            "did:web:example.com#key-1".to_string(), // verification_method
            "test".to_string(),                      // proof_purpose
            None,                                    // proof_value
            None,                                    // created
            None,                                    // context
        );
        let err = proof.get_public_key_bytes().unwrap_err();
        assert!(err.to_string().contains("did:key:"));
    }

    /// Tests that a did:key verification method missing the fragment separator (#)
    /// returns an "Invalid verification method" error.
    /// Expected: Returns an error indicating the verification method format is invalid.
    /// This matters because the public key is extracted from the fragment portion
    /// after the '#'; without it, key extraction cannot proceed safely.
    #[test]
    fn test_public_key_missing_hash_error() {
        let proof = DataIntegrityProof::new(
            CryptoSuite::EddsaJcs2022,
            "did:key:z6MktestNoHash".to_string(), // verification_method
            "test".to_string(),                   // proof_purpose
            None,                                 // proof_value
            None,                                 // created
            None,                                 // context
        );
        let err = proof.get_public_key_bytes().unwrap_err();
        // resolve_did_key fails to decode the multibase body because
        // "z6MktestNoHash" is not a valid base58btc multicodec payload.
        assert!(
            matches!(err, DIDWebVHError::InvalidMethodIdentifier(_)),
            "expected InvalidMethodIdentifier, got {err:?}"
        );
    }

    /// Tests that a well-formed did:key verification method with a valid ed25519
    /// multikey successfully extracts non-empty public key bytes.
    /// Expected: Returns a non-empty byte vector representing the public key.
    /// This matters because valid key extraction is the prerequisite for
    /// verifying data integrity proofs on log entries.
    #[test]
    fn test_public_key_valid() {
        // Use a real ed25519 multikey
        let secret = affinidi_secrets_resolver::secrets::Secret::generate_ed25519(None, None);
        let pk = secret.get_public_keymultibase().unwrap();
        let proof = DataIntegrityProof::new(
            CryptoSuite::EddsaJcs2022,
            format!("did:key:{pk}#{pk}"),  // verification_method
            "assertionMethod".to_string(), // proof_purpose
            None,                          // proof_value
            None,                          // created
            None,                          // context
        );
        let bytes = proof.get_public_key_bytes().unwrap();
        assert_ne!(bytes, [] as [u8; 0]);
    }

    // ===== deserialize_string() tests =====

    /// Tests that deserializing a non-JSON string returns an error.
    /// Expected: Returns a deserialization error.
    /// This matters because log entries are transmitted as JSON; malformed input
    /// must be caught early to prevent downstream processing of invalid data.
    #[test]
    fn test_deserialize_invalid_json_error() {
        let result = LogEntry::deserialize_string("not json", None);
        assert!(result.is_err());
    }

    /// Tests that valid JSON lacking a "parameters" field fails deserialization
    /// for the V1_0 spec variant.
    /// Expected: Returns an error because the parameters block is required.
    /// This matters because every WebVH log entry must carry parameters (method,
    /// scid, updateKeys, etc.) to be a valid entry in the DID log.
    #[test]
    fn test_deserialize_missing_parameters_error() {
        // Valid JSON but no parameters field — for V1_0, it checks for parameters
        let json = r#"{"versionId":"1-abc","versionTime":"2024-01-01T00:00:00Z","state":{}}"#;
        let result = LogEntry::deserialize_string(json, None);
        assert!(result.is_err());
    }

    /// Tests that a properly serialized Spec1_0 log entry round-trips through
    /// deserialize_string and is recognized as the Spec1_0 variant.
    /// Expected: Returns Ok with a LogEntry::Spec1_0 variant.
    /// This matters because correct version detection ensures log entries are
    /// parsed with the right schema, maintaining interoperability.
    #[test]
    fn test_deserialize_v1_0_ok() {
        let json = serde_json::to_string(&LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({"id": "did:webvh:scid:example.com"}),
            proof: vec![],
        }))
        .unwrap();
        let result = LogEntry::deserialize_string(&json, None).unwrap();
        assert!(matches!(result, LogEntry::Spec1_0(_)));
    }

    /// Tests that JSON with null-valued parameter fields (e.g. "updateKeys": null)
    /// is detected as the pre-ratification Spec1_0Pre variant rather than Spec1_0.
    /// Expected: Returns Ok with a LogEntry::Spec1_0Pre variant.
    /// This matters because the pre-ratified spec used JSON nulls instead of empty
    /// arrays/objects; distinguishing the two ensures backward compatibility with
    /// DIDs created before the spec was finalized.
    #[test]
    fn test_deserialize_detects_pre_version_nulls() {
        // JSON with null values in parameters should trigger Spec1_0Pre
        let json = r#"{"versionId":"1-abc","versionTime":"2024-01-01T00:00:00Z","parameters":{"method":"did:webvh:1.0","scid":"test","updateKeys":null},"state":{}}"#;
        let result = LogEntry::deserialize_string(json, None).unwrap();
        assert!(matches!(result, LogEntry::Spec1_0Pre(_)));
    }

    // ===== from_string_to_known_version() tests =====

    /// Tests that from_string_to_known_version correctly parses a string as
    /// the Spec1_0 variant when Version::V1_0 is explicitly specified.
    /// Expected: Returns Ok with a LogEntry::Spec1_0 variant.
    /// This matters because when the version is already known (e.g. from a
    /// previous log entry), skipping auto-detection is more efficient and avoids
    /// ambiguity.
    #[test]
    fn test_from_string_v1_0() {
        let json = serde_json::to_string(&LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({}),
            proof: vec![],
        }))
        .unwrap();
        let result = LogEntry::from_string_to_known_version(&json, Version::V1_0).unwrap();
        assert!(matches!(result, LogEntry::Spec1_0(_)));
    }

    /// Tests that from_string_to_known_version correctly parses a string with
    /// null-valued parameters as the Spec1_0Pre variant when Version::V1_0Pre
    /// is explicitly specified.
    /// Expected: Returns Ok with a LogEntry::Spec1_0Pre variant.
    /// This matters because pre-ratified log entries use a different serialization
    /// format (nulls vs empty collections) and must be parsed with the correct
    /// deserializer to avoid data loss.
    #[test]
    fn test_from_string_v1_0_pre() {
        // Spec1_0Pre uses null serialization, construct manually
        let json = r#"{"versionId":"1-abc","versionTime":"2024-01-01T00:00:00Z","parameters":{"method":"did:webvh:1.0","scid":"test","updateKeys":null,"nextKeyHashes":null,"witness":null,"watchers":null,"deactivated":null,"ttl":null},"state":{}}"#;
        let result = LogEntry::from_string_to_known_version(json, Version::V1_0Pre).unwrap();
        assert!(matches!(result, LogEntry::Spec1_0Pre(_)));
    }

    // ===== get_did_document() tests =====

    /// Tests that get_did_document adds implicit services (whois, files) alongside
    /// any explicit services defined in the DID document state.
    /// Expected: The returned document contains 3 services (1 custom + 2 implicit).
    /// This matters because the WebVH spec requires certain implied services to be
    /// present in the resolved DID document even when they are not stored in the
    /// log entry state.
    #[test]
    fn test_get_did_document_with_services() {
        let entry = LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({
                "id": "did:webvh:scid123:example.com",
                "service": [{
                    "id": "did:webvh:scid123:example.com#custom",
                    "type": "Custom",
                    "serviceEndpoint": "https://example.com"
                }]
            }),
            proof: vec![],
        });
        let doc = entry.get_did_document().unwrap();
        let services = doc["service"].as_array().unwrap();
        // Should have original + whois + files = 3
        assert_eq!(services.len(), 3);
    }

    /// Tests that get_did_document returns an error when the DID document state
    /// is missing the required "id" field.
    /// Expected: Returns an error referencing the missing "id".
    /// This matters because the DID document id is essential for constructing
    /// implied service endpoints; without it, the document cannot be resolved.
    #[test]
    fn test_get_did_document_missing_id_error() {
        let entry = LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({"noId": true}),
            proof: vec![],
        });
        let err = entry.get_did_document().unwrap_err();
        assert!(err.to_string().contains("id"));
    }

    // ===== save_to_file() and generate_log_entry_hash() tests =====

    /// Tests that a log entry can be saved to a JSONL file and loaded back with
    /// identical content, verifying the file I/O round-trip.
    /// Expected: The loaded entry has the same versionId and exactly one entry.
    /// This matters because the DID log file is the persistent representation of
    /// all version history; data must survive serialization without corruption.
    #[test]
    fn test_save_and_load_roundtrip() {
        let entry = LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({"id": "did:webvh:scid:example.com"}),
            proof: vec![],
        });
        let unique_name = format!(
            "didwebvh_test_save_roundtrip_{}.jsonl",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique_name);
        let path_str = path.to_str().unwrap();
        entry.save_to_file(path_str).unwrap();
        let loaded = LogEntry::load_from_file(path_str).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].get_version_id(), "1-abc");
        let _ = std::fs::remove_file(path);
    }

    /// Repeated hash calls on the same value are stable — trivial idempotence.
    #[test]
    fn test_generate_hash_deterministic() {
        let entry = LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({"id": "did:webvh:scid:example.com"}),
            proof: vec![],
        });
        let hash1 = entry.generate_log_entry_hash().unwrap();
        let hash2 = entry.generate_log_entry_hash().unwrap();
        assert_eq!(hash1, hash2);
    }

    // ===== JCS canonicalisation guarantees =====
    //
    // These tests pin down the two halves of RFC 8785's canonical form on the
    // surface that matters most for didwebvh — the `service` block in
    // `state`:
    //
    //   1. Object-key ORDER is normalised (sorted) — different key
    //      insertion orders MUST produce the same hash.
    //   2. Array-element ORDER is preserved — different service ordering
    //      MUST produce different hashes.
    //
    // If either of these regresses (e.g. someone swaps the canonicalizer
    // crate or accidentally pre-sorts arrays), the entry hash and SCID will
    // silently diverge from every other didwebvh implementation. Catching
    // that here is much cheaper than catching it via a failed interop test.

    /// JCS sorts object keys: two service blocks whose object-keys are in
    /// different insertion order MUST hash identically. Inputs are built as
    /// raw JSON strings (not via `json!`) because `serde_json::Value` already
    /// pre-sorts via its `BTreeMap` backing — going through string parsing
    /// keeps the test honest about what the canonicalizer is doing.
    #[test]
    fn test_jcs_sorts_service_object_keys() {
        // r##"..."## (double-#) so the JSON `"#a"` doesn't terminate the raw string.
        let state_a: serde_json::Value = serde_json::from_str(
            r##"{
                "id": "did:webvh:scid:example.com",
                "service": [
                    {"id": "#a", "type": "X", "serviceEndpoint": "https://a"}
                ]
            }"##,
        )
        .unwrap();
        let state_b: serde_json::Value = serde_json::from_str(
            r##"{
                "service": [
                    {"serviceEndpoint": "https://a", "type": "X", "id": "#a"}
                ],
                "id": "did:webvh:scid:example.com"
            }"##,
        )
        .unwrap();

        let now = SystemTime::now();
        let mk = |state| {
            LogEntry::Spec1_0(LogEntry1_0 {
                version_id: "1-abc".to_string(),
                version_time: ts(now),
                parameters: Parameters1_0::default(),
                state,
                proof: vec![],
            })
        };

        assert_eq!(
            mk(state_a).generate_log_entry_hash().unwrap(),
            mk(state_b).generate_log_entry_hash().unwrap(),
            "JCS must sort object keys — key insertion order must not affect hash",
        );
    }

    /// JCS preserves array order: swapping two services in the `service`
    /// array MUST change the hash. RFC 8785 §3.2.4 says array order is
    /// preserved, so different orderings are different documents and must
    /// hash differently.
    #[test]
    fn test_jcs_preserves_service_array_order() {
        let svc_a = json!({"id": "#a", "type": "X", "serviceEndpoint": "https://a"});
        let svc_b = json!({"id": "#b", "type": "Y", "serviceEndpoint": "https://b"});

        let now = SystemTime::now();
        let mk = |services: Vec<serde_json::Value>| {
            LogEntry::Spec1_0(LogEntry1_0 {
                version_id: "1-abc".to_string(),
                version_time: ts(now),
                parameters: Parameters1_0::default(),
                state: json!({
                    "id": "did:webvh:scid:example.com",
                    "service": services,
                }),
                proof: vec![],
            })
        };

        let hash_ab = mk(vec![svc_a.clone(), svc_b.clone()])
            .generate_log_entry_hash()
            .unwrap();
        let hash_ba = mk(vec![svc_b, svc_a]).generate_log_entry_hash().unwrap();

        assert_ne!(
            hash_ab, hash_ba,
            "JCS preserves array order — swapping services must change the hash",
        );
    }

    /// Top-level array order matters too (e.g. `verificationMethod`,
    /// `authentication`, `updateKeys` in parameters). Same property as
    /// services but worth pinning down independently because these are
    /// strongly-typed `Vec` fields rather than raw JSON arrays.
    #[test]
    fn test_jcs_preserves_authentication_array_order() {
        let now = SystemTime::now();
        let mk = |refs: Vec<&str>| {
            LogEntry::Spec1_0(LogEntry1_0 {
                version_id: "1-abc".to_string(),
                version_time: ts(now),
                parameters: Parameters1_0::default(),
                state: json!({
                    "id": "did:webvh:scid:example.com",
                    "authentication": refs,
                }),
                proof: vec![],
            })
        };

        let hash_ab = mk(vec!["#k1", "#k2"]).generate_log_entry_hash().unwrap();
        let hash_ba = mk(vec!["#k2", "#k1"]).generate_log_entry_hash().unwrap();

        assert_ne!(hash_ab, hash_ba);
    }

    /// `get_did_document()` must NOT mutate the LogEntry. After calling it,
    /// the LogEntry's stored `state` must be unchanged (no implicit services
    /// folded in) and `generate_log_entry_hash()` must return the same value
    /// as before the call. This is the core hash-chain safety invariant: if
    /// `get_did_document()` ever mutated `state` in-place, every subsequent
    /// signature and version hash would diverge from every other
    /// implementation.
    #[test]
    fn test_get_did_document_does_not_affect_hash() {
        let entry = LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({
                "id": "did:webvh:scid123:example.com",
                "service": [
                    {"id": "#custom", "type": "Custom", "serviceEndpoint": "https://example.com"}
                ]
            }),
            proof: vec![],
        });

        let hash_before = entry.generate_log_entry_hash().unwrap();
        let state_before = entry.get_state().clone();

        // Building the resolution-time DID Document MUST be read-only.
        let resolved = entry.get_did_document().unwrap();
        let resolved_services = resolved["service"].as_array().unwrap();
        assert_eq!(
            resolved_services.len(),
            3,
            "resolution adds #files + #whois"
        );

        // The LogEntry itself must be untouched.
        assert_eq!(entry.get_state(), &state_before, "state must not mutate");
        assert_eq!(entry.get_state()["service"].as_array().unwrap().len(), 1);
        assert_eq!(
            entry.generate_log_entry_hash().unwrap(),
            hash_before,
            "hash must not change after get_did_document()",
        );
    }

    // ===== create() tests =====

    /// Tests that attempting to create a new log entry with the pre-ratification
    /// version (V1_0Pre) returns an error.
    /// Expected: Returns an error indicating version must be 1.0 or higher.
    /// This matters because new DIDs must only be created using the ratified spec;
    /// the pre-ratification format exists solely for backward-compatible reading.
    #[test]
    fn test_create_v1_0_pre_error() {
        let result = LogEntry::create(
            "1-test".to_string(),
            ts(SystemTime::now()),
            Parameters::default(),
            json!({}),
            Version::V1_0Pre,
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("1.0 or higher"));
    }

    // ===== parse_version_id_fields() tests =====

    /// Tests that a well-formed versionId string "3-abc123" is correctly split
    /// into the numeric version (3) and the hash component ("abc123").
    /// Expected: Returns (3, "abc123").
    /// This matters because the versionId encodes both the sequence number and
    /// the entry hash; correct parsing is required for version chain validation.
    #[test]
    fn test_parse_version_id_valid() {
        let (num, hash) = parse_version_id_fields("3-abc123").unwrap();
        assert_eq!(num, 3);
        assert_eq!(hash, "abc123");
    }

    /// Tests that a versionId string without a dash separator returns an error.
    /// Expected: Returns an error referencing "versionID" format.
    /// This matters because the "<number>-<hash>" format is mandated by the spec;
    /// strings that do not follow this pattern indicate a corrupted or malformed log.
    #[test]
    fn test_parse_version_id_missing_dash() {
        let err = parse_version_id_fields("noDash").unwrap_err();
        assert!(err.to_string().contains("versionID"));
    }

    /// Tests that a versionId whose numeric portion is not a valid u32 returns
    /// an error.
    /// Expected: Returns an error about failing to parse the version ID.
    /// This matters because the version number must be a positive integer for
    /// sequential ordering of log entries; non-numeric values break chain validation.
    #[test]
    fn test_parse_version_id_non_numeric() {
        let err = parse_version_id_fields("abc-hash").unwrap_err();
        assert!(err.to_string().contains("Failed to parse version ID"));
    }

    // ===== get_webvh_version() test =====

    /// Tests that get_webvh_version correctly reports Version::V1_0 for a
    /// Spec1_0 log entry variant.
    /// Expected: Returns Version::V1_0.
    /// This matters because the version tag determines which serialization rules
    /// and validation logic apply when processing subsequent log entries.
    #[test]
    fn test_get_webvh_version() {
        let entry_1_0 = LogEntry::Spec1_0(LogEntry1_0 {
            version_id: "1-abc".to_string(),
            version_time: ts(SystemTime::now()),
            parameters: Parameters1_0::default(),
            state: json!({}),
            proof: vec![],
        });
        assert_eq!(entry_1_0.get_webvh_version(), Version::V1_0);
    }
}
