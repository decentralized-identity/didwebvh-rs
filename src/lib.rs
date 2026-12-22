/*!
 *   DID method for Web with Verifiable History
 *   See [WebVH Spec](https://identity.foundation/didwebvh/v1.0)
 */
#![warn(missing_docs)]

use crate::{
    log_entry::{LogEntry, LogEntryMethods, MetaData},
    log_entry_state::{LogEntryState, LogEntryValidationStatus},
    parameters::Parameters,
    witness::proofs::WitnessProofCollection,
};
use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_time::Rfc3339Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fmt, sync::Arc};
use thiserror::Error;
use tracing::debug;

/// Hand-written `arbitrary::Arbitrary` impls for the log-entry types, whose
/// foreign-typed fields (`Rfc3339Timestamp`, `serde_json::Value`,
/// `DataIntegrityProof`) can't be derived through. Gated behind the
/// `arbitrary` feature; see the `fuzz/` crate and issue #44.
#[cfg(feature = "arbitrary")]
mod arbitrary_impls;
/// Shared utilities for CLI interactive flows, gated behind the `cli` feature.
#[cfg(feature = "cli")]
pub(crate) mod cli_common;
/// Interactive CLI flow for creating a new DID, gated behind the `cli` feature.
#[cfg(feature = "cli")]
pub mod cli_create;
/// Interactive CLI flow for updating an existing DID, gated behind the `cli` feature.
#[cfg(feature = "cli")]
pub mod cli_update;
pub mod create;
/// `did:key` helpers used by tests, examples and the interactive CLI.
pub mod did_key;
pub mod did_web;
pub(crate) mod heartbeat;
pub mod host_policy;
pub(crate) mod key_auth;
pub mod log_entry;
/// Manages per-entry validation state during DID log processing.
pub mod log_entry_state;
pub mod multibase_type;
pub mod parameters;
pub mod prelude;
pub mod resolve;
pub mod update;
/// Parsing and conversion of `did:webvh` URLs and HTTP URLs.
pub mod url;
pub(crate) mod v2_did;
pub mod validate;
pub mod witness;

pub use multibase_type::Multibase;
pub use validate::{TruncationReason, ValidationReport};

#[cfg(test)]
pub(crate) mod test_utils;

// `pub(crate)` re-exports for items that are used widely across this crate's
// internal modules but are NOT part of the stable top-level public API.
// Downstream consumers should reach for `didwebvh_rs::prelude::*` (or depend
// on the source crates directly) so they control their own version skew.
//
// # Security note for Signer implementors
//
// If your [`Signer`] implementation holds key material in memory (rather than
// delegating to an HSM/KMS), consider zeroizing sensitive buffers on drop
// (e.g. via the `zeroize` crate) to limit exposure of secrets in memory.
pub(crate) use affinidi_data_integrity::signer::Signer;
#[cfg(feature = "cli")]
pub(crate) use affinidi_secrets_resolver::secrets::KeyType;
pub(crate) use affinidi_secrets_resolver::secrets::Secret;

/// WebVH Specification supports multiple LogEntry versions in the same DID
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum Version {
    /// Official v1.0 specification
    #[default]
    V1_0,

    /// Pre 1.0 ratification, there was a change in how Parameters were reset
    /// Null values vs. empty arrays
    V1_0Pre,

    /// did:webvh v1.1 — **draft** (decentralized-identity/didwebvh PR #324).
    ///
    /// v1.0 plus post-quantum keys: the ML-DSA-44/65 cryptosuites, for log
    /// entry and witness proofs, and the rule that once an entry has a
    /// post-quantum proof every later entry has one. Everything else,
    /// `updateKeys` and pre-rotation included, is as in v1.0.
    ///
    /// The variant always exists so that code matching on [`Version`]
    /// compiles the same with and without the `experimental-pqc` feature,
    /// but without the feature `did:webvh:1.1` does not parse
    /// ([`Version::try_from`] fails) and no 1.1 entry is created or accepted.
    V1_1,

    /// did:webvh v2.0 — **draft** (v2.0-alpha plus the open
    /// decentralized-identity/didwebvh PRs #316, #318, #319, #320, #321 and
    /// #329).
    ///
    /// Keeps the v1.1 cryptosuites and removes `updateKeys`: the keys that
    /// sign the first entry are bound into the SCID, and every later key is
    /// authorized by its hash in the active `nextKeyHashes`. Also: witnesses
    /// identified by key hash, no implicit `#files` / `#whois` services,
    /// ASCII (A-label) domain names or public IP addresses, an optional
    /// `state` in entries that don't change the DID document, the `heartbeat`
    /// parameter, and a limit on witness proofs per entry. Like
    /// [`Self::V1_1`], it only parses with its feature, `experimental-v2_0`.
    V2_0,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Version::V1_0 => write!(f, "did:webvh:1.0"),
            Version::V1_0Pre => write!(f, "did:webvh:1.0"),
            Version::V1_1 => write!(f, "did:webvh:1.1"),
            Version::V2_0 => write!(f, "did:webvh:2.0"),
        }
    }
}

impl TryFrom<&str> for Version {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "did:webvh:1.0" => Ok(Version::V1_0),
            #[cfg(feature = "experimental-pqc")]
            "did:webvh:1.1" => Ok(Version::V1_1),
            #[cfg(not(feature = "experimental-pqc"))]
            "did:webvh:1.1" => Err("did:webvh:1.1 is not supported by this build (enable the \
                 `experimental-pqc` feature)"
                .to_string()),
            #[cfg(feature = "experimental-v2_0")]
            "did:webvh:2.0" => Ok(Version::V2_0),
            #[cfg(not(feature = "experimental-v2_0"))]
            "did:webvh:2.0" => Err("did:webvh:2.0 is not supported by this build (enable the \
                 `experimental-v2_0` feature)"
                .to_string()),
            _ => Err(format!("Invalid WebVH Version: {value}")),
        }
    }
}

impl Version {
    /// Turns the Version to a number so we can compare for version control
    pub(crate) fn as_f32(&self) -> f32 {
        match self {
            Version::V1_0Pre => 1.0, // Considered to be 1.0
            Version::V1_0 => 1.0,
            Version::V1_1 => 1.1,
            Version::V2_0 => 2.0,
        }
    }

    /// Does this build support creating and verifying entries of this
    /// version? `V1_1` needs the `experimental-pqc` feature and `V2_0`
    /// needs `experimental-v2_0`.
    pub fn is_supported(&self) -> bool {
        match self {
            Version::V1_0 | Version::V1_0Pre => true,
            Version::V1_1 => cfg!(feature = "experimental-pqc"),
            Version::V2_0 => cfg!(feature = "experimental-v2_0"),
        }
    }

    /// Errors unless [`Self::is_supported`].
    pub(crate) fn ensure_supported(&self) -> Result<(), DIDWebVHError> {
        if self.is_supported() {
            Ok(())
        } else {
            Err(DIDWebVHError::LogEntryError(format!(
                "{self} is not supported by this build (enable the `experimental-{}` feature)",
                if *self == Version::V2_0 {
                    "v2_0"
                } else {
                    "pqc"
                }
            )))
        }
    }

    /// Every cryptosuite a log-entry or witness proof may use under this
    /// version (see [`Self::suite_for_key`] for which key type takes which).
    pub fn permitted_suites(&self) -> Vec<affinidi_data_integrity::crypto_suites::CryptoSuite> {
        use affinidi_data_integrity::crypto_suites::CryptoSuite;
        #[cfg(feature = "experimental-pqc")]
        if self.is_v1_1_or_later() {
            return vec![
                CryptoSuite::EddsaJcs2022,
                CryptoSuite::MlDsa44Jcs2024,
                CryptoSuite::MlDsa65Jcs2024,
            ];
        }
        vec![CryptoSuite::EddsaJcs2022]
    }

    /// The cryptosuite a proof signed by a key of `key_type` must use under
    /// this version, for log-entry and witness proofs alike, or `None` when
    /// this version permits no proof by that key type.
    ///
    /// | version       | key type  | cryptosuite        |
    /// |---------------|-----------|--------------------|
    /// | 1.0           | Ed25519   | `eddsa-jcs-2022`   |
    /// | 1.1 and later | Ed25519   | `eddsa-jcs-2022`   |
    /// | 1.1 and later | ML-DSA-44 | `mldsa44-jcs-2024` |
    /// | 1.1 and later | ML-DSA-65 | `mldsa65-jcs-2024` |
    ///
    /// The drafts reserve `mldsa87-jcs-2024` as *pending* (not yet defined by
    /// the W3C Quantum-Resistant Cryptosuites draft) and require resolvers to
    /// reject it until it is; SLH-DSA is not listed. RDFC suites are never
    /// permitted: didwebvh mandates JCS.
    pub fn suite_for_key(
        &self,
        key_type: affinidi_secrets_resolver::secrets::KeyType,
    ) -> Option<affinidi_data_integrity::crypto_suites::CryptoSuite> {
        use affinidi_data_integrity::crypto_suites::CryptoSuite;
        use affinidi_secrets_resolver::secrets::KeyType;
        match key_type {
            KeyType::Ed25519 => Some(CryptoSuite::EddsaJcs2022),
            #[cfg(feature = "experimental-pqc")]
            KeyType::MlDsa44 if self.is_v1_1_or_later() => Some(CryptoSuite::MlDsa44Jcs2024),
            #[cfg(feature = "experimental-pqc")]
            KeyType::MlDsa65 if self.is_v1_1_or_later() => Some(CryptoSuite::MlDsa65Jcs2024),
            _ => None,
        }
    }

    /// Is this a version with the post-quantum rules did:webvh v1.1 added
    /// (ML-DSA suites, `#vm` verification methods, and the rule that a
    /// post-quantum proof cannot be dropped)?
    pub fn is_v1_1_or_later(&self) -> bool {
        self.as_f32() >= 1.1
    }

    /// Is this a version whose entries follow the v2.0 rules: no
    /// `updateKeys` (the first entry's keys are bound into the SCID, later
    /// ones authorized by `nextKeyHashes`), hashed witness ids, `heartbeat`,
    /// optional `state`, no implicit services?
    pub fn is_v2_0_or_later(&self) -> bool {
        self.as_f32() >= 2.0
    }

    /// Does a DID document resolved from an entry of this version get the
    /// implicit `#files` and `#whois` services? v2.0 dropped them.
    pub fn has_implicit_services(&self) -> bool {
        !self.is_v2_0_or_later()
    }
}

/// Magic string used for first LogEntry
pub const SCID_HOLDER: &str = "{SCID}";

/// A checked signer of a new log entry: its canonical multikey and the
/// cryptosuite its proof must use.
struct SignerKey {
    multikey: String,
    cryptosuite: affinidi_data_integrity::crypto_suites::CryptoSuite,
}

/// Helper to safely get a mutable reference to a JSON object map.
pub(crate) fn ensure_object_mut(
    value: &mut Value,
) -> Result<&mut serde_json::Map<String, Value>, DIDWebVHError> {
    value
        .as_object_mut()
        .ok_or_else(|| DIDWebVHError::DIDError("Expected a JSON object".to_string()))
}

/// Error types for WebVH method
///
/// This enum is `#[non_exhaustive]`: new variants may be added in future
/// minor releases without a breaking change, so downstream `match`
/// expressions must include a wildcard `_ =>` arm.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum DIDWebVHError {
    /// Resolution refused to contact a host that the active
    /// [`host_policy::HostPolicy`] does not allow: a non-public name, or (with
    /// the default native client) a name that resolves to a non-public
    /// address. Raised before any request is sent to that host.
    #[error("BlockedHost: {0}")]
    BlockedHost(String),
    /// The DID has been deactivated and can no longer be resolved.
    #[error("DeactivatedError: {0}")]
    DeactivatedError(String),
    /// A general DID-related error (e.g. invalid query parameters).
    #[error("DIDError: {0}")]
    DIDError(String),
    /// The DID method-specific identifier is malformed or invalid.
    #[error("Invalid method identifier: {0}")]
    InvalidMethodIdentifier(String),
    /// An error occurred while parsing or processing a log entry.
    #[error("LogEntryError: {0}")]
    LogEntryError(String),
    /// A network request failed.
    ///
    /// Consumers can inspect `status_code` to distinguish HTTP-level errors (e.g. 404, 500)
    /// from transport-level failures (where `status_code` is `None`).
    #[error("NetworkError: {message} (url: {url})")]
    NetworkError {
        /// The URL that was being fetched.
        url: String,
        /// HTTP status code, if the server responded.
        status_code: Option<u16>,
        /// Human-readable error description.
        message: String,
    },
    /// The requested DID or log entry version was not found.
    #[error("DID Query NotFound: {0}")]
    NotFound(String),
    /// The HTTP response body exceeds the maximum allowed size.
    #[error(
        "ResponseTooLarge: response from {url} exceeds maximum allowed size of {max_bytes} bytes"
    )]
    ResponseTooLarge {
        /// The URL that was being fetched.
        url: String,
        /// The maximum number of bytes allowed.
        max_bytes: u64,
    },
    /// The requested operation is not yet implemented.
    #[error("NotImplemented: {0}")]
    NotImplemented(String),
    /// A log entry parameters block is invalid or inconsistent.
    #[error("ParametersError: {0}")]
    ParametersError(String),
    /// An error related to the Self-Certifying Identifier (SCID).
    #[error("SCIDError: {0}")]
    SCIDError(String),
    /// A server-side error occurred while processing the DID.
    #[error("ServerError: {0}")]
    ServerError(String),
    /// The DID method is not `did:webvh`.
    #[error("UnsupportedMethod: {0}")]
    UnsupportedMethod(String),
    /// There was an error in validating the DID
    #[error("ValidationError: {0}")]
    ValidationError(String),
    /// An error occurred while working with Witness Proofs
    #[error("WitnessProofError: {0}")]
    WitnessProofError(String),
}

impl DIDWebVHError {
    /// Create a [`DIDWebVHError::ValidationError`] with version context.
    pub fn validation(msg: impl fmt::Display, version: u32) -> Self {
        Self::ValidationError(format!("[version {version}] {msg}"))
    }

    /// Create a [`DIDWebVHError::ParametersError`] with field context.
    pub fn parameter(field: &str, msg: impl fmt::Display) -> Self {
        Self::ParametersError(format!("[{field}] {msg}"))
    }

    /// Create a [`DIDWebVHError::LogEntryError`] with version context.
    pub fn log_entry(msg: impl fmt::Display, version: u32) -> Self {
        Self::LogEntryError(format!("[version {version}] {msg}"))
    }
}

/// The `versionTime` for a new log entry, in whole seconds as it is written.
///
/// The spec requires each entry's `versionTime` to be strictly later than the
/// previous one's, and the log carries whole seconds. A caller-supplied time
/// that is not later is refused here, rather than producing a log that fails
/// validation once it is read back. With no time supplied, the entry is
/// stamped now; if the previous entry already has this second (two entries
/// written back to back, as deactivation does), this waits for the next one.
async fn next_version_time(
    requested: Option<SystemTime>,
    previous: Option<SystemTime>,
) -> Result<Rfc3339Timestamp, DIDWebVHError> {
    let stamp = |time| {
        Rfc3339Timestamp::from_system_time_secs(time)
            .map_err(|e| DIDWebVHError::LogEntryError(format!("versionTime: {e}")))
    };
    let after_previous = |ts: &Rfc3339Timestamp| {
        previous.is_none_or(|previous| {
            affinidi_time::unix_seconds(ts.system_time()) > affinidi_time::unix_seconds(previous)
        })
    };

    if let Some(requested) = requested {
        let ts = stamp(requested)?;
        if !after_previous(&ts) {
            return Err(DIDWebVHError::LogEntryError(format!(
                "versionTime ({ts}) must be later, in whole seconds, than the previous entry's"
            )));
        }
        return Ok(ts);
    }

    let ts = stamp(affinidi_time::now())?;
    if after_previous(&ts) {
        return Ok(ts);
    }
    let next_second = previous
        .map(|p| affinidi_time::unix_seconds(p) + 1)
        .and_then(affinidi_time::from_unix_seconds)
        .ok_or_else(|| DIDWebVHError::LogEntryError("versionTime out of range".to_string()))?;
    wait_until(next_second).await?;
    stamp(affinidi_time::now())
}

/// Sleep until `time`, which is at most about a second away.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
async fn wait_until(time: SystemTime) -> Result<(), DIDWebVHError> {
    if let Ok(wait) = time.duration_since(affinidi_time::now()) {
        tokio::time::sleep(wait).await;
    }
    Ok(())
}

/// No timer is available here without a JavaScript runtime binding, so a
/// second entry within the same second is refused instead of waited for.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[allow(
    clippy::unused_async,
    reason = "keeps the signature of the native version, which awaits a timer"
)]
async fn wait_until(time: SystemTime) -> Result<(), DIDWebVHError> {
    if time > affinidi_time::now() {
        return Err(DIDWebVHError::LogEntryError(
            "the previous log entry has this second's versionTime; create the next entry \
             after the second has passed"
                .to_string(),
        ));
    }
    Ok(())
}

/// When a cached resolution expires. The Unix epoch (already expired) by
/// default; serialized as RFC 3339, as before.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Expiry(#[serde(with = "affinidi_time::serde_rfc3339")] pub(crate) SystemTime);

impl Default for Expiry {
    fn default() -> Self {
        Self(UNIX_EPOCH)
    }
}

/// Information relating to a webvh DID
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct DIDWebVHState {
    pub(crate) log_entries: Vec<LogEntryState>,
    pub(crate) witness_proofs: WitnessProofCollection,

    /// What SCID is this state representing?
    pub(crate) scid: String,

    /// Timestamp of the first LogEntry
    pub(crate) meta_first_ts: String,

    /// Timestamp of the last LogEntry
    pub(crate) meta_last_ts: String,

    /// Timestamp for when this DID will expire and need to be reloaded
    pub(crate) expires: Expiry,

    /// Validated?
    pub(crate) validated: bool,

    /// Deactivated?
    pub(crate) deactivated: bool,

    /// Set when validation found that the DID's v2.0 heartbeat was missed.
    /// Not saved: [`Self::load_state`] leads to a new validation.
    #[serde(skip)]
    pub(crate) withheld: Option<crate::validate::Withheld>,
}

impl DIDWebVHState {
    /// Returns a reference to all log entries.
    pub fn log_entries(&self) -> &[LogEntryState] {
        &self.log_entries
    }

    /// Returns a mutable reference to the log entries.
    pub fn log_entries_mut(&mut self) -> &mut Vec<LogEntryState> {
        &mut self.log_entries
    }

    /// Removes and returns the last log entry, if any.
    pub fn remove_last_log_entry(&mut self) -> Option<LogEntryState> {
        self.log_entries.pop()
    }

    /// Returns a reference to the witness proof collection.
    pub fn witness_proofs(&self) -> &WitnessProofCollection {
        &self.witness_proofs
    }

    /// Returns a mutable reference to the witness proof collection.
    pub fn witness_proofs_mut(&mut self) -> &mut WitnessProofCollection {
        &mut self.witness_proofs
    }

    /// Returns references to both the log entries and the mutable witness proof collection.
    /// This allows simultaneous read access to log entries and write access to witness proofs,
    /// which would otherwise conflict when using separate accessor methods.
    pub fn log_entries_and_witness_proofs_mut(
        &mut self,
    ) -> (&[LogEntryState], &mut WitnessProofCollection) {
        (&self.log_entries, &mut self.witness_proofs)
    }

    /// Sets the witness proof collection.
    pub fn set_witness_proofs(&mut self, proofs: WitnessProofCollection) {
        self.witness_proofs = proofs;
    }

    /// Returns the SCID for this DID.
    pub fn scid(&self) -> &str {
        &self.scid
    }

    /// Returns the timestamp of the first log entry.
    pub fn meta_first_ts(&self) -> &str {
        &self.meta_first_ts
    }

    /// Returns the timestamp of the last log entry.
    pub fn meta_last_ts(&self) -> &str {
        &self.meta_last_ts
    }

    /// Returns the expiration timestamp for cached resolution.
    pub fn expires(&self) -> SystemTime {
        self.expires.0
    }

    /// Returns whether this DID state has been validated.
    pub fn validated(&self) -> bool {
        self.validated
    }

    /// Returns whether this DID has been deactivated.
    pub fn deactivated(&self) -> bool {
        self.deactivated
    }

    /// Returns whether this DID was deactivated by missing its did:webvh v2.0
    /// `heartbeat`. Its earlier versions can still be resolved; there is no
    /// current DID document.
    pub fn heartbeat_missed(&self) -> bool {
        self.withheld.is_some()
    }
}

impl DIDWebVHState {
    /// Assemble an unvalidated state from an in-memory list of [`LogEntry`]s.
    ///
    /// Each entry is wrapped as [`LogEntryValidationStatus::NotValidated`],
    /// mirroring [`load_log_entries_from_file`](Self::load_log_entries_from_file)
    /// but without touching the filesystem. NO WEBVH VALIDATION IS DONE HERE —
    /// call [`validate`](Self::validate) afterwards.
    ///
    /// This is the documented way to drive the verifier from a `Vec<LogEntry>`
    /// (e.g. structure-aware fuzzing — see the `fuzz/` crate and issue #44).
    /// `version_number` is parsed best-effort from each entry's `versionId`;
    /// a malformed id yields `0` rather than failing, so deliberately broken
    /// chains can still be fed to `validate()`.
    pub fn from_log_entries(log_entries: Vec<LogEntry>) -> Self {
        let log_entries = log_entries
            .into_iter()
            .map(|log_entry| {
                let version_number = log_entry
                    .get_version_id_fields()
                    .map(|(num, _)| num)
                    .unwrap_or(0);
                LogEntryState {
                    log_entry,
                    version_number,
                    validation_status: LogEntryValidationStatus::NotValidated,
                    validated_parameters: Parameters::default(),
                }
            })
            .collect();
        DIDWebVHState {
            log_entries,
            ..Default::default()
        }
    }

    /// Convenience method to load LogEntries from a file, will ensure default state is set
    /// NOTE: NO WEBVH VALIDATION IS DONE HERE
    pub fn load_log_entries_from_file(&mut self, file_path: &str) -> Result<(), DIDWebVHError> {
        self.validated = false;
        for log_entry in LogEntry::load_from_file(file_path)? {
            self.log_entries.push(LogEntryState {
                log_entry: log_entry.clone(),
                version_number: log_entry.get_version_id_fields()?.0,
                validation_status: LogEntryValidationStatus::NotValidated,
                validated_parameters: Parameters::default(),
            });
        }
        Ok(())
    }

    /// Convenience method to load WitnessProofs from a file, will ensure default state is set
    /// NOTE: NO WEBVH VALIDATION IS DONE HERE
    /// NOTE: Not all DIDs will have witness proofs, so this is optional
    pub fn load_witness_proofs_from_file(&mut self, file_path: &str) {
        match WitnessProofCollection::read_from_file(file_path) {
            Ok(proofs) => self.witness_proofs = proofs,
            Err(e) => tracing::warn!("Failed to load witness proofs from {}: {}", file_path, e),
        }
    }

    /// Creates a new LogEntry appended to this DID's history.
    ///
    /// Validates that `signing_key` is authorized (via update keys or pre-rotation
    /// hashes), computes the parameter diff against the previous entry, signs the
    /// entry using the provided [`Signer`], and returns the resulting [`LogEntryState`].
    ///
    /// # Arguments
    /// * `version_time` — Timestamp for the entry; defaults to now if `None`.
    /// * `document` — The DID Document as a JSON Value.
    /// * `parameters` — Full parameter set; a diff against the previous entry is computed automatically.
    /// * `signing_key` — Any [`Signer`] implementation (e.g. `Secret`, HSM, KMS).
    pub async fn create_log_entry(
        &mut self,
        version_time: Option<SystemTime>,
        document: &Value,
        parameters: &Parameters,
        signing_key: &dyn Signer,
    ) -> Result<&LogEntryState, DIDWebVHError> {
        self.create_log_entry_with_signers(version_time, document, parameters, &[signing_key])
            .await
    }

    /// [`create_log_entry`](Self::create_log_entry) signed by several keys —
    /// a Data Integrity proof set, one proof per key.
    ///
    /// - **did:webvh v1.0** entries take exactly one signer.
    /// - **did:webvh v1.1 and v2.0** (features `experimental-pqc` and
    ///   `experimental-v2_0`) entries take one or
    ///   more, for example an Ed25519 key and an ML-DSA key. Each
    ///   signer's `verification_method()` must be the one did:key defines for
    ///   its key type: `did:key:<mk>#<mk>` for Ed25519, `did:key:<mk>#vm` for
    ///   ML-DSA, with `<mk>` in its canonical encoding
    ///   (see [`did_key::did_key_verification_method`]).
    /// - Under **v1.1** each signer is authorized as in v1.0, by the active
    ///   `updateKeys`.
    /// - Under **v2.0** the first entry's signers *are* the DID's creators:
    ///   their sorted multikeys are bound into the SCID, and that exact set
    ///   must sign it. On a later entry each signer's hash must be in the
    ///   active `nextKeyHashes` (or, on the entry upgrading a DID from an
    ///   earlier version, as §Upgrading defines).
    /// - A **did:webvh v2.0** entry whose `document` is the one already active
    ///   is published without `state`, which the version makes optional.
    ///
    /// The version is `parameters.method`, else the previous entry's
    /// (`did:webvh:1.0` for a new DID). Set `parameters.method` to
    /// [`Version::V1_1`] or [`Version::V2_0`] to create such a DID or to
    /// upgrade one of an earlier version.
    pub async fn create_log_entry_with_signers(
        &mut self,
        version_time: Option<SystemTime>,
        document: &Value,
        parameters: &Parameters,
        signing_keys: &[&dyn Signer],
    ) -> Result<&LogEntryState, DIDWebVHError> {
        let previous_time = self.log_entries.last().map(|e| e.get_version_time());
        let version_time = next_version_time(version_time, previous_time).await?;
        let last_log_entry = self.log_entries.last();

        // An entry published at or after the heartbeat deadline does not
        // count: the DID is already deactivated, for good.
        if self.withheld.is_some()
            || last_log_entry
                .and_then(LogEntryState::heartbeat_deadline)
                .is_some_and(|deadline| version_time.system_time() >= deadline)
        {
            return Err(DIDWebVHError::DeactivatedError(
                "the DID's heartbeat was missed, so it is deactivated and cannot be updated"
                    .to_string(),
            ));
        }

        // Which version is this entry created under?
        let webvh_version = match last_log_entry {
            Some(last) => {
                let previous_version = last.get_webvh_version();
                let this_version = parameters.method.unwrap_or(previous_version);
                if this_version.as_f32() < previous_version.as_f32() {
                    return Err(DIDWebVHError::LogEntryError(format!(
                        "This LogEntry WebVH Version ({this_version}) must be equal or higher \
                         than the previous LogEntry version ({previous_version})"
                    )));
                }
                this_version
            }
            None => parameters.method.unwrap_or_default(),
        };
        if webvh_version.as_f32() < 1.0 {
            return Err(DIDWebVHError::LogEntryError(
                "WebVH Version must be 1.0 or higher".to_string(),
            ));
        }
        webvh_version.ensure_supported()?;

        // Ensure that the signing keys are valid and authorized
        let signers = if webvh_version.is_v1_1_or_later() {
            Self::check_signing_keys(webvh_version, last_log_entry, parameters, signing_keys)?
        } else {
            let [signing_key] = signing_keys else {
                return Err(DIDWebVHError::LogEntryError(format!(
                    "a {webvh_version} log entry is signed by exactly one key, got {}",
                    signing_keys.len()
                )));
            };
            Self::check_signing_key(last_log_entry, parameters, *signing_key)?;
            let multikey = Self::extract_multibase_from_vm(signing_key.verification_method())?;
            // Refuse a key the version does not permit rather than publish an
            // entry no resolver will accept.
            let suite = webvh_version
                .suite_for_key(signing_key.key_type())
                .ok_or_else(|| {
                    DIDWebVHError::LogEntryError(format!(
                        "{webvh_version} does not permit a {:?} signing key",
                        signing_key.key_type(),
                    ))
                })?;
            vec![SignerKey {
                multikey: key_auth::canonical_or_raw(multikey),
                cryptosuite: suite,
            }]
        };

        // `updateKeys` on a deactivation entry is SHOULD be empty per
        // didwebvh 1.0 §Deactivate, not MUST. Accept any value.

        let mut new_entry = if let Some(last_log_entry) = last_log_entry {
            // Utilizes the previous LogEntry for some info

            debug!(
                "previous.validated parameters: {:#?}",
                last_log_entry.validated_parameters
            );

            let mut parameters = parameters.clone();
            parameters.method = Some(webvh_version);
            let mut entry = LogEntry::create(
                last_log_entry.get_version_id().to_string(),
                version_time.clone(),
                // Only use the difference of the parameters
                parameters.diff(&last_log_entry.validated_parameters)?,
                document.clone(),
                webvh_version,
            )?;
            entry.omit_unchanged_state(&last_log_entry.log_entry);
            entry
        } else {
            // First LogEntry so we need to set up a few things first
            // Ensure SCID field is set correctly
            let mut parameters = parameters.clone();
            parameters.scid = Some(Arc::new(SCID_HOLDER.to_string()));
            parameters.method = Some(webvh_version);
            if webvh_version.is_v2_0_or_later() && parameters.update_keys.is_some() {
                return Err(DIDWebVHError::parameter(
                    "updateKeys",
                    format!(
                        "is not used in {webvh_version}: the keys that sign the first entry \
                         are bound into the SCID"
                    ),
                ));
            }

            // The `versionId` input to the SCID: the literal `{SCID}` in
            // v1.0 and v1.1; in v2.0 the signing key string, which binds the
            // creators' keys into the SCID.
            let scid_version_id = if webvh_version.is_v2_0_or_later() {
                let multikeys: Vec<String> = signers.iter().map(|k| k.multikey.clone()).collect();
                key_auth::signing_key_string(&multikeys)?
            } else {
                SCID_HOLDER.to_string()
            };

            let log_entry = LogEntry::create(
                scid_version_id,
                version_time.clone(),
                parameters,
                document.clone(),
                webvh_version,
            )?;

            // Create the SCID from the first log entry
            let scid = log_entry.generate_first_scid()?;
            //
            // Replace all instances of {SCID} with the actual SCID
            let le_str = serde_json::to_string(&log_entry).map_err(|e| {
                DIDWebVHError::SCIDError(format!(
                    "Couldn't serialize LogEntry to JSON. Reason: {e}",
                ))
            })?;

            let mut entry = LogEntry::from_string_to_known_version(
                &le_str.replace(SCID_HOLDER, &scid),
                webvh_version,
            )?;
            // The SCID is the predecessor versionId of the first entry. (In
            // v1.0 the replacement above already did this.)
            entry.set_version_id(&scid);
            entry
        };

        if let Some(state) = new_entry.published_state() {
            crate::url::check_state_id(webvh_version, state)?;
        }

        // Create the entry hash for this Log Entry
        let entry_hash = new_entry.generate_log_entry_hash().map_err(|e| {
            DIDWebVHError::SCIDError(format!(
                "Couldn't generate entryHash for first LogEntry. Reason: {e}",
            ))
        })?;

        let new_params = new_entry.get_parameters();

        let mut validated_parameters = if let Some(last_entry) = last_log_entry {
            // NOT first LogEntry
            // Increment the version-id
            let current_id = last_entry.get_version_number();
            new_entry.set_version_id(&[&(current_id + 1).to_string(), "-", &entry_hash].concat());
            new_params.validate(Some(&last_entry.validated_parameters))?
        } else {
            // First LogEntry
            new_entry.set_version_id(&["1-", &entry_hash].concat());
            new_params.validate(None)?
        };

        // Used keys and the post-quantum ratchet — refused here, before
        // signing, rather than by the resolver afterwards.
        let signer_multikeys: Vec<String> = signers.iter().map(|k| k.multikey.clone()).collect();
        let has_post_quantum_proof = signers
            .iter()
            .any(|k| key_auth::is_post_quantum_suite(k.cryptosuite));
        validated_parameters.record_proof_keys(
            &new_params,
            &signer_multikeys,
            has_post_quantum_proof,
        )?;

        // Generate the proofs for the log entry. Every proof signs the entry
        // without proofs, so they are made before any is added.
        let mut proofs = Vec::with_capacity(signing_keys.len());
        for (signing_key, signer) in signing_keys.iter().zip(&signers) {
            let options = SignOptions::new().with_cryptosuite(signer.cryptosuite);
            let proof = DataIntegrityProof::sign(&new_entry, *signing_key, options)
                .await
                .map_err(|e| {
                    DIDWebVHError::SCIDError(format!(
                        "Couldn't generate Data Integrity Proof for LogEntry. Reason: {e}"
                    ))
                })?;
            proofs.push(proof);
        }
        for proof in proofs {
            new_entry.add_proof(proof);
        }

        // Only now that the entry is complete does this state change.
        if last_log_entry.is_some() {
            self.meta_last_ts = new_entry.get_version_time_string();
        } else {
            let scid = new_entry
                .get_scid()
                .ok_or_else(|| {
                    DIDWebVHError::LogEntryError("First LogEntry does not have a SCID!".to_string())
                })?
                .to_string();
            self.meta_first_ts = new_entry.get_version_time_string().to_string();
            self.meta_last_ts = self.meta_first_ts.clone();
            self.scid = scid;
        }

        let id_number = new_entry.get_version_id_fields()?.0;

        self.log_entries.push(LogEntryState {
            log_entry: new_entry,
            version_number: id_number,
            validation_status: LogEntryValidationStatus::Ok,
            validated_parameters,
        });

        self.log_entries.last().ok_or_else(|| {
            DIDWebVHError::LogEntryError(
                "INTERNAL Error. Successfully created LogEntry, but can not find it!".to_string(),
            )
        })
    }

    /// Checks the signers of a did:webvh v1.1 or v2.0 entry and returns their
    /// canonical multikeys and cryptosuites. See
    /// [`Self::create_log_entry_with_signers`] for the rules.
    fn check_signing_keys(
        webvh_version: Version,
        previous_log_entry: Option<&LogEntryState>,
        parameters: &Parameters,
        signing_keys: &[&dyn Signer],
    ) -> Result<Vec<SignerKey>, DIDWebVHError> {
        if signing_keys.is_empty() {
            return Err(DIDWebVHError::LogEntryError(format!(
                "a {webvh_version} log entry needs at least one signing key"
            )));
        }
        let mut signers: Vec<SignerKey> = Vec::with_capacity(signing_keys.len());
        for signing_key in signing_keys {
            let vm = signing_key.verification_method();
            let key = key_auth::ProofKey::from_verification_method(vm).map_err(|e| {
                DIDWebVHError::LogEntryError(format!("signing key ({vm}) is not usable: {e}"))
            })?;
            let Some(suite) = webvh_version.suite_for_key(key.key_type) else {
                return Err(DIDWebVHError::LogEntryError(format!(
                    "{webvh_version} does not permit a {:?} signing key (it permits Ed25519, \
                     ML-DSA-44 and ML-DSA-65)",
                    key.key_type
                )));
            };
            key.require_canonical().map_err(|e| {
                DIDWebVHError::LogEntryError(format!(
                    "{e}. Generate the key with did_key::generate_did_key_canonical, or set the \
                     signer's id from Secret::get_public_multikey"
                ))
            })?;
            if signers.iter().any(|s| s.multikey == key.multikey) {
                return Err(DIDWebVHError::LogEntryError(
                    "the same key is given twice; a key signs at most one proof of an entry"
                        .to_string(),
                ));
            }
            if !webvh_version.is_v2_0_or_later() {
                // v1.1 authorizes keys as v1.0 does, through `updateKeys`.
                Self::check_signing_key(previous_log_entry, parameters, *signing_key)?;
            }
            signers.push(SignerKey {
                multikey: key.multikey,
                cryptosuite: suite,
            });
        }
        if webvh_version.is_v2_0_or_later()
            && let Some(previous) = previous_log_entry
        {
            let multikeys: Vec<String> = signers.iter().map(|k| k.multikey.clone()).collect();
            LogEntry::authorize_v2_0_keys(
                webvh_version,
                &previous.validated_parameters,
                &multikeys,
            )
            .map_err(|e| DIDWebVHError::ParametersError(e.to_string()))?;
        }
        Ok(signers)
    }

    /// Shortens the last entry's proofs (did:webvh v2.0): each one
    /// signed by a key that an earlier entry's proof already names gets the
    /// 46-character hash of that key (`verificationHash`) in place of its
    /// `verificationMethod`. Returns how many proofs changed.
    ///
    /// This only pays off for ML-DSA keys, whose `verificationMethod` is about
    /// 1,750 to 2,600 characters. The entry's signature, hash and versionId
    /// stay the same.
    pub fn shorten_last_proofs(&mut self) -> usize {
        let [.., previous, last] = self.log_entries.as_mut_slice() else {
            return 0;
        };
        if !last.get_webvh_version().is_v2_0_or_later() {
            return 0;
        }
        let revealed = &previous.validated_parameters.key_history;
        let mut proofs = last.log_entry.get_proofs().to_vec();
        let mut changed = 0;
        for proof in &mut proofs {
            let Ok(multikey) = key_auth::did_key_multikey(&proof.verification_method) else {
                continue; // already shortened
            };
            let hash = key_auth::key_hash(multikey);
            if revealed.revealed(&hash) == Some(multikey) {
                proof.verification_method = key_auth::verification_hash_marker(&hash);
                changed += 1;
            }
        }
        last.log_entry.clear_proofs();
        for proof in proofs {
            last.log_entry.add_proof(proof);
        }
        changed
    }

    /// Gets a specific LogEntry based on versionId, versionTime, or versionNumber
    /// Only one parameter should be set (mutual exclusivity enforced at parse time)
    ///
    /// If the DID's v2.0 `heartbeat` was missed, asking for a time at or after
    /// the deadline, or for an entry published after it, gives an entry with
    /// no DID document: see [`LogEntry::is_withheld`].
    pub fn get_specific_log_entry(
        &self,
        version_id: Option<&str>,
        version_time: Option<SystemTime>,
        version_number: Option<u32>,
    ) -> Result<&LogEntryState, DIDWebVHError> {
        if let Some(version_id) = version_id {
            for log_entry in self.log_entries.iter() {
                if log_entry.get_version_id() == version_id {
                    return Ok(log_entry);
                }
            }
            if let Some(withheld) = &self.withheld
                && withheld.late_entries.iter().any(|(id, _)| id == version_id)
            {
                return Ok(&withheld.entry);
            }
            return Err(DIDWebVHError::NotFound(format!(
                "No matching log entry for versionId={version_id}",
            )));
        }

        if let Some(version_number) = version_number {
            for log_entry in self.log_entries.iter() {
                if log_entry.get_version_number() == version_number {
                    return Ok(log_entry);
                }
            }
            if let Some(withheld) = &self.withheld
                && withheld
                    .late_entries
                    .iter()
                    .any(|(_, number)| *number == version_number)
            {
                return Ok(&withheld.entry);
            }
            return Err(DIDWebVHError::NotFound(format!(
                "No matching log entry for versionNumber={version_number}",
            )));
        }

        if let Some(version_time) = version_time {
            if let Some(withheld) = &self.withheld
                && version_time >= withheld.deadline
            {
                return Ok(&withheld.entry);
            }
            let mut found = None;
            for log_entry in self.log_entries.iter() {
                if log_entry.get_version_time() <= version_time {
                    found = Some(log_entry);
                } else {
                    break;
                }
            }
            if let Some(found) = found {
                return Ok(found);
            }
            return Err(DIDWebVHError::NotFound(format!(
                "No matching log entry for versionTime={}",
                affinidi_time::format_rfc3339(version_time)
                    .unwrap_or_else(|_| format!("{version_time:?}")),
            )));
        }

        Err(DIDWebVHError::NotFound(
            "No query parameter specified (versionId, versionTime, or versionNumber)".to_string(),
        ))
    }

    /// Creates a MetaData struct from a validated LogEntryState
    pub fn generate_meta_data(&self, log_entry: &LogEntryState) -> MetaData {
        MetaData {
            version_id: log_entry.get_version_id().to_string(),
            version_number: log_entry.version_number,
            version_time: log_entry.get_version_time_string().to_string(),
            created: self.meta_first_ts.clone(),
            updated: self.meta_last_ts.clone(),
            scid: self.scid.clone(),
            portable: log_entry.validated_parameters.portable.unwrap_or(false),
            deactivated: self.deactivated,
            witness: log_entry
                .validated_parameters
                .active_witness
                .as_deref()
                .cloned(),
            watchers: log_entry.validated_parameters.watchers.as_deref().cloned(),
            updatable: !self.deactivated && log_entry.validated_parameters.is_updatable(),
            heartbeat: log_entry.validated_parameters.heartbeat.as_deref().cloned(),
        }
    }

    // -----------------------------------------------------------------------
    // Convenience API
    // -----------------------------------------------------------------------

    /// Returns a clone of the current parameters from the last log entry.
    fn current_parameters(&self) -> Result<Parameters, DIDWebVHError> {
        self.log_entries
            .last()
            .map(|e| e.validated_parameters.clone())
            .ok_or_else(|| DIDWebVHError::LogEntryError("No log entries exist".to_string()))
    }

    /// Returns a clone of the current DID Document from the last log entry.
    fn current_document(&self) -> Result<Value, DIDWebVHError> {
        self.log_entries
            .last()
            .map(|e| e.get_state().clone())
            .ok_or_else(|| DIDWebVHError::LogEntryError("No log entries exist".to_string()))
    }

    /// Update the DID document, creating a new log entry.
    ///
    /// This is a convenience wrapper around [`create_log_entry()`](Self::create_log_entry)
    /// that reuses the current parameters and only changes the document.
    pub async fn update_document(
        &mut self,
        document: Value,
        signing_key: &dyn Signer,
    ) -> Result<&LogEntryState, DIDWebVHError> {
        let params = self.current_parameters()?;
        self.create_log_entry(None, &document, &params, signing_key)
            .await
    }

    /// Rotate the DID's update keys, creating a new log entry.
    ///
    /// The current document is preserved; only the `update_keys` parameter changes.
    ///
    /// did:webvh v1.0 and v1.1 only: v2.0 has no `updateKeys` — use
    /// [`rotate_next_key_hashes`](Self::rotate_next_key_hashes).
    pub async fn rotate_keys(
        &mut self,
        new_keys: Vec<Multibase>,
        signing_key: &dyn Signer,
    ) -> Result<&LogEntryState, DIDWebVHError> {
        let mut params = self.current_parameters()?;
        let doc = self.current_document()?;
        params.update_keys = Some(Arc::new(new_keys));
        self.create_log_entry(None, &doc, &params, signing_key)
            .await
    }

    /// Commit to the keys that may sign the next entries of a did:webvh
    /// v2.0 DID, creating a new log entry signed by `signing_keys`.
    ///
    /// `new_hashes` are `nextKeyHashes` values (see
    /// `Secret::get_public_multikey_hash`). None may be the hash of a key
    /// that has already signed an entry. Once this entry is published, keys
    /// not in `new_hashes` can never sign again.
    pub async fn rotate_next_key_hashes(
        &mut self,
        new_hashes: Vec<Multibase>,
        signing_keys: &[&dyn Signer],
    ) -> Result<&LogEntryState, DIDWebVHError> {
        let mut params = self.current_parameters()?;
        let doc = self.current_document()?;
        params.next_key_hashes = Some(Arc::new(new_hashes));
        self.create_log_entry_with_signers(None, &doc, &params, signing_keys)
            .await
    }

    /// Upgrade a DID to a later did:webvh version, creating the upgrading
    /// entry. The SCID does not change.
    ///
    /// - The signers must be authorized under the rules of the version the DID
    ///   is leaving: in the active `updateKeys`, or — if pre-rotation is
    ///   active — hashed in the active `nextKeyHashes`.
    /// - **To v1.1** `updateKeys` stays. If pre-rotation is active, the
    ///   signers become the entry's `updateKeys` and `next_key_hashes` is
    ///   required. To authorize an ML-DSA key from the next entry on, commit
    ///   to its hash here, or without pre-rotation set `updateKeys` in the
    ///   same entry with [`UpdateDIDConfig`](update::UpdateDIDConfig)
    ///   (`method` and `update_keys`).
    /// - **To v2.0** `updateKeys` is dropped, and `next_key_hashes` commits to
    ///   the keys that may sign the following entries. It is required
    ///   (non-empty) when pre-rotation was not active, and may be `None` to
    ///   keep the `nextKeyHashes` in force otherwise.
    ///
    /// Witnesses are kept as they are. Before upgrading to v2.0, remove
    /// superseded proofs from `did-witness.json`: v2.0 allows an entry no
    /// more proofs than it has witnesses.
    pub async fn upgrade_to(
        &mut self,
        version: Version,
        next_key_hashes: Option<Vec<Multibase>>,
        signing_keys: &[&dyn Signer],
    ) -> Result<&LogEntryState, DIDWebVHError> {
        let mut params = self.current_parameters()?;
        let doc = self.current_document()?;
        params.method = Some(version);
        if version.is_v2_0_or_later() {
            params.update_keys = None;
            params.pre_rotation_active = false;
        } else if params.pre_rotation_active {
            let keys = signing_keys
                .iter()
                .map(|k| Self::extract_multibase_from_vm(k.verification_method()))
                .map(|k| k.map(Multibase::new))
                .collect::<Result<_, _>>()?;
            params.update_keys = Some(Arc::new(keys));
        }
        if let Some(hashes) = next_key_hashes {
            params.next_key_hashes = Some(Arc::new(hashes));
        }
        self.create_log_entry_with_signers(None, &doc, &params, signing_keys)
            .await
    }

    /// Deactivate the DID, creating a final log entry.
    ///
    /// Sets `deactivated: true` and clears `update_keys`, matching the
    /// SHOULD recommendation in didwebvh 1.0 §Deactivate. The resolver
    /// accepts deactivation entries with non-empty `update_keys` too, but
    /// this writer takes the recommended path. For did:webvh v2.0, which
    /// has no `updateKeys`, it sets `nextKeyHashes` to `[]` instead, so no
    /// key can sign a later entry.
    pub async fn deactivate(
        &mut self,
        signing_key: &dyn Signer,
    ) -> Result<&LogEntryState, DIDWebVHError> {
        self.deactivate_with_signers(&[signing_key]).await
    }

    /// [`deactivate`](Self::deactivate) signed by several keys (a did:webvh
    /// v1.1 or v2.0 proof set).
    pub async fn deactivate_with_signers(
        &mut self,
        signing_keys: &[&dyn Signer],
    ) -> Result<&LogEntryState, DIDWebVHError> {
        let mut params = self.current_parameters()?;
        let doc = self.current_document()?;
        params.deactivated = Some(true);
        if params.method.unwrap_or_default().is_v2_0_or_later() {
            params.next_key_hashes = Some(Arc::new(vec![]));
        } else {
            params.update_keys = Some(Arc::new(vec![]));
        }
        self.create_log_entry_with_signers(None, &doc, &params, signing_keys)
            .await
    }

    // -----------------------------------------------------------------------
    // Cache serialization
    // -----------------------------------------------------------------------

    /// Serialize this state to a JSON file for offline caching.
    ///
    /// **Note:** Loaded state should be re-validated via [`resolve()`](Self::resolve) or
    /// [`resolve_file()`](Self::resolve_file) before use, because computed fields like
    /// `active_update_keys` use `#[serde(skip)]` and will be at their defaults after
    /// deserialization.
    pub fn save_state(&self, path: &str) -> Result<(), DIDWebVHError> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| DIDWebVHError::DIDError(format!("Failed to serialize state: {e}")))?;
        std::fs::write(path, json)
            .map_err(|e| DIDWebVHError::DIDError(format!("Failed to write state to {path}: {e}")))
    }

    /// Load state from a JSON file previously saved with [`save_state()`](Self::save_state).
    ///
    /// **Important:** The loaded state has `validated = false` and every entry marked as
    /// not validated, because the file may have been changed and the computed fields
    /// (`active_update_keys`, `active_witness`, ...) are not in it. Call
    /// [`validate()`](Self::validate) or re-resolve before relying on the loaded state.
    pub fn load_state(path: &str) -> Result<Self, DIDWebVHError> {
        let json = std::fs::read_to_string(path).map_err(|e| {
            DIDWebVHError::DIDError(format!("Failed to read state from {path}: {e}"))
        })?;
        let mut state: Self = serde_json::from_str(&json)
            .map_err(|e| DIDWebVHError::DIDError(format!("Failed to deserialize state: {e}")))?;
        state.validated = false;
        for entry in &mut state.log_entries {
            entry.validation_status = LogEntryValidationStatus::NotValidated;
        }
        Ok(state)
    }

    /// Extract the multibase key a did:key verification method names, from
    /// the DID (not the fragment, which is `vm` for ML-DSA / SLH-DSA).
    /// E.g. `"did:key:z6Mk...#z6Mk..."` → `"z6Mk..."`, `"did:key:u...#vm"` →
    /// `"u..."`.
    fn extract_multibase_from_vm(vm: &str) -> Result<&str, DIDWebVHError> {
        crate::did_key::vm_multikey(vm).map_err(|e| {
            DIDWebVHError::LogEntryError(format!(
                "verification_method '{vm}' must be a did:key verification method: {e}"
            ))
        })
    }

    /// Validates that `signing_key` is authorized to sign a log entry.
    ///
    /// The authorization check depends on the DID state:
    ///
    /// - **First entry** (no previous): the key's multibase must appear in `parameters.update_keys`.
    /// - **Subsequent entry without pre-rotation**: the key must match `update_keys` from the
    ///   previous validated entry.
    /// - **Subsequent entry with pre-rotation**: the key's multibase *hash* must match one of
    ///   the `next_key_hashes` committed in the previous entry. This supports quantum-resistant
    ///   key rotation by requiring keys to be committed (as hashes) before they are revealed.
    fn check_signing_key(
        previous_log_entry: Option<&LogEntryState>,
        parameters: &Parameters,
        signing_key: &dyn Signer,
    ) -> Result<(), DIDWebVHError> {
        debug!(
            "previous_log_entry exists?: {}",
            previous_log_entry.is_some()
        );

        let vm = signing_key.verification_method();
        let multibase = Self::extract_multibase_from_vm(vm)?;

        if let Some(previous) = previous_log_entry {
            if previous.validated_parameters.pre_rotation_active {
                //Check if signing key exists in the previous verified LogEntry NextKeyHashes
                if let Some(hashes) = &previous.validated_parameters.next_key_hashes {
                    let key_hash = Secret::base58_hash_string(multibase).map_err(|e| {
                        DIDWebVHError::LogEntryError(format!("signing_key isn't valid: {e}"))
                    })?;
                    if !hashes.iter().any(|h| h.as_str() == key_hash) {
                        return Err(DIDWebVHError::ParametersError(format!(
                            "Signing key ID {multibase} does not match any next key hashes {:#?}",
                            previous.get_active_update_keys()
                        )));
                    }
                } else {
                    return Err(DIDWebVHError::LogEntryError(
                        "Previous LogEntry has pre_rotation_active but no next_key_hashes"
                            .to_string(),
                    ));
                }
            } else {
                //Check if signing key exists in the previous verified LogEntry UpdateKeys
                if !previous
                    .get_active_update_keys()
                    .iter()
                    .any(|k| k.as_str() == multibase)
                {
                    return Err(DIDWebVHError::ParametersError(format!(
                        "Signing key ID {multibase} does not match any updateKey {:#?}",
                        previous.get_active_update_keys()
                    )));
                }
            }
        } else {
            // This is the first LogEntry, thus update_keys must exist
            if let Some(keys) = &parameters.update_keys {
                if !keys.iter().any(|k| k.as_str() == multibase) {
                    return Err(DIDWebVHError::ParametersError(format!(
                        "Signing key ID {multibase} does not match any updateKey {keys:#?}",
                    )));
                }
            } else {
                return Err(DIDWebVHError::LogEntryError(
                    "First LogEntry, update_keys are required but none exist".to_string(),
                ));
            }
        }

        Ok(())
    }
}

// Compile-time assertions that core types are Send + Sync,
// ensuring they are safe to use across async runtimes and thread pools.
#[allow(dead_code)]
const _: () = {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assertions() {
        assert_send_sync::<DIDWebVHState>();
        assert_send_sync::<DIDWebVHError>();
    }
};

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use std::time::{Duration, SystemTime};
    #[allow(dead_code)]
    fn ts(t: SystemTime) -> affinidi_time::Rfc3339Timestamp {
        affinidi_time::Rfc3339Timestamp::from_system_time_secs(t).unwrap()
    }
    use crate::{
        DIDWebVHError, DIDWebVHState, Multibase, Version,
        log_entry::LogEntry,
        log_entry_state::{LogEntryState, LogEntryValidationStatus},
        parameters::Parameters,
    };
    use serde_json::Value;
    use std::sync::Arc;

    /// Creates a minimal but valid DID Document for testing purposes.
    /// The document uses {SCID} placeholders in all identifiers, which get replaced
    /// with the actual SCID during log entry creation. Includes a verification method,
    /// assertion/authentication references, and a DIDComm messaging service.
    fn did_doc() -> Value {
        let raw_did = r#"{
    "@context": [
        "https://www.w3.org/ns/did/v1"
    ],
    "assertionMethod": [
        "did:webvh:{SCID}:test.affinidi.com#key-0"
    ],
    "authentication": [
        "did:webvh:{SCID}:test.affinidi.com#key-0"
    ],
    "id": "did:webvh:{SCID}:test.affinidi.com",
    "service": [
        {
        "id": "did:webvh:{SCID}:test.affinidi.com#service-0",
        "serviceEndpoint": [
            {
            "accept": [
                "didcomm/v2"
            ],
            "routingKeys": [],
            "uri": "http://mediator.affinidi.com:/api"
            }
        ],
        "type": "DIDCommMessaging"
        }
    ],
    "verificationMethod": [
        {
        "controller": "did:webvh:{SCID}:test.affinidi.com",
        "id": "did:webvh:{SCID}:test.affinidi.com#key-0",
        "publicKeyMultibase": "test1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "type": "Multikey"
        }
    ]
    }"#;

        serde_json::from_str(raw_did).expect("Couldn't parse raw DID Doc")
    }

    /// Tests that the string "did:webvh:1.0" correctly parses into Version::V1_0.
    /// Expected: TryFrom succeeds and returns the V1_0 variant.
    /// This matters because version parsing is the first step in determining which
    /// spec rules apply when resolving or validating a WebVH DID log.
    #[test]
    fn version_try_from() {
        assert_eq!(Version::try_from("did:webvh:1.0").unwrap(), Version::V1_0);
    }

    /// Tests that Version::V1_0 converts to the numeric value 1.0.
    /// Expected: as_f32() returns 1.0.
    /// This matters because numeric version comparisons are used to enforce that
    /// log entries never downgrade the spec version across the DID history.
    #[test]
    fn version_as_f32() {
        // Exact equality on an f32 literal is fine here: we're comparing two
        // constants (1.0), not the result of any floating-point arithmetic.
        #[allow(
            clippy::float_cmp,
            reason = "comparing two exact f32 constants, no rounding involved"
        )]
        let eq = Version::V1_0.as_f32() == 1_f32;
        assert!(eq);
    }

    /// Tests that a first log entry can be successfully created with valid parameters
    /// and a matching signing key.
    /// Expected: create_log_entry succeeds (returns Ok).
    /// This matters because creating the initial log entry is the foundational step
    /// in establishing a new WebVH DID, including SCID generation and proof signing.
    #[tokio::test]
    async fn webvh_create_log_entry() {
        let key = crate::test_utils::generate_signing_key();

        let state = did_doc();

        let parameters = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(
                key.get_public_keymultibase().unwrap(),
            )])),
            ..Default::default()
        };

        let mut didwebvh = DIDWebVHState::default();

        assert!(
            didwebvh
                .create_log_entry(None, &state, &parameters, &key)
                .await
                .is_ok()
        );
    }

    /// Tests that creating a first log entry without update_keys fails.
    /// Expected: create_log_entry returns an Err.
    /// This matters because update_keys are mandatory for the initial log entry to
    /// establish who is authorized to manage the DID going forward.
    #[tokio::test]
    async fn webvh_create_log_entry_no_update_keys() {
        let key = crate::test_utils::generate_signing_key();

        let state = did_doc();

        let parameters = Parameters {
            ..Default::default()
        };

        let mut didwebvh = DIDWebVHState::default();

        let log_entry = didwebvh
            .create_log_entry(None, &state, &parameters, &key)
            .await;

        match log_entry {
            Err(DIDWebVHError::LogEntryError(msg)) => {
                assert!(
                    msg.contains("update_keys"),
                    "Expected update_keys error, got: {msg}"
                );
            }
            other => panic!("Expected LogEntryError about update_keys, got: {other:?}"),
        }
    }

    /// Tests that a signing key is accepted for the first log entry when it matches
    /// one of the provided update_keys and pre-rotation is not enabled.
    /// Expected: check_signing_key returns Ok.
    /// This matters because the first log entry must verify the signing key against
    /// update_keys to establish the initial trust anchor for the DID.
    #[test]
    fn webvh_check_signing_key_no_pre_rotate_no_previous() {
        let secret = crate::test_utils::generate_signing_key();

        let result = DIDWebVHState::check_signing_key(
            None,
            &Parameters {
                update_keys: Some(Arc::new(vec![Multibase::new(
                    secret
                        .get_public_keymultibase()
                        .expect("Couldn't get public_key from Secret"),
                )])),
                ..Default::default()
            },
            &secret,
        );

        assert!(result.is_ok())
    }

    /// Tests that a signing key is rejected for the first log entry when it does not
    /// match any of the provided update_keys.
    /// Expected: check_signing_key returns Err.
    /// This matters because accepting an unauthorized signing key would allow an
    /// attacker to create a DID they cannot legitimately control.
    #[test]
    fn webvh_check_signing_key_no_pre_rotate_no_previous_error() {
        let secret = crate::test_utils::generate_signing_key();

        let result = DIDWebVHState::check_signing_key(
            None,
            &Parameters {
                update_keys: Some(Arc::new(vec![Multibase::new("bad_key1234")])),
                ..Default::default()
            },
            &secret,
        );

        match &result {
            Err(DIDWebVHError::ParametersError(msg)) => {
                assert!(
                    msg.contains("does not match"),
                    "Expected key mismatch error, got: {msg}"
                );
            }
            other => panic!("Expected ParametersError about key mismatch, got: {other:?}"),
        }
    }

    /// Tests that a signing key is accepted for a subsequent log entry when it matches
    /// the update_keys from the previous validated log entry (without pre-rotation).
    /// Expected: check_signing_key returns Ok.
    /// This matters because subsequent entries must be authorized by the keys established
    /// in the previous entry to maintain the chain of trust in the DID history.
    #[test]
    fn webvh_check_signing_key_no_pre_rotate_with_previous() {
        let secret = crate::test_utils::generate_signing_key();

        let parameters = Parameters {
            scid: Some(Arc::new("1-abcdef1234567890".to_string())),
            update_keys: Some(Arc::new(vec![Multibase::new(
                secret
                    .get_public_keymultibase()
                    .expect("Couldn't get public_key from Secret"),
            )])),
            ..Default::default()
        };
        let previous = LogEntryState {
            log_entry: LogEntry::create(
                "1-abcdef1234567890".to_string(),
                ts(SystemTime::now()),
                parameters.clone(),
                did_doc(),
                Version::V1_0,
            )
            .expect("Failed to create LogEntry"),
            version_number: 1,
            validation_status: LogEntryValidationStatus::Ok,
            validated_parameters: parameters.validate(None).unwrap(),
        };

        let result = DIDWebVHState::check_signing_key(
            Some(&previous),
            &Parameters {
                ..Default::default()
            },
            &secret,
        );

        assert!(result.is_ok())
    }

    /// Tests that a signing key is rejected for a subsequent log entry when it does not
    /// match the update_keys from the previous validated entry (without pre-rotation).
    /// Expected: check_signing_key returns Err.
    /// This matters because allowing an unrecognized key to sign updates would break
    /// the verifiable history chain and enable unauthorized DID modifications.
    #[test]
    fn webvh_check_signing_key_no_pre_rotate_with_previous_error() {
        let secret = crate::test_utils::generate_signing_key();

        let parameters = Parameters {
            scid: Some(Arc::new("1-abcdef1234567890".to_string())),
            update_keys: Some(Arc::new(vec![Multibase::new("bad-key1234")])),
            ..Default::default()
        };
        let previous = LogEntryState {
            log_entry: LogEntry::create(
                "1-abcdef1234567890".to_string(),
                ts(SystemTime::now()),
                parameters.clone(),
                did_doc(),
                Version::V1_0,
            )
            .expect("Failed to create LogEntry"),
            version_number: 1,
            validation_status: LogEntryValidationStatus::Ok,
            validated_parameters: parameters.validate(None).unwrap(),
        };

        let result = DIDWebVHState::check_signing_key(
            Some(&previous),
            &Parameters {
                ..Default::default()
            },
            &secret,
        );

        match &result {
            Err(DIDWebVHError::ParametersError(msg)) => {
                assert!(
                    msg.contains("does not match"),
                    "Expected key mismatch error, got: {msg}"
                );
            }
            other => panic!("Expected ParametersError about key mismatch, got: {other:?}"),
        }
    }

    /// Tests that a signing key is accepted for the first log entry when pre-rotation
    /// is configured with matching next_key_hashes.
    /// Expected: check_signing_key returns Ok.
    /// This matters because pre-rotation allows DID controllers to commit to future
    /// keys in advance, providing quantum-resistant key rotation security from the start.
    #[test]
    fn webvh_check_signing_key_pre_rotate_no_previous() {
        let secret = crate::test_utils::generate_signing_key();

        let result = DIDWebVHState::check_signing_key(
            None,
            &Parameters {
                update_keys: Some(Arc::new(vec![Multibase::new(
                    secret
                        .get_public_keymultibase()
                        .expect("Couldn't get public_key from Secret"),
                )])),
                next_key_hashes: Some(Arc::new(vec![Multibase::new(
                    secret
                        .get_public_keymultibase_hash()
                        .expect("Couldn't get public_key_hash from Secret"),
                )])),
                ..Default::default()
            },
            &secret,
        );

        assert!(result.is_ok())
    }

    /// Tests that a rotated signing key is accepted when its hash was pre-committed
    /// in the previous log entry's next_key_hashes (pre-rotation with a previous entry).
    /// Expected: check_signing_key returns Ok using the new (next) key.
    /// This matters because pre-rotation key verification across entries ensures
    /// that only keys committed to in advance can assume control, preventing key compromise attacks.
    #[test]
    fn webvh_check_signing_key_pre_rotate_previous() {
        let secret = crate::test_utils::generate_signing_key();

        let next = crate::test_utils::generate_signing_key();

        let parameters = Parameters {
            scid: Some(Arc::new("1-abcdef1234567890".to_string())),
            update_keys: Some(Arc::new(vec![Multibase::new(
                secret
                    .get_public_keymultibase()
                    .expect("Couldn't get public_key from Secret"),
            )])),
            next_key_hashes: Some(Arc::new(vec![Multibase::new(
                next.get_public_keymultibase_hash()
                    .expect("Couldn't get public_key_hash from Secret"),
            )])),
            ..Default::default()
        };

        let previous = LogEntryState {
            log_entry: LogEntry::create(
                "1-abcdef1234567890".to_string(),
                ts(SystemTime::now()),
                parameters.clone(),
                did_doc(),
                Version::V1_0,
            )
            .expect("Failed to create LogEntry"),
            version_number: 1,
            validation_status: LogEntryValidationStatus::Ok,
            validated_parameters: parameters.validate(None).unwrap(),
        };

        let result = DIDWebVHState::check_signing_key(
            Some(&previous),
            &Parameters {
                update_keys: Some(Arc::new(vec![Multibase::new(
                    next.get_public_keymultibase()
                        .expect("Couldn't get public_key from Secret"),
                )])),
                next_key_hashes: Some(Arc::new(vec![Multibase::new(
                    next.get_public_keymultibase_hash()
                        .expect("Couldn't get public_key_hash from Secret"),
                )])),
                ..Default::default()
            },
            &next,
        );

        assert!(result.is_ok())
    }

    // ===== Version tests =====

    /// Tests that an unrecognized version string is rejected by TryFrom.
    /// Expected: TryFrom returns Err with a message containing "Invalid WebVH Version".
    /// This matters because accepting unknown versions could lead to incorrect
    /// parameter parsing or validation logic during DID resolution.
    #[test]
    fn version_try_from_invalid() {
        let result = Version::try_from("did:webvh:99.0");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Invalid WebVH Version"));
    }

    /// Tests that Version::V1_0 displays as "did:webvh:1.0".
    /// Expected: The Display trait produces the canonical version string.
    /// This matters because the version string is embedded in log entries and must
    /// conform to the spec format for interoperability with other WebVH implementations.
    #[test]
    fn version_display() {
        assert_eq!(Version::V1_0.to_string(), "did:webvh:1.0");
    }

    /// Tests that Version::V1_0Pre displays identically to V1_0 as "did:webvh:1.0".
    /// Expected: The Display output matches V1_0 exactly.
    /// This matters because pre-1.0 entries are treated as 1.0-compatible on the wire,
    /// ensuring backward compatibility with documents created before spec ratification.
    #[test]
    fn version_v1_0_pre_display() {
        // V1_0Pre displays same as V1_0
        assert_eq!(Version::V1_0Pre.to_string(), "did:webvh:1.0");
    }

    // ===== create_log_entry() additional tests =====

    /// Tests that a deactivation entry succeeds when it carries non-empty
    /// updateKeys. Per didwebvh 1.0 §Deactivate, empty updateKeys is a SHOULD,
    /// not a MUST — the resolver accepts deactivation entries regardless of
    /// updateKeys shape.
    #[tokio::test]
    async fn webvh_create_log_entry_deactivated_with_keys_ok() {
        let key = crate::test_utils::generate_signing_key();
        let mut key_with_id = key.clone();
        let pk = key.get_public_keymultibase().unwrap();
        key_with_id.id = format!("did:key:{pk}#{pk}");

        let state = did_doc();
        let params1 = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(pk.clone())])),
            ..Default::default()
        };
        let mut didwebvh = DIDWebVHState::default();
        let base_time = SystemTime::now() - Duration::from_secs(10);
        didwebvh
            .create_log_entry(Some(base_time), &state, &params1, &key_with_id)
            .await
            .unwrap();

        let actual_doc = didwebvh.log_entries.last().unwrap().get_state().clone();

        // Deactivation entry — keeps the same updateKeys rather than clearing them.
        let params2 = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
            deactivated: Some(true),
            ..Default::default()
        };
        let result = didwebvh
            .create_log_entry(
                Some(base_time + Duration::from_secs(1)),
                &actual_doc,
                &params2,
                &key_with_id,
            )
            .await;
        assert!(result.is_ok(), "unexpected error: {:?}", result.err());
    }

    /// Tests the full deactivation flow: create an initial entry, then deactivate with
    /// empty update_keys. This is a two-step process requiring a valid first entry.
    /// Expected: The deactivation log entry is created successfully.
    /// This matters because DID deactivation must be a valid, signed operation that
    /// permanently removes the ability to update the DID while preserving its history.
    #[tokio::test]
    async fn webvh_create_log_entry_deactivated_ok() {
        let key = crate::test_utils::generate_signing_key();
        let mut key_with_id = key.clone();
        let pk = key.get_public_keymultibase().unwrap();
        key_with_id.id = format!("did:key:{pk}#{pk}");

        let state = did_doc();
        let params1 = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(pk.clone())])),
            ..Default::default()
        };
        let mut didwebvh = DIDWebVHState::default();
        let base_time = SystemTime::now() - Duration::from_secs(10);
        didwebvh
            .create_log_entry(Some(base_time), &state, &params1, &key_with_id)
            .await
            .unwrap();

        let actual_doc = didwebvh.log_entries.last().unwrap().get_state().clone();

        // Now deactivate
        let params2 = Parameters {
            update_keys: Some(Arc::new(vec![])),
            deactivated: Some(true),
            ..Default::default()
        };
        let result = didwebvh
            .create_log_entry(
                Some(base_time + Duration::from_secs(1)),
                &actual_doc,
                &params2,
                &key_with_id,
            )
            .await;
        assert!(result.is_ok());
    }

    /// Tests that a second log entry can be appended after the initial entry,
    /// verifying the version number increments and the state grows correctly.
    /// Expected: Two log entries exist in the state after both creations succeed.
    /// This matters because the ability to append entries is the core mechanism for
    /// DID Document updates while maintaining a verifiable history chain.
    #[tokio::test]
    async fn webvh_create_log_entry_second_entry() {
        let key = crate::test_utils::generate_signing_key();
        let mut key_with_id = key.clone();
        let pk = key.get_public_keymultibase().unwrap();
        key_with_id.id = format!("did:key:{pk}#{pk}");

        let state = did_doc();
        let params = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(pk.clone())])),
            ..Default::default()
        };
        let mut didwebvh = DIDWebVHState::default();
        let base_time = SystemTime::now() - Duration::from_secs(10);
        didwebvh
            .create_log_entry(Some(base_time), &state, &params, &key_with_id)
            .await
            .unwrap();

        let actual_doc = didwebvh.log_entries.last().unwrap().get_state().clone();

        // Second entry — just update with same keys
        let params2 = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
            ..Default::default()
        };
        let result = didwebvh
            .create_log_entry(
                Some(base_time + Duration::from_secs(1)),
                &actual_doc,
                &params2,
                &key_with_id,
            )
            .await;
        assert!(result.is_ok());
        assert_eq!(didwebvh.log_entries.len(), 2);
    }

    /// Tests that a custom version_time is correctly recorded in the log entry
    /// rather than defaulting to the current time.
    /// Expected: The stored versionTime matches the custom timestamp provided.
    /// This matters because precise version timestamps are critical for time-based
    /// DID resolution queries and for establishing an accurate audit trail.
    #[tokio::test]
    async fn webvh_create_log_entry_custom_version_time() {
        let key = crate::test_utils::generate_signing_key();
        let pk = key.get_public_keymultibase().unwrap();
        let mut key_with_id = key.clone();
        key_with_id.id = format!("did:key:{pk}#{pk}");

        let state = did_doc();
        let params = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
            ..Default::default()
        };
        let custom_time = SystemTime::now() - Duration::from_secs(100);
        let mut didwebvh = DIDWebVHState::default();
        let result = didwebvh
            .create_log_entry(Some(custom_time), &state, &params, &key_with_id)
            .await;
        assert!(result.is_ok());
        use crate::log_entry::LogEntryMethods;
        // Compare with seconds precision (versionTime is serialized with seconds only)
        let actual = didwebvh.log_entries[0].log_entry.get_version_time_string();
        let expected = affinidi_time::format_rfc3339_secs(custom_time).unwrap();
        assert_eq!(actual, expected);
    }

    // ===== get_specific_log_entry() tests =====

    /// Creates a DIDWebVHState with two log entries for use in query tests.
    /// The entries are separated by 10 seconds, allowing time-based queries to
    /// distinguish between them. Uses a single signing key for both entries.
    /// Returns the fully populated state with two validated log entries.
    async fn create_multi_entry_state() -> DIDWebVHState {
        let key = crate::test_utils::generate_signing_key();
        let pk = key.get_public_keymultibase().unwrap();
        let mut key_with_id = key.clone();
        key_with_id.id = format!("did:key:{pk}#{pk}");

        let state = did_doc();
        let params = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(pk.clone())])),
            ..Default::default()
        };
        let base_time = SystemTime::now() - Duration::from_secs(100);
        let mut didwebvh = DIDWebVHState::default();
        didwebvh
            .create_log_entry(Some(base_time), &state, &params, &key_with_id)
            .await
            .unwrap();

        let actual_doc = didwebvh.log_entries.last().unwrap().get_state().clone();

        let params2 = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(pk)])),
            ..Default::default()
        };
        didwebvh
            .create_log_entry(
                Some(base_time + Duration::from_secs(10)),
                &actual_doc,
                &params2,
                &key_with_id,
            )
            .await
            .unwrap();
        didwebvh
    }

    /// Tests that a log entry can be retrieved by its exact versionId string.
    /// Expected: The lookup succeeds and returns the matching entry.
    /// This matters because versionId-based queries allow resolvers to fetch a
    /// specific, cryptographically-identified snapshot of the DID Document.
    #[tokio::test]
    async fn test_get_specific_by_version_id() {
        let state = create_multi_entry_state().await;
        use crate::log_entry::LogEntryMethods;
        let vid = state.log_entries[0].log_entry.get_version_id();
        let result = state.get_specific_log_entry(Some(vid), None, None);
        assert!(result.is_ok());
    }

    /// Tests that querying with a non-existent versionId returns a NotFound error.
    /// Expected: The lookup fails with an error message containing "No matching".
    /// This matters because resolvers must clearly distinguish between valid and
    /// invalid version references to avoid returning stale or incorrect DID Documents.
    #[tokio::test]
    async fn test_get_specific_by_version_id_not_found() {
        let state = create_multi_entry_state().await;
        let result = state.get_specific_log_entry(Some("999-nonexistent"), None, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("No matching"));
    }

    /// Tests that a log entry can be retrieved by its numeric version number.
    /// Expected: The lookup succeeds and the returned entry has version_number 1.
    /// This matters because version number queries provide a simple, sequential way
    /// to navigate the DID history without needing to know the full versionId hash.
    #[tokio::test]
    async fn test_get_specific_by_version_number() {
        let state = create_multi_entry_state().await;
        let result = state.get_specific_log_entry(None, None, Some(1));
        assert!(result.is_ok());
        assert_eq!(result.unwrap().version_number, 1);
    }

    /// Tests that querying with a non-existent version number returns an error.
    /// Expected: The lookup fails for version number 999.
    /// This matters because out-of-range version queries must fail gracefully rather
    /// than panicking or returning incorrect data during DID resolution.
    #[tokio::test]
    async fn test_get_specific_by_version_number_not_found() {
        let state = create_multi_entry_state().await;
        let result = state.get_specific_log_entry(None, None, Some(999));
        match &result {
            Err(DIDWebVHError::NotFound(msg)) => {
                assert!(
                    msg.contains("No matching"),
                    "Expected 'No matching' message, got: {msg}"
                );
            }
            other => panic!("Expected NotFound error, got: {other:?}"),
        }
    }

    /// Tests that a log entry can be retrieved by versionTime, returning the latest
    /// entry whose timestamp is at or before the queried time.
    /// Expected: The lookup succeeds when using the second entry's exact timestamp.
    /// This matters because time-based resolution allows clients to query the DID
    /// Document state as it existed at a specific point in time.
    #[tokio::test]
    async fn test_get_specific_by_version_time() {
        let state = create_multi_entry_state().await;
        use crate::log_entry::LogEntryMethods;
        let time = state.log_entries[1].log_entry.get_version_time();
        let result = state.get_specific_log_entry(None, Some(time), None);
        assert!(result.is_ok());
    }

    /// Tests that querying with a versionTime before all entries returns a NotFound error.
    /// Expected: The lookup fails when using a timestamp one year in the past.
    /// This matters because resolvers must not return data for timestamps that predate
    /// the DID's creation, as no valid document state existed at that time.
    #[tokio::test]
    async fn test_get_specific_by_version_time_not_found() {
        let state = create_multi_entry_state().await;
        // Use a very old time before any entries
        let old_time = SystemTime::now() - Duration::from_hours(24 * 365);
        let result = state.get_specific_log_entry(None, Some(old_time), None);
        match &result {
            Err(DIDWebVHError::NotFound(msg)) => {
                assert!(
                    msg.contains("No matching"),
                    "Expected 'No matching' message, got: {msg}"
                );
            }
            other => panic!("Expected NotFound error, got: {other:?}"),
        }
    }

    /// Tests that calling get_specific_log_entry with no query parameters returns an error.
    /// Expected: The lookup fails with a message containing "No query parameter".
    /// This matters because the API must reject ambiguous queries to prevent
    /// accidentally returning the wrong log entry during resolution.
    #[tokio::test]
    async fn test_get_specific_no_params_error() {
        let state = create_multi_entry_state().await;
        let result = state.get_specific_log_entry(None, None, None);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("No query parameter")
        );
    }

    // ===== File I/O tests =====

    /// Tests that load_log_entries_from_file returns an error for a missing file.
    #[test]
    fn test_load_log_entries_from_file_missing() {
        let mut state = DIDWebVHState::default();
        let result = state.load_log_entries_from_file("/nonexistent/did.jsonl");
        assert!(result.is_err());
    }

    /// Tests that load_witness_proofs_from_file silently ignores a missing file.
    /// The method is designed to be fault-tolerant since witness proofs are optional.
    #[test]
    fn test_load_witness_proofs_from_file_missing() {
        let mut state = DIDWebVHState::default();
        state.load_witness_proofs_from_file("/nonexistent/witness.json");
        // Should not panic, and witness_proofs should remain default
        assert_eq!(state.witness_proofs.get_total_count(), 0);
    }

    // ===== check_signing_key() additional tests =====

    /// Tests that creating a first log entry with no update_keys at all (None) is rejected.
    /// Expected: check_signing_key returns Err with "update_keys are required".
    /// This matters because the first entry must establish authorized update keys;
    /// without them, no future updates could be validated in the DID history.
    #[test]
    fn webvh_check_signing_key_first_entry_no_keys_error() {
        let secret = crate::test_utils::generate_signing_key();
        let result = DIDWebVHState::check_signing_key(
            None,
            &Parameters {
                update_keys: None,
                ..Default::default()
            },
            &secret,
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("update_keys are required")
        );
    }

    /// Tests that pre-rotation is rejected when the previous entry has pre_rotation_active
    /// set to true but next_key_hashes is None (an inconsistent state).
    /// Expected: check_signing_key returns Err with "no next_key_hashes".
    /// This matters because pre-rotation without committed key hashes is a broken state
    /// that would make it impossible to verify the legitimacy of rotated keys.
    #[test]
    fn webvh_check_signing_key_pre_rotation_no_hashes_error() {
        let secret = crate::test_utils::generate_signing_key();

        let parameters = Parameters {
            scid: Some(Arc::new("1-abcdef1234567890".to_string())),
            update_keys: Some(Arc::new(vec![Multibase::new(
                secret.get_public_keymultibase().unwrap(),
            )])),
            ..Default::default()
        };
        let mut validated = parameters.validate(None).unwrap();
        // Force pre_rotation_active but remove next_key_hashes
        validated.pre_rotation_active = true;
        validated.next_key_hashes = None;

        let previous = LogEntryState {
            log_entry: LogEntry::create(
                "1-abcdef1234567890".to_string(),
                ts(SystemTime::now()),
                parameters.clone(),
                did_doc(),
                Version::V1_0,
            )
            .unwrap(),
            version_number: 1,
            validation_status: crate::log_entry_state::LogEntryValidationStatus::Ok,
            validated_parameters: validated,
        };

        let result =
            DIDWebVHState::check_signing_key(Some(&previous), &Parameters::default(), &secret);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("no next_key_hashes")
        );
    }

    // ===== save_state / load_state round-trip tests =====

    #[tokio::test]
    async fn state_save_load_roundtrip() {
        let key = crate::test_utils::generate_signing_key();
        let doc = crate::test_utils::did_doc_with_key("did:webvh:{SCID}:localhost%3A8000", &key);
        let params = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(
                key.get_public_keymultibase().unwrap(),
            )])),
            portable: Some(false),
            ..Default::default()
        };

        let mut state = DIDWebVHState::default();
        state
            .create_log_entry(None, &doc, &params, &key)
            .await
            .unwrap();

        let path = "/tmp/didwebvh_test_state_roundtrip.json";
        state.save_state(path).unwrap();

        let loaded = DIDWebVHState::load_state(path).unwrap();

        // Core fields survive the round-trip
        assert_eq!(loaded.log_entries().len(), state.log_entries().len());
        assert_eq!(loaded.scid(), state.scid());
        assert_eq!(loaded.meta_first_ts(), state.meta_first_ts());
        assert_eq!(loaded.meta_last_ts(), state.meta_last_ts());

        // Computed fields are at defaults after load (documented behavior)
        assert!(!loaded.validated());

        std::fs::remove_file(path).ok();
    }

    #[test]
    fn load_state_nonexistent_file_returns_error() {
        let result = DIDWebVHState::load_state("/tmp/this_file_does_not_exist_12345.json");
        assert!(result.is_err());
    }

    // ===== Convenience API tests =====

    #[tokio::test]
    async fn update_document_creates_new_entry() {
        let key = crate::test_utils::generate_signing_key();
        let doc = crate::test_utils::did_doc_with_key("did:webvh:{SCID}:localhost%3A8000", &key);
        let params = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(
                key.get_public_keymultibase().unwrap(),
            )])),
            portable: Some(false),
            ..Default::default()
        };

        let mut state = DIDWebVHState::default();
        state
            .create_log_entry(None, &doc, &params, &key)
            .await
            .unwrap();
        assert_eq!(state.log_entries().len(), 1);

        // Update with the same document (just creates a new version)
        let current_doc = state.log_entries().last().unwrap().get_state().clone();
        state.update_document(current_doc, &key).await.unwrap();
        assert_eq!(state.log_entries().len(), 2);
    }

    #[tokio::test]
    async fn rotate_keys_changes_update_keys() {
        let key = crate::test_utils::generate_signing_key();
        let doc = crate::test_utils::did_doc_with_key("did:webvh:{SCID}:localhost%3A8000", &key);
        let params = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(
                key.get_public_keymultibase().unwrap(),
            )])),
            portable: Some(false),
            ..Default::default()
        };

        let mut state = DIDWebVHState::default();
        state
            .create_log_entry(None, &doc, &params, &key)
            .await
            .unwrap();

        let new_key = crate::test_utils::generate_signing_key();
        let new_mb = Multibase::new(new_key.get_public_keymultibase().unwrap());

        state.rotate_keys(vec![new_mb.clone()], &key).await.unwrap();
        assert_eq!(state.log_entries().len(), 2);
        // The new update key should be in the validated parameters
        let last = state.log_entries().last().unwrap();
        assert!(
            last.validated_parameters
                .update_keys
                .as_ref()
                .unwrap()
                .contains(&new_mb)
        );
    }

    #[tokio::test]
    async fn deactivate_sets_deactivated_flag() {
        let key = crate::test_utils::generate_signing_key();
        let doc = crate::test_utils::did_doc_with_key("did:webvh:{SCID}:localhost%3A8000", &key);
        let params = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(
                key.get_public_keymultibase().unwrap(),
            )])),
            portable: Some(false),
            ..Default::default()
        };

        let mut state = DIDWebVHState::default();
        state
            .create_log_entry(None, &doc, &params, &key)
            .await
            .unwrap();

        state.deactivate(&key).await.unwrap();
        assert_eq!(state.log_entries().len(), 2);
        let last = state.log_entries().last().unwrap();
        assert_eq!(last.validated_parameters.deactivated, Some(true));
    }

    #[tokio::test]
    async fn convenience_api_on_empty_state_returns_error() {
        let key = crate::test_utils::generate_signing_key();
        let mut state = DIDWebVHState::default();

        match state.update_document(serde_json::json!({}), &key).await {
            Err(DIDWebVHError::LogEntryError(msg)) => {
                assert!(
                    msg.contains("No log entries"),
                    "Expected 'No log entries', got: {msg}"
                );
            }
            other => {
                panic!("Expected LogEntryError for update_document on empty state, got: {other:?}")
            }
        }
        match state.rotate_keys(vec![Multibase::new("z6Mk1")], &key).await {
            Err(DIDWebVHError::LogEntryError(msg)) => {
                assert!(
                    msg.contains("No log entries"),
                    "Expected 'No log entries', got: {msg}"
                );
            }
            other => {
                panic!("Expected LogEntryError for rotate_keys on empty state, got: {other:?}")
            }
        }
        match state.deactivate(&key).await {
            Err(DIDWebVHError::LogEntryError(msg)) => {
                assert!(
                    msg.contains("No log entries"),
                    "Expected 'No log entries', got: {msg}"
                );
            }
            other => panic!("Expected LogEntryError for deactivate on empty state, got: {other:?}"),
        }
    }
}
