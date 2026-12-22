//! WebVH Specification pre 1.0 implementation
//! This exists as there was a period of time where some LogEntries
//! for version 1.0 may contain nulls instead of empty arrays

use affinidi_time::Rfc3339Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    DIDWebVHError,
    log_entry::{LogEntry, LogEntryCreate, impl_log_entry_common},
    parameters::{Parameters, spec_1_0_pre::Parameters1_0Pre},
};

/// Each version of the DID gets a new log entry
/// [Log Entries](https://identity.foundation/didwebvh/v1.0/#the-did-log-file)
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry1_0Pre {
    /// format integer-prev_hash
    pub version_id: String,

    /// ISO 8601 date format
    pub version_time: Rfc3339Timestamp,

    /// Parameters for this LogEntry
    pub parameters: Parameters1_0Pre,

    /// DID document
    pub state: Value,

    /// Data Integrity Proof
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub proof: Vec<affinidi_data_integrity::DataIntegrityProof>,
}

impl_log_entry_common!(LogEntry1_0Pre, crate::Version::V1_0Pre);

impl LogEntryCreate for LogEntry1_0Pre {
    fn create(
        _: String,
        _: Rfc3339Timestamp,
        _: Parameters,
        _: Value,
    ) -> Result<LogEntry, DIDWebVHError> {
        Err(DIDWebVHError::LogEntryError(
            "LogEntry1_0Pre cannot be created directly. Use LogEntry1_0Pre::new() instead."
                .to_string(),
        ))
    }
}
