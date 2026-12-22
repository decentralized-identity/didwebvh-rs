//! WebVH Specification 1.1 (draft) implementation

use affinidi_time::Rfc3339Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    DIDWebVHError,
    log_entry::{LogEntry, LogEntryCreate, impl_log_entry_common, stored_proof},
    parameters::{Parameters, spec_1_1::Parameters1_1},
};

/// Each version of the DID gets a new log entry
/// [Log Entries](https://identity.foundation/didwebvh/v1.0/#the-did-log-file (v1.1 draft keeps the same shape))
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry1_1 {
    /// format integer-prev_hash
    pub version_id: String,

    /// ISO 8601 date format
    pub version_time: Rfc3339Timestamp,

    /// Parameters for this LogEntry
    pub parameters: Parameters1_1,

    /// DID document
    pub state: Value,

    /// Data Integrity Proofs: one object or an array when read, always an
    /// array when written. Each may name its key by `verificationHash`.
    #[serde(skip_serializing_if = "Vec::is_empty", default, with = "stored_proof")]
    pub proof: Vec<affinidi_data_integrity::DataIntegrityProof>,
}

impl_log_entry_common!(LogEntry1_1, crate::Version::V1_1);

impl LogEntryCreate for LogEntry1_1 {
    fn create(
        version_id: String,
        version_time: Rfc3339Timestamp,
        parameters: Parameters,
        state: Value,
    ) -> Result<LogEntry, DIDWebVHError> {
        Ok(LogEntry::Spec1_1(LogEntry1_1 {
            version_id,
            version_time,
            parameters: parameters.into(),
            state,
            proof: vec![],
        }))
    }
}
