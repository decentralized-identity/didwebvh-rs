//! WebVH Specification 1.1 (draft) implementation

use affinidi_time::Rfc3339Timestamp;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::Value;

use crate::{
    DIDWebVHError,
    log_entry::{LogEntry, LogEntryCreate, impl_log_entry_common},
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

    /// Data Integrity Proof
    ///
    /// The v1.1 draft's schema allows `proof` to be a single proof object or
    /// an array of them (a proof set). Both are read; it is always written as
    /// an array. The entry hash does not cover `proof`, so this changes no
    /// versionId.
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        default,
        deserialize_with = "proof_one_or_many"
    )]
    pub proof: Vec<affinidi_data_integrity::DataIntegrityProof>,
}

/// Reads `proof` as one Data Integrity proof object or an array of them.
fn proof_one_or_many<'de, D>(
    deserializer: D,
) -> Result<Vec<affinidi_data_integrity::DataIntegrityProof>, D::Error>
where
    D: Deserializer<'de>,
{
    match Value::deserialize(deserializer)? {
        value @ Value::Array(_) => serde_json::from_value(value).map_err(D::Error::custom),
        value @ Value::Object(_) => serde_json::from_value(value)
            .map(|proof| vec![proof])
            .map_err(D::Error::custom),
        other => {
            let kind = match other {
                Value::Null => "null",
                Value::Bool(_) => "a boolean",
                Value::Number(_) => "a number",
                _ => "a string",
            };
            Err(D::Error::custom(format!(
                "proof must be an object or an array of objects, not {kind}"
            )))
        }
    }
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
