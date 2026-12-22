//! WebVH Specification 2.0 (draft) implementation

use std::sync::Arc;

use affinidi_time::Rfc3339Timestamp;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::Value;

use crate::{
    DIDWebVHError,
    log_entry::{LogEntry, LogEntryCreate, impl_log_entry_common, stored_proof},
    parameters::{Parameters, spec_2_0::Parameters2_0},
};

/// What `get_state` returns for an entry with no DID document.
static NO_STATE: Value = Value::Null;

/// A did:webvh v2.0 log entry.
///
/// Unlike earlier versions, `state` may be absent: the DID document of the
/// previous entry then stays active.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry2_0 {
    /// format integer-prev_hash
    pub version_id: String,

    /// ISO 8601 date format
    pub version_time: Rfc3339Timestamp,

    /// Parameters for this LogEntry
    pub parameters: Parameters2_0,

    /// The DID document, if this entry publishes one.
    ///
    /// When present it is a JSON object with a string `id`; anything else
    /// (`null`, `{}`) is refused.
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "published_state"
    )]
    pub state: Option<Arc<Value>>,

    /// Data Integrity Proofs
    #[serde(skip_serializing_if = "Vec::is_empty", default, with = "stored_proof")]
    pub proof: Vec<affinidi_data_integrity::DataIntegrityProof>,

    /// The DID document still active from an earlier entry, when this one
    /// has no `state`. Set by [`LogEntry::inherit_state`]; not part of the
    /// published entry.
    #[serde(skip)]
    pub(crate) inherited_state: Option<Arc<Value>>,

    /// Stands for a DID whose heartbeat was missed: there is no document to
    /// return. See [`LogEntry::is_withheld`].
    #[serde(skip)]
    pub(crate) withheld: bool,
}

/// A `state` that is present must be a DID document.
fn published_state<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Arc<Value>>, D::Error> {
    let state = Value::deserialize(deserializer)?;
    check_state_shape(&state).map_err(D::Error::custom)?;
    Ok(Some(Arc::new(state)))
}

/// "A `state` that is present but is not a JSON object with a top-level `id`
/// MUST cause resolution to terminate."
pub(crate) fn check_state_shape(state: &Value) -> Result<(), &'static str> {
    if state.is_object() && state.get("id").is_some_and(Value::is_string) {
        Ok(())
    } else {
        Err("state must be a JSON object with a top-level string id; \
             leave state out to keep the active DID document")
    }
}

impl LogEntry2_0 {
    /// The DID document active at this entry, as shared JSON.
    pub(crate) fn active_state(&self) -> Option<&Arc<Value>> {
        self.state.as_ref().or(self.inherited_state.as_ref())
    }
}

impl_log_entry_common!(LogEntry2_0, crate::Version::V2_0, |entry| entry
    .active_state()
    .map_or(&NO_STATE, |s| &**s));

impl LogEntryCreate for LogEntry2_0 {
    fn create(
        version_id: String,
        version_time: Rfc3339Timestamp,
        parameters: Parameters,
        state: Value,
    ) -> Result<LogEntry, DIDWebVHError> {
        check_state_shape(&state).map_err(|e| DIDWebVHError::LogEntryError(e.to_string()))?;
        Ok(LogEntry::Spec2_0(LogEntry2_0 {
            version_id,
            version_time,
            parameters: parameters.into(),
            state: Some(Arc::new(state)),
            proof: vec![],
            inherited_state: None,
            withheld: false,
        }))
    }
}
