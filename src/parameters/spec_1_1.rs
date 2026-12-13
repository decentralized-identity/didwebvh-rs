/*!
 *   did:webvh v1.1 (draft) log entry parameters.
 *
 *   v1.1 removes `updateKeys`: keys are authorized by the SCID (first entry)
 *   and by their hashes in `nextKeyHashes` (later entries). This type has no
 *   `updateKeys` field, and [`LogEntry::deserialize_string`] refuses a v1.1
 *   entry whose `parameters` contain one, so a v1.1 entry cannot carry it.
 *
 *   [`LogEntry::deserialize_string`]: crate::log_entry::LogEntry::deserialize_string
 */

use crate::{Multibase, Version, parameters::Parameters, witness::Witnesses};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// did:webvh v1.1 parameters as they appear in a log entry.
///
/// None = field wasn't specified (the previous value carries forward)
/// Some(Empty Array/Object) = clear the value — for `nextKeyHashes` this
/// stops all further updates
/// Some(Value) = set to new value
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(rename_all = "camelCase")]
pub struct Parameters1_1 {
    /// DID version specification: `did:webvh:1.1`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,

    /// Self Certifying Identifier
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scid: Option<Arc<String>>,

    /// Can you change the web address for this DID?
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portable: Option<bool>,

    /// Hashes of the keys authorized to sign later log entries. Required in
    /// the first entry; `[]` stops further updates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_key_hashes: Option<Arc<Vec<Multibase>>>,

    /// Parameters for witness nodes
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<Arc<Witnesses>>,

    /// DID watchers for this DID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watchers: Option<Arc<Vec<String>>>,

    /// Has this DID been revoked?
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deactivated: Option<bool>,

    /// time to live in seconds for a resolved DID document
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
}

impl Default for Parameters1_1 {
    fn default() -> Self {
        Parameters1_1 {
            method: Some(Version::V1_1.to_string()),
            scid: None,
            portable: None,
            next_key_hashes: None,
            witness: None,
            watchers: None,
            deactivated: None,
            ttl: None,
        }
    }
}

/// Drops `update_keys`: creation refuses it under v1.1 before converting
/// (see `Parameters::diff`), so nothing is lost.
impl From<Parameters> for Parameters1_1 {
    fn from(value: Parameters) -> Self {
        Parameters1_1 {
            method: value.method.map(|_| Version::V1_1.to_string()),
            scid: value.scid,
            portable: value.portable,
            next_key_hashes: value.next_key_hashes,
            witness: value.witness,
            watchers: value.watchers,
            deactivated: value.deactivated,
            ttl: value.ttl,
        }
    }
}

impl From<Parameters1_1> for Parameters {
    fn from(value: Parameters1_1) -> Parameters {
        Parameters {
            method: value.method.map(|_| Version::V1_1),
            scid: value.scid,
            portable: value.portable,
            next_key_hashes: value.next_key_hashes,
            witness: value.witness,
            watchers: value.watchers,
            deactivated: value.deactivated,
            ttl: value.ttl,
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Absent fields are not serialized, so an entry hash covers only what
    /// the entry set.
    #[test]
    fn absent_fields_do_not_serialize() {
        let p = Parameters1_1 {
            method: None,
            ..Default::default()
        };
        assert_eq!(serde_json::to_string(&p).unwrap(), "{}");
    }

    #[test]
    fn round_trips_through_common_parameters() {
        let p = Parameters1_1 {
            scid: Some(Arc::new("Qm123".to_string())),
            next_key_hashes: Some(Arc::new(vec![Multibase::new("QmHash")])),
            portable: Some(true),
            ..Default::default()
        };
        let common: Parameters = p.clone().into();
        assert_eq!(common.method, Some(Version::V1_1));
        assert!(common.update_keys.is_none());
        let back: Parameters1_1 = common.into();
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            serde_json::to_value(&p).unwrap()
        );
    }
}
