/*!
 *   did:webvh v2.0 (draft) log entry parameters: those of v2.0, plus
 *   `heartbeat`. Like v2.0 there is no `updateKeys`, and
 *   [`LogEntry::deserialize_string`] refuses an entry that has one.
 *
 *   [`LogEntry::deserialize_string`]: crate::log_entry::LogEntry::deserialize_string
 */

use crate::{Multibase, Version, parameters::Parameters, witness::Witnesses};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// did:webvh v2.0 parameters as they appear in a log entry.
///
/// None = field wasn't specified (the previous value carries forward)
/// Some(Empty Array/Object) = clear the value — for `nextKeyHashes` this
/// stops all further updates
/// Some(Value) = set to new value
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[serde(rename_all = "camelCase")]
pub struct Parameters2_0 {
    /// DID version specification: `did:webvh:2.0`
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

    /// How long after this entry the next one must be published, as an ISO
    /// 8601 duration (`P30D`), or the DID is deactivated. It cannot be
    /// changed or removed once set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<Arc<String>>,
}

impl Default for Parameters2_0 {
    fn default() -> Self {
        Parameters2_0 {
            method: Some(Version::V2_0.to_string()),
            scid: None,
            portable: None,
            next_key_hashes: None,
            witness: None,
            watchers: None,
            deactivated: None,
            ttl: None,
            heartbeat: None,
        }
    }
}

/// Drops `update_keys`: creation refuses it under v2.0 before converting
/// (see `Parameters::diff`), so nothing is lost.
impl From<Parameters> for Parameters2_0 {
    fn from(value: Parameters) -> Self {
        Parameters2_0 {
            method: value.method.map(|_| Version::V2_0.to_string()),
            scid: value.scid,
            portable: value.portable,
            next_key_hashes: value.next_key_hashes,
            witness: value.witness,
            watchers: value.watchers,
            deactivated: value.deactivated,
            ttl: value.ttl,
            heartbeat: value.heartbeat,
        }
    }
}

impl From<Parameters2_0> for Parameters {
    fn from(value: Parameters2_0) -> Parameters {
        Parameters {
            method: value.method.map(|_| Version::V2_0),
            scid: value.scid,
            portable: value.portable,
            next_key_hashes: value.next_key_hashes,
            witness: value.witness,
            watchers: value.watchers,
            deactivated: value.deactivated,
            ttl: value.ttl,
            heartbeat: value.heartbeat,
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
        let p = Parameters2_0 {
            method: None,
            ..Default::default()
        };
        assert_eq!(serde_json::to_string(&p).unwrap(), "{}");
    }

    #[test]
    fn round_trips_through_common_parameters() {
        let p = Parameters2_0 {
            scid: Some(Arc::new("Qm123".to_string())),
            next_key_hashes: Some(Arc::new(vec![Multibase::new("QmHash")])),
            portable: Some(true),
            heartbeat: Some(Arc::new("P30D".to_string())),
            ..Default::default()
        };
        let common: Parameters = p.clone().into();
        assert_eq!(common.method, Some(Version::V2_0));
        assert!(common.update_keys.is_none());
        let back: Parameters2_0 = common.into();
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            serde_json::to_value(&p).unwrap()
        );
    }
}
