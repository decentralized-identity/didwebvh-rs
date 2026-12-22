/*!
 *   did:webvh v1.1 (draft) log entry parameters: the same as v1.0's.
 */

use crate::{Multibase, Version, parameters::Parameters, witness::Witnesses};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// did:webvh v1.1 parameters as they appear in a log entry.
///
/// None = field wasn't specified (the previous value carries forward)
/// Some(Empty Array/Object) = clear the value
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

    /// Keys that are authorized to update future log entries
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_keys: Option<Arc<Vec<Multibase>>>,

    /// Can you change the web address for this DID?
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portable: Option<bool>,

    /// Key pre-rotation: hashes of the keys the next entry's `updateKeys`
    /// may list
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
            update_keys: None,
            portable: None,
            next_key_hashes: None,
            witness: None,
            watchers: None,
            deactivated: None,
            ttl: None,
        }
    }
}

impl From<Parameters> for Parameters1_1 {
    fn from(value: Parameters) -> Self {
        Parameters1_1 {
            method: value.method.map(|_| Version::V1_1.to_string()),
            scid: value.scid,
            update_keys: value.update_keys,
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
            update_keys: value.update_keys,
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
            update_keys: Some(Arc::new(vec![Multibase::new("z6MkKey")])),
            next_key_hashes: Some(Arc::new(vec![Multibase::new("QmHash")])),
            portable: Some(true),
            ..Default::default()
        };
        let common: Parameters = p.clone().into();
        assert_eq!(common.method, Some(Version::V1_1));
        assert_eq!(common.update_keys, p.update_keys);
        let back: Parameters1_1 = common.into();
        assert_eq!(
            serde_json::to_value(&back).unwrap(),
            serde_json::to_value(&p).unwrap()
        );
    }
}
