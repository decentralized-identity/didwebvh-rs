//! How the `proof` of a did:webvh v1.1 or v2.0 log entry is read and written.
//!
//! It may be one Data Integrity proof object or an array of them (a proof
//! set). Both are read; an array is always written. The entry hash does not
//! cover `proof`, so this changes no versionId.

use affinidi_data_integrity::DataIntegrityProof;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use serde_json::Value;

pub(crate) fn serialize<S: Serializer>(
    proofs: &[DataIntegrityProof],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    proofs.serialize(serializer)
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<DataIntegrityProof>, D::Error> {
    let proofs = match Value::deserialize(deserializer)? {
        Value::Array(proofs) => proofs,
        proof @ Value::Object(_) => vec![proof],
        other => {
            let kind = match other {
                Value::Null => "null",
                Value::Bool(_) => "a boolean",
                Value::Number(_) => "a number",
                _ => "a string",
            };
            return Err(D::Error::custom(format!(
                "proof must be an object or an array of objects, not {kind}"
            )));
        }
    };
    proofs
        .into_iter()
        .map(|p| serde_json::from_value(p).map_err(D::Error::custom))
        .collect()
}
