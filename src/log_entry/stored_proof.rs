//! How the `proof` of a did:webvh v1.1 or v2.0 log entry is read and written.
//!
//! - `proof` may be one Data Integrity proof object or an array of them (a
//!   proof set). Both are read; an array is always written. The entry hash
//!   does not cover `proof`, so this changes no versionId.
//! - A stored v2.0 proof may name its key by hash: `verificationHash` in place of
//!   `verificationMethod` (§Proof Verification Methods). `DataIntegrityProof`
//!   has no such member, so it is held as a marker in `verification_method`
//!   (see [`crate::key_auth::proof_verification_hash`]) until the verifier
//!   restores the real one.

use affinidi_data_integrity::DataIntegrityProof;
use serde::{Deserialize, Deserializer, Serializer, de::Error as _, ser::Error as _};
use serde_json::Value;

use crate::key_auth;

const METHOD: &str = "verificationMethod";
const HASH: &str = "verificationHash";

/// Reads one stored proof. It must have exactly one of `verificationMethod`
/// and `verificationHash`.
pub(crate) fn from_value(mut value: Value) -> Result<DataIntegrityProof, String> {
    let Some(members) = value.as_object_mut() else {
        return Err("a proof must be a JSON object".to_string());
    };
    match (members.remove(HASH), members.contains_key(METHOD)) {
        (None, true) => {}
        (Some(Value::String(hash)), false) => {
            members.insert(
                METHOD.to_string(),
                Value::String(key_auth::verification_hash_marker(&hash)),
            );
            return serde_json::from_value(value).map_err(|e| e.to_string());
        }
        (Some(_), false) => return Err(format!("a proof's {HASH} must be a string")),
        (Some(_), true) => {
            return Err(format!(
                "a proof must not have both a {METHOD} and a {HASH}"
            ));
        }
        (None, false) => return Err(format!("a proof must have a {METHOD} or a {HASH}")),
    }
    let proof: DataIntegrityProof = serde_json::from_value(value).map_err(|e| e.to_string())?;
    if key_auth::proof_verification_hash(&proof).is_some() {
        // Only this module writes the marker; never accept it from outside.
        return Err(format!("a proof's {METHOD} must be a did:key DID URL"));
    }
    Ok(proof)
}

/// The stored JSON form of `proof`.
pub(crate) fn to_value(proof: &DataIntegrityProof) -> Result<Value, serde_json::Error> {
    let mut value = serde_json::to_value(proof)?;
    if let Some(hash) = key_auth::proof_verification_hash(proof)
        && let Some(members) = value.as_object_mut()
    {
        members.remove(METHOD);
        members.insert(HASH.to_string(), Value::String(hash.to_string()));
    }
    Ok(value)
}

pub(crate) fn serialize<S: Serializer>(
    proofs: &[DataIntegrityProof],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let values = proofs
        .iter()
        .map(to_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(S::Error::custom)?;
    serializer.collect_seq(values)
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
        .map(|p| from_value(p).map_err(D::Error::custom))
        .collect()
}

/// The v1.1 form: one proof object or an array, without `verificationHash`,
/// which only v2.0 has.
pub(crate) mod by_method {
    use super::{DataIntegrityProof, Deserializer, HASH, Serializer, key_auth};
    use serde::de::Error as _;

    pub(crate) fn serialize<S: Serializer>(
        proofs: &[DataIntegrityProof],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        super::serialize(proofs, serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<DataIntegrityProof>, D::Error> {
        let proofs = super::deserialize(deserializer)?;
        if proofs
            .iter()
            .any(|p| key_auth::proof_verification_hash(p).is_some())
        {
            return Err(D::Error::custom(format!(
                "a did:webvh:1.1 proof must have a verificationMethod, not a {HASH}"
            )));
        }
        Ok(proofs)
    }
}
