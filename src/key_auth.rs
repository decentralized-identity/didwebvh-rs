//! Signing-key rules for did:webvh log entries.
//!
//! did:webvh v1.1 and v2.0 (drafts, decentralized-identity/didwebvh PRs #324,
//! and #316 and #319) identify
//! every signing key by its *canonical* [multikey]: base58btc (`z6Mk…`) for
//! Ed25519 and base64url (`ukC…` / `ukS…`) for ML-DSA-44 / ML-DSA-65, as the
//! W3C Quantum-Resistant Cryptosuites draft requires. "Each key has exactly
//! one multikey string", and that one string is what goes into the SCID's
//! signing key string, the `nextKeyHashes` hash input and the proof's
//! `verificationMethod`. This module holds those shared pieces:
//!
//! - [`ProofKey`]: the signing key a proof names, checked to be a
//!   did:key verification method in the one form its key type takes;
//! - [`canonical_multikey`] / [`key_hash`]: the canonical string and its
//!   `nextKeyHashes` hash;
//! - [`is_post_quantum_suite`]: what counts for the post-quantum ratchet;
//! - [`signing_key_string`]: the sorted, space-joined `versionId` input to a
//!   v2.0 SCID.
//!
//! [multikey]: https://www.w3.org/TR/cid-1.0/#Multikey

use affinidi_data_integrity::{DataIntegrityProof, crypto_suites::CryptoSuite};
use affinidi_secrets_resolver::secrets::KeyType;
use base58::ToBase58;
use sha2::{Digest, Sha256};

use crate::{DIDWebVHError, log_entry::encode_sha256_multihash};

/// The signing key named by a proof's `verificationMethod`.
#[derive(Clone, Debug)]
pub(crate) struct ProofKey {
    /// The multikey exactly as it appears in the `verificationMethod`.
    pub multikey: String,
    /// The key type decoded from the multikey.
    pub key_type: KeyType,
    /// Raw public key bytes.
    pub public_key_bytes: Vec<u8>,
}

impl ProofKey {
    /// Parses `did:key:<mk>#<mk>`, or `did:key:<mk>#vm` for ML-DSA, refusing
    /// any other fragment.
    ///
    /// Signature verification uses the key decoded from the DID *body*, so a
    /// fragment that names a different key than the body must never be
    /// accepted: authorization checked against the fragment would then
    /// authorize a signature made by the body's key.
    pub(crate) fn from_verification_method(vm: &str) -> Result<Self, DIDWebVHError> {
        let multikey = did_key_multikey(vm)?;
        let resolved = affinidi_data_integrity::did_vm::resolve_did_key(vm).map_err(|e| {
            DIDWebVHError::InvalidMethodIdentifier(format!(
                "could not resolve did:key verificationMethod {vm}: {e}"
            ))
        })?;
        Ok(ProofKey {
            multikey: multikey.to_string(),
            key_type: resolved.key_type,
            public_key_bytes: resolved.public_key_bytes,
        })
    }

    /// Parses the signing key of `proof`. See [`Self::from_verification_method`].
    pub(crate) fn from_proof(proof: &DataIntegrityProof) -> Result<Self, DIDWebVHError> {
        Self::from_verification_method(&proof.verification_method)
    }

    /// Errors unless the multikey is in its canonical encoding.
    pub(crate) fn require_canonical(&self) -> Result<(), DIDWebVHError> {
        // The multikey has been decoded, and base58btc has one string for any
        // bytes, so for Ed25519 the prefix decides. (base64url does not: its
        // last character can carry unused bits.)
        if self.key_type == KeyType::Ed25519 && self.multikey.starts_with('z') {
            return Ok(());
        }
        let canonical = canonical_multikey(&self.multikey)?;
        if canonical != self.multikey {
            return Err(DIDWebVHError::ValidationError(format!(
                "signing key multikey {}… is not in the encoding did:webvh requires for a \
                 {:?} key (expected {}…): ML-DSA keys are base64url ('u'), Ed25519 keys \
                 base58btc ('z')",
                prefix(&self.multikey),
                self.key_type,
                prefix(&canonical),
            )));
        }
        Ok(())
    }
}

/// Errors unless `proof`'s `proofValue` uses the multibase encoding its
/// cryptosuite specifies: base64url (`u`) for `mldsa44-jcs-2024` and
/// `mldsa65-jcs-2024` (W3C Quantum-Resistant Cryptosuites), base58btc (`z`)
/// for `eddsa-jcs-2022` (W3C EdDSA Cryptosuites). Applied from did:webvh v1.1
/// on; v1.0 logs keep verifying whatever encoding they used.
pub(crate) fn require_canonical_proof_value(
    proof: &DataIntegrityProof,
) -> Result<(), DIDWebVHError> {
    let expected = match proof.cryptosuite {
        #[cfg(feature = "experimental-pqc")]
        CryptoSuite::MlDsa44Jcs2024 | CryptoSuite::MlDsa65Jcs2024 => 'u',
        CryptoSuite::EddsaJcs2022 => 'z',
        _ => return Ok(()),
    };
    let found = proof.proof_value.as_deref().and_then(|v| v.chars().next());
    if found != Some(expected) {
        return Err(DIDWebVHError::ValidationError(format!(
            "{} proofValue must be multibase '{expected}' encoded, found {}",
            proof.cryptosuite,
            found.map_or_else(|| "none".to_string(), |c| format!("'{c}'")),
        )));
    }
    Ok(())
}

/// The `<mk>` of a did:key verification method in the one form its key type
/// takes: `did:key:<mk>#vm` for a base64url (`u…`, ML-DSA) multikey, otherwise
/// `did:key:<mk>#<mk>` (did:key, w3c-ccg/did-key-spec#78; didwebvh "Proof
/// Verification Methods"). Any other form is refused.
///
/// The key is the DID *body*, the bytes the signature is verified against,
/// so the fragment can never name a different key.
pub(crate) fn did_key_multikey(vm: &str) -> Result<&str, DIDWebVHError> {
    let invalid = || {
        DIDWebVHError::ValidationError(format!(
            "verificationMethod ({vm}) must be a did:key DID URL of the form \
             did:key:<multikey>#<multikey>, or did:key:<multikey>#vm for a base64url \
             (ML-DSA) multikey"
        ))
    };
    let (did, fragment) = vm.split_once('#').ok_or_else(invalid)?;
    let body = did.strip_prefix("did:key:").ok_or_else(invalid)?;
    let expected = if body.starts_with('u') { "vm" } else { body };
    if body.is_empty() || fragment != expected {
        return Err(invalid());
    }
    Ok(body)
}

/// The did:key verification method this crate writes for `multikey`. The
/// inverse of [`did_key_multikey`].
pub(crate) fn did_key_verification_method(multikey: &str) -> String {
    let fragment = if multikey.starts_with('u') {
        "vm"
    } else {
        multikey
    };
    format!("did:key:{multikey}#{fragment}")
}

/// The key witness proofs are indexed by: the hash of the signing key's
/// canonical multikey, so that every way of naming one witness (`#vm`, the
/// older `#<mk>`, a hash `id`) finds the same proofs. A verification method
/// that names no did:key is returned unchanged, and so matches no witness.
pub(crate) fn witness_index_key(vm: &str) -> String {
    match vm.strip_prefix("did:key:").and_then(|v| v.split_once('#')) {
        Some((body, fragment)) if !body.is_empty() && (fragment == body || fragment == "vm") => {
            key_hash(&canonical_or_raw(body))
        }
        _ => vm.to_string(),
    }
}

/// How a proof that has a `verificationHash` and no `verificationMethod` is
/// held in memory: `verificationHash:<hash>` in `verification_method`. It is
/// not a DID URL, so code that does not know it refuses the proof rather than
/// verifying it against a wrong key. `log_entry::stored_proof` converts to and
/// from the JSON form.
const VERIFICATION_HASH_PREFIX: &str = "verificationHash:";

/// The `verificationHash` of a proof that has one.
pub(crate) fn proof_verification_hash(proof: &DataIntegrityProof) -> Option<&str> {
    proof
        .verification_method
        .strip_prefix(VERIFICATION_HASH_PREFIX)
}

/// The in-memory `verification_method` for a proof with `verificationHash`
/// `hash`. See [`VERIFICATION_HASH_PREFIX`].
pub(crate) fn verification_hash_marker(hash: &str) -> String {
    [VERIFICATION_HASH_PREFIX, hash].concat()
}

/// Is `value` a base58btc SHA-256 multihash, the one hash format did:webvh
/// permits for `nextKeyHashes`, `verificationHash` and witness `id` values?
pub(crate) fn is_key_hash(value: &str) -> bool {
    // 34 bytes encode to 46 characters. Decoding is quadratic, so check the
    // length of this untrusted text first.
    value.len() == 46
        && base58::FromBase58::from_base58(value)
            .is_ok_and(|bytes| bytes.len() == 34 && bytes[..2] == [0x12, 0x20])
}

/// Re-encodes a multikey in the encoding its key type requires (base64url
/// for ML-DSA, base58btc otherwise). Errors if `multikey` does not decode.
pub(crate) fn canonical_multikey(multikey: &str) -> Result<String, DIDWebVHError> {
    let (codec, bytes) = affinidi_encoding::decode_multikey_with_codec(multikey).map_err(|e| {
        DIDWebVHError::ValidationError(format!("invalid multikey {}…: {e}", prefix(multikey)))
    })?;
    Ok(affinidi_encoding::encode_multikey_canonical(codec, &bytes))
}

/// The canonical multikey when `multikey` decodes, else `multikey` as is.
///
/// Used where a v1.0 entry's `updateKeys` are recorded as used keys: v1.0 did
/// not require them to decode, and refusing a v1.0 log for an undecodable key
/// it never signed with is not this module's job.
pub(crate) fn canonical_or_raw(multikey: &str) -> String {
    canonical_multikey(multikey).unwrap_or_else(|_| multikey.to_string())
}

/// `base58btc(multihash(sha256(multikey)))` — the `nextKeyHashes` value of a
/// key (the same value as `Secret::base58_hash_string`, without the
/// multibase prefix).
pub(crate) fn key_hash(multikey: &str) -> String {
    let digest = Sha256::digest(multikey.as_bytes());
    encode_sha256_multihash(digest.as_slice()).to_base58()
}

/// Does `suite` count as a post-quantum proof for the v1.1 rule that once an
/// entry has one, every later entry must?
///
/// Every JCS post-quantum suite this crate can verify counts, so that a v1.0
/// log built with the `experimental-pqc` feature, then upgraded, keeps the
/// ratchet it already had.
pub(crate) fn is_post_quantum_suite(suite: CryptoSuite) -> bool {
    match suite {
        #[cfg(feature = "experimental-pqc")]
        CryptoSuite::MlDsa44Jcs2024
        | CryptoSuite::MlDsa65Jcs2024
        | CryptoSuite::MlDsa87Jcs2024
        | CryptoSuite::SlhDsa128Jcs2024 => true,
        _ => false,
    }
}

/// The *signing key string* of a v2.0 first entry: the multikeys of every
/// key that signs it, sorted by Unicode code point (byte order for ASCII,
/// never locale- or case-dependent) and joined by single spaces.
///
/// Errors if a key appears twice: "a key MUST NOT sign more than one of its
/// proofs".
pub(crate) fn signing_key_string(multikeys: &[String]) -> Result<String, DIDWebVHError> {
    if multikeys.is_empty() {
        return Err(DIDWebVHError::ValidationError(
            "the first log entry must have at least one proof".to_string(),
        ));
    }
    let mut sorted: Vec<&str> = multikeys.iter().map(String::as_str).collect();
    // `str`'s `Ord` is byte-wise lexicographic, i.e. code-point order for
    // UTF-8 — exactly what the spec requires.
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0] == w[1]) {
        return Err(DIDWebVHError::ValidationError(
            "a key must not sign more than one proof of a log entry".to_string(),
        ));
    }
    Ok(sorted.join(" "))
}

/// A short prefix of a (possibly 2,600-character) multikey for messages.
fn prefix(multikey: &str) -> &str {
    multikey.get(..12).unwrap_or(multikey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_secrets_resolver::secrets::Secret;

    #[test]
    fn key_hash_matches_secrets_resolver() {
        let k = "z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr";
        assert_eq!(key_hash(k), Secret::base58_hash_string(k).unwrap());
    }

    #[test]
    fn key_hash_format() {
        assert!(is_key_hash(&key_hash("z6Mk")));
        for bad in [
            "",
            "QmHash",
            "z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr",
            // The multibase-prefixed form of a valid hash.
            &format!("z{}", key_hash("z6Mk")),
            // A SHA-512 code (0x13) with a 32-byte digest.
            &[&[0x13, 0x20][..], &[7; 32]].concat().to_base58(),
        ] {
            assert!(!is_key_hash(bad), "{bad}");
        }
    }

    /// Spec PR #316: whatever the proof order, the string is
    /// built sorted.
    #[test]
    fn signing_key_string_sorts_and_joins() {
        let a = "z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr".to_string();
        let b = "z6MkiVXoF8CySUKnJNLkNMHuxyEy4mQAEUiz4bK5Ae7zguNK".to_string();
        let expected = format!("{a} {b}");
        assert_eq!(
            signing_key_string(&[b.clone(), a.clone()]).unwrap(),
            expected
        );
        assert_eq!(signing_key_string(&[a.clone(), b]).unwrap(), expected);
        assert_eq!(signing_key_string(std::slice::from_ref(&a)).unwrap(), a);
    }

    /// Code-point order, not case-insensitive: 'Z' (0x5A) sorts before 'a'.
    #[test]
    fn signing_key_string_is_code_point_ordered() {
        let keys = vec!["za".to_string(), "zZ".to_string()];
        assert_eq!(signing_key_string(&keys).unwrap(), "zZ za");
    }

    #[test]
    fn signing_key_string_refuses_duplicates_and_empty() {
        let a = "z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr".to_string();
        assert!(signing_key_string(&[a.clone(), a]).is_err());
        assert!(signing_key_string(&[]).is_err());
    }

    #[test]
    fn did_key_multikey_requires_matching_fragment() {
        let a = "z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr";
        let b = "z6MkiVXoF8CySUKnJNLkNMHuxyEy4mQAEUiz4bK5Ae7zguNK";
        assert_eq!(did_key_multikey(&format!("did:key:{a}#{a}")).unwrap(), a);
        assert!(did_key_multikey(&format!("did:key:{a}#{b}")).is_err());
        assert!(did_key_multikey(&format!("did:web:{a}#{a}")).is_err());
        assert!(did_key_multikey(&format!("did:key:{a}")).is_err());
        assert!(did_key_multikey("did:key:#").is_err());
    }

    #[test]
    fn did_key_vm_fragment_only_for_base64url_keys() {
        let z = "z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr";
        let u = "ukCAAAA";
        assert_eq!(did_key_multikey(&format!("did:key:{u}#vm")).unwrap(), u);
        assert!(did_key_multikey(&format!("did:key:{u}#{u}")).is_err());
        assert!(did_key_multikey(&format!("did:key:{z}#vm")).is_err());
        assert!(did_key_multikey(&format!("did:key:{u}#key-1")).is_err());
        assert!(did_key_multikey("did:key:#vm").is_err());

        assert_eq!(did_key_verification_method(u), format!("did:key:{u}#vm"));
        assert_eq!(did_key_verification_method(z), format!("did:key:{z}#{z}"));
        let by_vm = witness_index_key(&format!("did:key:{u}#vm"));
        assert_eq!(by_vm, witness_index_key(&format!("did:key:{u}#{u}")));
        assert_eq!(witness_index_key(&format!("did:key:{z}#{z}")), key_hash(z));
        assert_eq!(witness_index_key("did:key:x#y"), "did:key:x#y");
    }

    #[test]
    fn ed25519_canonical_is_base58btc() {
        let secret = Secret::generate_ed25519(None, Some(&[3u8; 32]));
        let mk = secret.get_public_keymultibase().unwrap();
        assert_eq!(canonical_multikey(&mk).unwrap(), mk);
        assert_eq!(
            crate::Version::V1_1.suite_for_key(KeyType::Ed25519),
            Some(CryptoSuite::EddsaJcs2022)
        );
    }

    #[cfg(feature = "experimental-pqc")]
    #[test]
    fn ml_dsa_canonical_is_base64url() {
        let secret = Secret::generate_ml_dsa_44(None, Some(&[3u8; 32]));
        let legacy = secret.get_public_keymultibase().unwrap();
        let canonical = secret.get_public_multikey().unwrap();
        assert!(canonical.starts_with("ukC"));
        assert_eq!(canonical_multikey(&legacy).unwrap(), canonical);
        assert_eq!(canonical_multikey(&canonical).unwrap(), canonical);

        // A base58btc ML-DSA did:key does not even decode (did-key-spec#78).
        let vm = format!("did:key:{legacy}#{legacy}");
        assert!(ProofKey::from_verification_method(&vm).is_err());
        let vm = format!("did:key:{canonical}#vm");
        let key = ProofKey::from_verification_method(&vm).unwrap();
        key.require_canonical().unwrap();
        assert_eq!(key.key_type, KeyType::MlDsa44);
    }

    #[cfg(feature = "experimental-pqc")]
    #[test]
    fn v1_1_suite_table() {
        assert_eq!(
            crate::Version::V1_1.suite_for_key(KeyType::MlDsa44),
            Some(CryptoSuite::MlDsa44Jcs2024)
        );
        assert_eq!(
            crate::Version::V1_1.suite_for_key(KeyType::MlDsa65),
            Some(CryptoSuite::MlDsa65Jcs2024)
        );
        // Pending in the draft: refused.
        assert_eq!(crate::Version::V1_1.suite_for_key(KeyType::MlDsa87), None);
        assert_eq!(
            crate::Version::V1_1.suite_for_key(KeyType::SlhDsaSha2_128s),
            None
        );
        assert_eq!(crate::Version::V1_1.suite_for_key(KeyType::P256), None);
        assert!(is_post_quantum_suite(CryptoSuite::MlDsa65Jcs2024));
        assert!(!is_post_quantum_suite(CryptoSuite::EddsaJcs2022));
    }
}
