//! Signing-key rules for did:webvh log entries.
//!
//! did:webvh v1.1 (draft, decentralized-identity/didwebvh PR #325) identifies
//! every signing key by its *canonical* [multikey]: base58btc (`z6Mk…`) for
//! Ed25519 and base64url (`ukC…` / `ukS…`) for ML-DSA-44 / ML-DSA-65, as the
//! W3C Quantum-Resistant Cryptosuites draft requires. "Each key has exactly
//! one multikey string", and that one string is what goes into the SCID's
//! signing key string, the `nextKeyHashes` hash input and the proof's
//! `verificationMethod`. This module holds those shared pieces:
//!
//! - [`ProofKey`]: the signing key a proof names, checked to be a
//!   `did:key:<mk>#<mk>` whose body and fragment agree;
//! - [`canonical_multikey`] / [`key_hash`]: the canonical string and its
//!   `nextKeyHashes` hash;
//! - [`v1_1_suite_for_key`]: the v1.1 cryptosuite table (one suite per key
//!   type; `mldsa87-jcs-2024` is *pending* in the draft and is refused);
//! - [`is_post_quantum_suite`]: what counts for the post-quantum ratchet;
//! - [`signing_key_string`]: the sorted, space-joined `versionId` input to a
//!   v1.1 SCID.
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
    /// Parses `did:key:<mk>#<mk>`, refusing a body and fragment that differ.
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
        let canonical = canonical_multikey(&self.multikey)?;
        if canonical != self.multikey {
            return Err(DIDWebVHError::ValidationError(format!(
                "signing key multikey {}… is not in the encoding did:webvh v1.1 requires for a \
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
/// for `eddsa-jcs-2022` (W3C EdDSA Cryptosuites). Applied to did:webvh v1.1
/// proofs only; v1.0 logs keep verifying whatever encoding they used.
pub(crate) fn require_canonical_proof_value(
    proof: &DataIntegrityProof,
) -> Result<(), DIDWebVHError> {
    let expected = match proof.cryptosuite {
        #[cfg(feature = "experimental-v1_1")]
        CryptoSuite::MlDsa44Jcs2024 | CryptoSuite::MlDsa65Jcs2024 => 'u',
        CryptoSuite::EddsaJcs2022 => 'z',
        _ => return Ok(()),
    };
    let found = proof.proof_value.as_deref().and_then(|v| v.chars().next());
    if found != Some(expected) {
        return Err(DIDWebVHError::ValidationError(format!(
            "{} proofValue must be multibase '{expected}' encoded in did:webvh v1.1, found {}",
            proof.cryptosuite,
            found.map_or_else(|| "none".to_string(), |c| format!("'{c}'")),
        )));
    }
    Ok(())
}

/// The fixed fragment of a did:key verification method for key types whose
/// multikey is base64url (`u…`): ML-DSA, under
/// [did-key-spec#78](https://github.com/w3c-ccg/did-key-spec/pull/78).
///
/// TO VERIFY BEFORE MERGING v1.1: this crate writes `#vm` ahead of both
/// specs. did-key-spec#78 is not merged, and the did:webvh v1.1 draft
/// (didwebvh#325) writes the long `#<mk>` form. Before v1.1 support leaves
/// draft, confirm `#vm` is what both specs settle on; if not, change what
/// [`did_key_verification_method`] writes. Both forms are read either way.
pub(crate) const DID_KEY_VM_FRAGMENT: &str = "vm";

/// The `<mk>` of a did:key verification method: `did:key:<mk>#<mk>`, or
/// `did:key:<mk>#vm` when `<mk>` is base64url (`u…`).
///
/// The did:webvh v1.1 draft writes `#<mk>`; did-key-spec#78 (approved, not
/// yet merged) gives the base64url key types the fixed fragment `vm`, so
/// that a post-quantum key is not repeated in the DID URL. Both are
/// accepted. Either way the key is the DID *body* — the bytes the signature
/// is verified against — so the fragment can never name a different key.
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
    let fixed_fragment = fragment == DID_KEY_VM_FRAGMENT && body.starts_with('u');
    if body.is_empty() || !(body == fragment || fixed_fragment) {
        return Err(invalid());
    }
    Ok(body)
}

/// The did:key verification method this crate writes for `multikey`:
/// `did:key:<mk>#vm` for a base64url (ML-DSA) multikey, else
/// `did:key:<mk>#<mk>`.
pub(crate) fn did_key_verification_method(multikey: &str) -> String {
    if multikey.starts_with('u') {
        format!("did:key:{multikey}#{DID_KEY_VM_FRAGMENT}")
    } else {
        format!("did:key:{multikey}#{multikey}")
    }
}

/// The key witness proofs are indexed by: a verification method in its
/// `did:key:<mk>#<mk>` form, so that `#vm` and `#<mk>` proofs by the same
/// witness are one witness ([`crate::witness::Witness::as_did_key`]).
/// Anything else is returned unchanged (and so matches no witness).
pub(crate) fn witness_index_key(vm: &str) -> std::borrow::Cow<'_, str> {
    match did_key_multikey(vm) {
        Ok(body) if !vm.ends_with(&format!("#{body}")) => {
            std::borrow::Cow::Owned(format!("did:key:{body}#{body}"))
        }
        _ => std::borrow::Cow::Borrowed(vm),
    }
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

/// The one cryptosuite a did:webvh v1.1 proof (log entry or witness) may use
/// with a key of `key_type`, or `None` when v1.1 accepts no proof by that
/// key type.
///
/// | key type  | cryptosuite        | post-quantum |
/// |-----------|--------------------|--------------|
/// | Ed25519   | `eddsa-jcs-2022`   | no           |
/// | ML-DSA-44 | `mldsa44-jcs-2024` | yes          |
/// | ML-DSA-65 | `mldsa65-jcs-2024` | yes          |
///
/// `mldsa87-jcs-2024` is *pending* in the draft: "resolvers MUST reject a
/// proof that uses it" until the W3C draft defines it, so ML-DSA-87 maps to
/// `None`, as do SLH-DSA and every RDFC suite.
pub(crate) fn v1_1_suite_for_key(key_type: KeyType) -> Option<CryptoSuite> {
    match key_type {
        KeyType::Ed25519 => Some(CryptoSuite::EddsaJcs2022),
        #[cfg(feature = "experimental-v1_1")]
        KeyType::MlDsa44 => Some(CryptoSuite::MlDsa44Jcs2024),
        #[cfg(feature = "experimental-v1_1")]
        KeyType::MlDsa65 => Some(CryptoSuite::MlDsa65Jcs2024),
        _ => None,
    }
}

/// Is `suite` one of the v1.1 cryptosuites (any key type)?
pub(crate) fn is_v1_1_suite(suite: CryptoSuite) -> bool {
    match suite {
        CryptoSuite::EddsaJcs2022 => true,
        #[cfg(feature = "experimental-v1_1")]
        CryptoSuite::MlDsa44Jcs2024 | CryptoSuite::MlDsa65Jcs2024 => true,
        _ => false,
    }
}

/// Does `suite` count as a post-quantum proof for the v1.1 rule that once an
/// entry has one, every later entry must?
///
/// Every JCS post-quantum suite this crate can verify counts, so that a v1.0
/// log built with the `experimental-pqc` feature, then upgraded, keeps the
/// ratchet it already had.
pub(crate) fn is_post_quantum_suite(suite: CryptoSuite) -> bool {
    match suite {
        #[cfg(any(feature = "experimental-v1_1", feature = "experimental-pqc"))]
        CryptoSuite::MlDsa44Jcs2024
        | CryptoSuite::MlDsa65Jcs2024
        | CryptoSuite::MlDsa87Jcs2024
        | CryptoSuite::SlhDsa128Jcs2024 => true,
        _ => false,
    }
}

/// The *signing key string* of a v1.1 first entry: the multikeys of every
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

    /// Spec PR #325, example 10: whatever the proof order, the string is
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
        assert_eq!(did_key_multikey(&format!("did:key:{u}#{u}")).unwrap(), u);
        assert!(did_key_multikey(&format!("did:key:{z}#vm")).is_err());
        assert!(did_key_multikey(&format!("did:key:{u}#key-1")).is_err());
        assert!(did_key_multikey("did:key:#vm").is_err());

        assert_eq!(did_key_verification_method(u), format!("did:key:{u}#vm"));
        assert_eq!(did_key_verification_method(z), format!("did:key:{z}#{z}"));
        assert_eq!(
            witness_index_key(&format!("did:key:{u}#vm")),
            format!("did:key:{u}#{u}")
        );
        assert_eq!(
            witness_index_key(&format!("did:key:{z}#{z}")),
            format!("did:key:{z}#{z}")
        );
        assert_eq!(witness_index_key("did:key:x#y"), "did:key:x#y");
    }

    #[test]
    fn ed25519_canonical_is_base58btc() {
        let secret = Secret::generate_ed25519(None, Some(&[3u8; 32]));
        let mk = secret.get_public_keymultibase().unwrap();
        assert_eq!(canonical_multikey(&mk).unwrap(), mk);
        assert_eq!(
            v1_1_suite_for_key(KeyType::Ed25519),
            Some(CryptoSuite::EddsaJcs2022)
        );
    }

    #[cfg(feature = "experimental-v1_1")]
    #[test]
    fn ml_dsa_canonical_is_base64url() {
        let secret = Secret::generate_ml_dsa_44(None, Some(&[3u8; 32]));
        let legacy = secret.get_public_keymultibase().unwrap();
        let canonical = secret.get_public_multikey().unwrap();
        assert!(canonical.starts_with("ukC"));
        assert_eq!(canonical_multikey(&legacy).unwrap(), canonical);
        assert_eq!(canonical_multikey(&canonical).unwrap(), canonical);

        let vm = format!("did:key:{legacy}#{legacy}");
        let key = ProofKey::from_verification_method(&vm).unwrap();
        assert!(key.require_canonical().is_err());
        let vm = format!("did:key:{canonical}#{canonical}");
        let key = ProofKey::from_verification_method(&vm).unwrap();
        key.require_canonical().unwrap();
        assert_eq!(key.key_type, KeyType::MlDsa44);
    }

    #[cfg(feature = "experimental-v1_1")]
    #[test]
    fn v1_1_suite_table() {
        assert_eq!(
            v1_1_suite_for_key(KeyType::MlDsa44),
            Some(CryptoSuite::MlDsa44Jcs2024)
        );
        assert_eq!(
            v1_1_suite_for_key(KeyType::MlDsa65),
            Some(CryptoSuite::MlDsa65Jcs2024)
        );
        // Pending in the draft: refused.
        assert_eq!(v1_1_suite_for_key(KeyType::MlDsa87), None);
        assert_eq!(v1_1_suite_for_key(KeyType::SlhDsaSha2_128s), None);
        assert_eq!(v1_1_suite_for_key(KeyType::P256), None);
        assert!(is_post_quantum_suite(CryptoSuite::MlDsa65Jcs2024));
        assert!(!is_post_quantum_suite(CryptoSuite::EddsaJcs2022));
        assert!(!is_v1_1_suite(CryptoSuite::MlDsa87Jcs2024));
    }
}
