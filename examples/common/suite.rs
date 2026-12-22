//! Shared clap `ValueEnum` for picking a cryptographic suite in examples.
//!
//! Kept under `examples/common/` rather than the library crate because
//! `clap::ValueEnum` isn't something a library should impose on downstream
//! consumers. Each example pulls this in with
//! `#[path = "common/suite.rs"] mod suite;`.
//!
//! Classical suites are always available. The post-quantum suites did:webvh
//! 1.1 and 2.0 (drafts) permit, `ml-dsa-44` and `ml-dsa-65`, are gated on the
//! `experimental-v1_1` and `experimental-v2_0` Cargo features —
//! the clap variant literally does not exist without the feature, so
//! passing `--key-type ml-dsa-44` on a build without the feature fails
//! at argument parsing with a clear "invalid value" rather than a
//! cryptic runtime error.

use std::sync::Arc;

use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use clap::ValueEnum;
use didwebvh_rs::{Multibase, Version, parameters::Parameters};

/// Cryptographic suites that examples can generate keys for.
///
/// Maps 1:1 onto [`KeyType`] via [`Suite::key_type`]. Strings match the
/// didwebvh / Data Integrity cryptosuite naming where sensible.
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
#[allow(clippy::enum_variant_names)] // PQC names repeat for a reason.
pub enum Suite {
    /// Ed25519 — signing only. Classical default.
    #[default]
    #[value(name = "ed25519")]
    Ed25519,
    /// NIST P-256. Signing + ECDH.
    #[value(name = "p-256")]
    P256,
    /// NIST P-384. Signing + ECDH, higher security margin.
    #[value(name = "p-384")]
    P384,
    /// secp256k1. Bitcoin / Ethereum ecosystems.
    #[value(name = "secp256k1")]
    Secp256k1,
    /// ML-DSA-44 (FIPS 204). Post-quantum signing with `mldsa44-jcs-2024`.
    ///
    /// did:webvh 1.1 or 2.0 (draft) — experimental.
    #[cfg(any(feature = "experimental-v1_1", feature = "experimental-v2_0"))]
    #[value(name = "ml-dsa-44")]
    MlDsa44,
    /// ML-DSA-65 (FIPS 204). Post-quantum signing with `mldsa65-jcs-2024`.
    ///
    /// did:webvh 1.1 or 2.0 (draft) — experimental.
    #[cfg(any(feature = "experimental-v1_1", feature = "experimental-v2_0"))]
    #[value(name = "ml-dsa-65")]
    MlDsa65,
}

impl Suite {
    /// Convert to the underlying [`KeyType`] the library works with.
    #[must_use]
    pub fn key_type(self) -> KeyType {
        match self {
            Self::Ed25519 => KeyType::Ed25519,
            Self::P256 => KeyType::P256,
            Self::P384 => KeyType::P384,
            Self::Secp256k1 => KeyType::Secp256k1,
            #[cfg(any(feature = "experimental-v1_1", feature = "experimental-v2_0"))]
            Self::MlDsa44 => KeyType::MlDsa44,
            #[cfg(any(feature = "experimental-v1_1", feature = "experimental-v2_0"))]
            Self::MlDsa65 => KeyType::MlDsa65,
        }
    }

    /// The did:webvh version a DID signed with this suite's keys needs:
    /// did:webvh 1.0 permits Ed25519 only; the post-quantum suites need 1.1
    /// (or 2.0, in a build without 1.1).
    #[must_use]
    pub fn method(self) -> Version {
        match self {
            #[cfg(any(feature = "experimental-v1_1", feature = "experimental-v2_0"))]
            Self::MlDsa44 | Self::MlDsa65 if Version::V1_1.is_supported() => Version::V1_1,
            #[cfg(any(feature = "experimental-v1_1", feature = "experimental-v2_0"))]
            Self::MlDsa44 | Self::MlDsa65 => Version::V2_0,
            _ => Version::V1_0,
        }
    }

    /// Parameters for a DID's first entry, signed by `signer`.
    ///
    /// did:webvh 1.0 names the signer in `updateKeys`. Later versions have no
    /// `updateKeys`: the first entry's signer is bound into the SCID, and
    /// `nextKeyHashes` commits to `next`, the key that signs the next entry.
    ///
    /// # Panics
    /// If a key can't be encoded; fine in an example.
    #[must_use]
    #[allow(dead_code)] // not every example uses it
    pub fn genesis_parameters(self, signer: &Secret, next: &Secret) -> Parameters {
        let method = self.method();
        if method.is_v1_1_or_later() {
            Parameters {
                method: Some(method),
                next_key_hashes: Some(Arc::new(vec![Multibase::new(
                    next.get_public_multikey_hash().unwrap(),
                )])),
                ..Default::default()
            }
        } else {
            Parameters {
                method: Some(method),
                update_keys: Some(Arc::new(vec![Multibase::new(
                    signer.get_public_multikey().unwrap(),
                )])),
                ..Default::default()
            }
        }
    }

    /// Which key signs the entry after the first: `next` under the key model
    /// of 1.1 and 2.0, the same `signer` under 1.0.
    #[must_use]
    #[allow(dead_code)] // not every example updates its DID
    pub fn second_signer(self, signer: Secret, next: Secret) -> Secret {
        if self.method().is_v1_1_or_later() {
            next
        } else {
            signer
        }
    }
}
