/*!
 * Shared utilities for the interactive CLI flows (create and update).
 *
 * This module is internal to the `cli` feature and not re-exported publicly.
 * It contains common prompt helpers, error mappers, and key/witness generation
 * logic used by both [`crate::cli_create`] and [`crate::cli_update`].
 */

use crate::{
    DIDWebVHError, KeyType, Multibase, Secret,
    did_key::generate_did_key,
    witness::{Witness, Witnesses},
};
use ahash::HashMap;
use console::style;
use dialoguer::{Confirm, Editor, Input, Select, theme::ColorfulTheme};
use serde_json::Value;

// ─────────────────────── Error mappers ───────────────────────

/// Map a dialoguer error to a DIDWebVHError.
pub(crate) fn map_io(e: dialoguer::Error) -> DIDWebVHError {
    DIDWebVHError::DIDError(format!("Interactive prompt failed: {e}"))
}

/// Map any Display error (e.g. from Secret operations) to a DIDWebVHError.
pub(crate) fn map_key_err(e: impl std::fmt::Display) -> DIDWebVHError {
    DIDWebVHError::DIDError(format!("Key operation failed: {e}"))
}

// ─────────────────────── Generic prompts ───────────────────────

/// Prompt the user for a yes/no confirmation.
pub(crate) fn prompt_confirm(prompt: &str, default: bool) -> Result<bool, DIDWebVHError> {
    Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .default(default)
        .interact()
        .map_err(map_io)
}

/// Open a JSON editor for the user to edit a document.
pub(crate) fn prompt_edit_document(current: &Value) -> Result<Value, DIDWebVHError> {
    if let Some(document) = Editor::new()
        .extension("json")
        .edit(&serde_json::to_string_pretty(current).unwrap())
        .map_err(|e| DIDWebVHError::DIDError(format!("Editor failed: {e}")))?
    {
        serde_json::from_str(&document)
            .map_err(|e| DIDWebVHError::DIDError(format!("Invalid JSON: {e}")))
    } else {
        Ok(current.clone())
    }
}

// ─────────────────────── Key generation ───────────────────────

/// Generates a key that signs log entries or witness proofs, returning
/// `(did:key, secret)`.
///
/// did:webvh v1.0 (`v1_1 == false`): Ed25519. did:webvh v1.1 and later:
/// the user picks Ed25519, ML-DSA-44 or ML-DSA-65, and the key is encoded as
/// they require (base64url for ML-DSA) — see
/// [`crate::did_key::generate_did_key_canonical`].
pub(crate) fn generate_signing_key(
    v1_1: bool,
    role: &str,
) -> Result<(String, Secret), DIDWebVHError> {
    let key_type = if v1_1 {
        prompt_v1_1_key_type(role)?
    } else {
        KeyType::Ed25519
    };
    let generated = if v1_1 {
        crate::did_key::generate_did_key_canonical(key_type)
    } else {
        generate_did_key(key_type)
    };
    generated.map_err(|e| DIDWebVHError::DIDError(format!("Key generation failed: {e}")))
}

/// The key types did:webvh v1.1 and v2.0 allow for signing.
#[cfg(feature = "experimental-pqc")]
fn prompt_v1_1_key_type(role: &str) -> Result<KeyType, DIDWebVHError> {
    let options = [
        (KeyType::Ed25519, "Ed25519 (classical, small)"),
        (KeyType::MlDsa44, "ML-DSA-44 (post-quantum, NIST level 2)"),
        (KeyType::MlDsa65, "ML-DSA-65 (post-quantum, NIST level 3)"),
    ];
    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt(format!("Key type for the {role}"))
        .items(options.iter().map(|(_, label)| *label).collect::<Vec<_>>())
        .default(0)
        .interact()
        .map_err(map_io)?;
    Ok(options[selection].0)
}

#[cfg(not(feature = "experimental-pqc"))]
fn prompt_v1_1_key_type(_role: &str) -> Result<KeyType, DIDWebVHError> {
    Err(DIDWebVHError::DIDError(
        "this did:webvh version needs its experimental feature".to_string(),
    ))
}

/// The multikey a log entry names a key by: base64url for ML-DSA from v1.1,
/// base58btc otherwise. (They are the same string for Ed25519.)
pub(crate) fn public_multikey(key: &Secret, v1_1: bool) -> Result<String, DIDWebVHError> {
    if v1_1 {
        key.get_public_multikey().map_err(map_key_err)
    } else {
        key.get_public_keymultibase().map_err(map_key_err)
    }
}

/// The `nextKeyHashes` value for `key`: the hash of [`public_multikey`].
pub(crate) fn public_multikey_hash(key: &Secret, v1_1: bool) -> Result<String, DIDWebVHError> {
    if v1_1 {
        key.get_public_multikey_hash().map_err(map_key_err)
    } else {
        key.get_public_keymultibase_hash().map_err(map_key_err)
    }
}

/// Prompt the user to generate or import one or more authorization keys.
///
/// Loops until at least one key is added and the user declines to add more.
pub(crate) fn prompt_keys(v1_1: bool) -> Result<Vec<Secret>, DIDWebVHError> {
    let mut keys: Vec<Secret> = Vec::new();
    let theme = ColorfulTheme::default();

    loop {
        if !keys.is_empty() {
            println!("{}", style("Authorization keys so far:").color256(69));
            for k in &keys {
                println!("\t{}", style(public_multikey(k, v1_1)?).color256(141));
            }
            if !Confirm::with_theme(&theme)
                .with_prompt("Add another authorization key?")
                .default(false)
                .interact()
                .map_err(map_io)?
            {
                break;
            }
        }

        if Confirm::with_theme(&theme)
            .with_prompt("Do you already have a key to import? (No = generate a new one)")
            .default(false)
            .interact()
            .map_err(map_io)?
        {
            println!(
                "\t{}",
                style("Enter the key in multibase encoding (e.g. z6Mk...)").color256(69)
            );
            let public: String = Input::with_theme(&theme)
                .with_prompt("Public key (multibase)")
                .interact()
                .map_err(map_io)?;

            let private: String = Input::with_theme(&theme)
                .with_prompt("Private key (multibase)")
                .interact()
                .map_err(map_io)?;

            if Confirm::with_theme(&theme)
                .with_prompt(format!(
                    "Use public key ({public}) as an authorization key?"
                ))
                .interact()
                .map_err(map_io)?
            {
                let mut key = Secret::from_multibase(&private, None).map_err(map_key_err)?;
                if v1_1 {
                    // From v1.1, a proof names the key by its canonical multikey.
                    let mk = public_multikey(&key, true)?;
                    key.id = crate::did_key::did_key_verification_method(&mk);
                }
                keys.push(key);
            }
        } else {
            let (did, key) = generate_signing_key(v1_1, "authorization key")?;
            println!(
                "{} {}",
                style("Generated DID:").color256(69),
                style(&did).color256(141)
            );
            println!(
                "{} {} {} {}",
                style("publicKeyMultibase:").color256(69),
                style(public_multikey(&key, v1_1)?).color256(34),
                style("privateKeyMultibase:").color256(69),
                style(key.get_private_keymultibase().map_err(map_key_err)?).color256(214)
            );
            keys.push(key);
        }
    }

    Ok(keys)
}

/// Describes what a key type can be used for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyCapability {
    /// Signing only (Ed25519) — authentication, assertionMethod, capabilityInvocation/Delegation.
    SigningOnly,
    /// Encryption only (X25519) — keyAgreement.
    EncryptionOnly,
    /// General purpose (P-256, secp256k1, P-384) — can be used for any relationship.
    General,
}

/// Prompt the user to select a key type and generate a single key for a verification method.
///
/// Returns the generated secret and the key's capability (signing-only, encryption-only,
/// or general-purpose), so the caller can determine which verification relationships
/// are valid for this key.
pub(crate) fn prompt_create_key(id: &str) -> Result<(Secret, KeyCapability), DIDWebVHError> {
    println!(
        "{}",
        style("Select a key type for this verification method:").color256(69)
    );
    println!(
        "\t{} {} {}",
        style("Ed25519").color256(141),
        style("-").color256(69),
        style("Signing only. Fast, compact signatures. Recommended for most use cases.")
            .color256(69)
    );
    println!(
        "\t{} {} {}",
        style("X25519").color256(141),
        style("-").color256(69),
        style("Encryption only. Key agreement for encrypted communication (derived from Ed25519).")
            .color256(69)
    );
    println!(
        "\t{} {} {}",
        style("P-256").color256(141),
        style("-").color256(69),
        style("Signing + encryption. NIST curve, common in enterprise and government systems.")
            .color256(69)
    );
    println!(
        "\t{} {} {}",
        style("secp256k1").color256(141),
        style("-").color256(69),
        style("Signing + encryption. Used in Bitcoin/Ethereum ecosystems.").color256(69)
    );
    println!(
        "\t{} {} {}",
        style("P-384").color256(141),
        style("-").color256(69),
        style("Signing + encryption. NIST curve, higher security margin than P-256.").color256(69)
    );
    #[cfg(feature = "experimental-pqc")]
    {
        println!(
            "\t{} {} {}",
            style("ML-DSA-44 (experimental)").color256(141),
            style("-").color256(69),
            style(
                "Post-quantum signing (FIPS 204), mldsa44-jcs-2024. A \
                 did:webvh 1.1 or 2.0 (draft) update or witness key may be one."
            )
            .color256(208)
        );
        println!(
            "\t{} {} {}",
            style("ML-DSA-65 (experimental)").color256(141),
            style("-").color256(69),
            style(
                "Post-quantum signing (FIPS 204), mldsa65-jcs-2024. A \
                 did:webvh 1.1 or 2.0 (draft) update or witness key may be one."
            )
            .color256(208)
        );
        println!(
            "\t{} {} {}",
            style("ML-DSA-87 (experimental)").color256(141),
            style("-").color256(69),
            style(
                "Post-quantum signing (FIPS 204). Not yet a did:webvh update or \
                 witness key: 1.1 and 2.0 reserve mldsa87-jcs-2024 as pending."
            )
            .color256(208)
        );
        println!(
            "\t{} {} {}",
            style("SLH-DSA-SHA2-128s (experimental)").color256(141),
            style("-").color256(69),
            style(
                "Post-quantum signing, hash-based (FIPS 205). Not a did:webvh \
                 update or witness key in any version."
            )
            .color256(208)
        );
    }

    let items: Vec<String> = {
        // Only `mut` under the PQC feature; cfg_attr keeps the no-PQC build
        // warning-clean without duplicating the vec literal.
        #[cfg_attr(not(feature = "experimental-pqc"), allow(unused_mut))]
        let mut v = vec![
            KeyType::Ed25519.to_string(),
            "X25519".to_string(),
            KeyType::P256.to_string(),
            KeyType::Secp256k1.to_string(),
            KeyType::P384.to_string(),
        ];
        #[cfg(feature = "experimental-pqc")]
        {
            v.push("ML-DSA-44".to_string());
            v.push("ML-DSA-65".to_string());
            v.push("ML-DSA-87".to_string());
            v.push("SLH-DSA-SHA2-128s".to_string());
        }
        v
    };

    let selection = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Key type")
        .items(&items)
        .default(0)
        .interact()
        .map_err(map_io)?;

    let (mut secret, capability) = if selection == 0 {
        // Ed25519 — signing only
        let (_, secret) = generate_did_key(KeyType::Ed25519)
            .map_err(|e| DIDWebVHError::DIDError(format!("Key generation failed: {e}")))?;
        (secret, KeyCapability::SigningOnly)
    } else if selection == 1 {
        // X25519 — encryption only
        let (_, secret) = generate_did_key(KeyType::Ed25519)
            .map_err(|e| DIDWebVHError::DIDError(format!("Key generation failed: {e}")))?;
        let secret = secret
            .to_x25519()
            .map_err(|e| DIDWebVHError::DIDError(format!("X25519 conversion failed: {e}")))?;
        (secret, KeyCapability::EncryptionOnly)
    } else {
        // P-256, secp256k1, P-384 — general purpose. PQC variants fall
        // through here too (signing-only in practice, but KeyCapability
        // doesn't distinguish PQC — they are classified as General for
        // now). The CryptoSuite negotiation at sign/verify time is what
        // actually gates PQC.
        let key_type = match items[selection].as_str() {
            #[cfg(feature = "experimental-pqc")]
            "ML-DSA-44" => KeyType::MlDsa44,
            #[cfg(feature = "experimental-pqc")]
            "ML-DSA-65" => KeyType::MlDsa65,
            #[cfg(feature = "experimental-pqc")]
            "ML-DSA-87" => KeyType::MlDsa87,
            #[cfg(feature = "experimental-pqc")]
            "SLH-DSA-SHA2-128s" => KeyType::SlhDsaSha2_128s,
            s => KeyType::try_from(s)
                .map_err(|e| DIDWebVHError::DIDError(format!("Invalid key type: {e}")))?,
        };
        let (_, secret) = generate_did_key(key_type)
            .map_err(|e| DIDWebVHError::DIDError(format!("Key generation failed: {e}")))?;
        (secret, KeyCapability::General)
    };

    secret.id = id.to_string();
    Ok((secret, capability))
}

// ─────────────────────── Witness creation ───────────────────────

/// Prompt the user to set up witness nodes from scratch.
///
/// Returns the witness configuration and a map of witness DID -> Secret.
/// From did:webvh v1.1 the configuration names each witness by the hash of its
/// key.
pub(crate) fn prompt_witnesses(
    v1_1: bool,
) -> Result<(Witnesses, HashMap<String, Secret>), DIDWebVHError> {
    let theme = ColorfulTheme::default();

    println!(
        "{}",
        style("Witnesses are independent nodes that co-sign DID updates.").color256(69)
    );
    println!(
        "\t{}",
        style(
            "They protect against unauthorized changes by requiring multiple parties \
             to approve each update. Even if an attacker compromises your authorization \
             keys, they cannot modify the DID without also compromising enough witnesses."
        )
        .color256(69)
    );

    if !Confirm::with_theme(&theme)
        .with_prompt("Enable witnesses for this DID?")
        .default(true)
        .interact()
        .map_err(map_io)?
    {
        return Ok((Witnesses::Empty {}, HashMap::default()));
    }

    println!(
        "{}",
        style(
            "The threshold is the minimum number of witness signatures required to \
             approve an update. Set this lower than your total witness count so the \
             DID remains updatable even if some witness nodes go offline."
        )
        .color256(69)
    );
    println!(
        "\t{}{}",
        style("Example: ").color256(214),
        style("threshold=2 with 3 witnesses means any 2 of 3 must sign.").color256(69)
    );

    let threshold: u32 = Input::with_theme(&theme)
        .with_prompt("Witness threshold (minimum signatures required)")
        .interact()
        .map_err(map_io)?;

    let (witnesses, secrets) = prompt_generate_witness_nodes(threshold, v1_1)?;

    let witnesses = Witnesses::Value {
        threshold,
        witnesses,
    };
    Ok((
        if v1_1 {
            witnesses.to_hashed()
        } else {
            witnesses
        },
        secrets,
    ))
}

/// Prompt the user to generate or input witness nodes for a given threshold.
///
/// Used by both fresh witness setup and witness node modification.
pub(crate) fn prompt_generate_witness_nodes(
    threshold: u32,
    v1_1: bool,
) -> Result<(Vec<Witness>, HashMap<String, Secret>), DIDWebVHError> {
    let theme = ColorfulTheme::default();
    let mut witness_nodes = Vec::new();
    let mut secrets = HashMap::default();

    if Confirm::with_theme(&theme)
        .with_prompt("Auto-generate witness key pairs? (No = enter existing witness DIDs)")
        .default(true)
        .interact()
        .map_err(map_io)?
    {
        for i in 0..=threshold {
            let (did, key) = generate_signing_key(v1_1, &format!("witness #{i:02}"))?;
            println!(
                "{} {}",
                style(format!("Witness #{i:02}:")).color256(69),
                style(&did).color256(141)
            );
            println!(
                "\t{} {} {} {}",
                style("publicKeyMultibase:").color256(69),
                style(public_multikey(&key, v1_1)?).color256(34),
                style("privateKeyMultibase:").color256(69),
                style(key.get_private_keymultibase().map_err(map_key_err)?).color256(214)
            );
            witness_nodes.push(Witness {
                id: Multibase::new(did.clone()),
            });
            secrets.insert(did, key);
        }
    } else {
        println!(
            "\t{}",
            style("Enter each witness as a did:key identifier (e.g. did:key:z6Mk...)").color256(69)
        );
        loop {
            let did: String = Input::with_theme(&theme)
                .with_prompt(format!("Witness #{:02} DID", witness_nodes.len()))
                .interact()
                .map_err(map_io)?;

            witness_nodes.push(Witness {
                id: Multibase::new(did),
            });

            if !Confirm::with_theme(&theme)
                .with_prompt(format!(
                    "Add another witness? (current: {}, threshold: {})",
                    witness_nodes.len(),
                    threshold,
                ))
                .default(true)
                .interact()
                .map_err(map_io)?
            {
                break;
            }
        }
    }

    Ok((witness_nodes, secrets))
}

// ─────────────────────── Next key hashes ───────────────────────

/// Prompt the user to generate pre-rotated authorization key hashes.
///
/// Returns the hashes (for parameters) and the secrets (for storage).
/// From did:webvh v1.1 the list authorizes every later entry (there is no
/// `updateKeys`), so at least one key is required.
pub(crate) fn prompt_next_key_hashes(
    v1_1: bool,
) -> Result<(Vec<Multibase>, Vec<Secret>), DIDWebVHError> {
    println!(
        "{}",
        style(
            "Pre-rotation protects against authorization key compromise. You commit \
             to the hash of your next key(s) now, so an attacker who steals your \
             current key cannot substitute their own — the next update must use a key \
             matching the pre-committed hash."
        )
        .color256(69)
    );
    println!(
        "{}{}",
        style("Recommendation: ").bold().color256(214),
        style("Generate at least one pre-rotated key. You can add more for redundancy.")
            .color256(69)
    );

    if v1_1 {
        println!(
            "{}",
            style(
                "These keys are the only ones that can sign the next \
                 update. Generate at least one, and keep its private key safe."
            )
            .color256(214)
        );
    }

    let mut hashes: Vec<Multibase> = Vec::new();
    let mut secrets: Vec<Secret> = Vec::new();

    loop {
        if (v1_1 && hashes.is_empty())
            || Confirm::with_theme(&ColorfulTheme::default())
                .with_prompt(format!(
                    "Generate a pre-rotated key? ({} created so far)",
                    hashes.len()
                ))
                .default(true)
                .interact()
                .map_err(map_io)?
        {
            let (_, key) = generate_signing_key(v1_1, "next key")?;
            let hash = public_multikey_hash(&key, v1_1)?;
            println!(
                "{} {} {} {}\n\t{} {}",
                style("publicKeyMultibase:").color256(69),
                style(public_multikey(&key, v1_1)?).color256(34),
                style("privateKeyMultibase:").color256(69),
                style(key.get_private_keymultibase().map_err(map_key_err)?).color256(214),
                style("key hash (published):").color256(69),
                style(&hash).color256(214)
            );
            hashes.push(Multibase::new(hash));
            secrets.push(key);
        } else {
            break;
        }
    }

    Ok((hashes, secrets))
}

// ─────────────────────── Heartbeat ───────────────────────

/// Ask for a did:webvh v2.0 `heartbeat`. Off by default: it can never be
/// changed or removed, and missing it once ends the DID.
pub(crate) fn prompt_heartbeat() -> Result<Option<String>, DIDWebVHError> {
    let theme = ColorfulTheme::default();
    println!(
        "{}",
        style(
            "A heartbeat is the longest time that may pass before you publish the next \
             log entry. If you miss it once, the DID is deactivated for good. It can \
             never be changed or removed."
        )
        .color256(69)
    );
    if !Confirm::with_theme(&theme)
        .with_prompt("Set a heartbeat?")
        .default(false)
        .interact()
        .map_err(map_io)?
    {
        return Ok(None);
    }
    let heartbeat: String = Input::with_theme(&theme)
        .with_prompt("Heartbeat (ISO 8601 duration, e.g. P30D or P1Y)")
        .validate_with(|input: &String| crate::heartbeat::Heartbeat::parse(input).map(|_| ()))
        .interact()
        .map_err(map_io)?;
    Ok(Some(heartbeat))
}

// ─────────────────────── Watchers ───────────────────────

/// Prompt the user to add watcher URLs from scratch.
pub(crate) fn prompt_watchers() -> Result<Vec<String>, DIDWebVHError> {
    let theme = ColorfulTheme::default();
    println!(
        "{}",
        style("Watchers are external nodes that monitor your DID for unauthorized changes.")
            .color256(69)
    );
    println!(
        "\t{}",
        style(
            "They provide an independent audit trail and can alert you if your DID \
             is modified unexpectedly. Adding watchers improves the reliability and \
             trustworthiness of your DID."
        )
        .color256(69)
    );

    if !Confirm::with_theme(&theme)
        .with_prompt("Add watchers for this DID?")
        .default(true)
        .interact()
        .map_err(map_io)?
    {
        return Ok(Vec::new());
    }

    let mut watchers = Vec::new();
    loop {
        let url: String = Input::with_theme(&theme)
            .with_prompt("Watcher URL (e.g. https://watcher.example.com)")
            .interact()
            .map_err(map_io)?;

        watchers.push(url);

        if !Confirm::with_theme(&theme)
            .with_prompt("Add another watcher?")
            .default(false)
            .interact()
            .map_err(map_io)?
        {
            break;
        }
    }

    Ok(watchers)
}
