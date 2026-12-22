/*!
 * Library API for updating an existing webvh DID programmatically.
 *
 * Provides [`update_did()`] as the high-level entry point for DID updates,
 * complementing [`crate::create::create_did()`] for DID creation.
 *
 * Handles document changes, key rotation, parameter updates, domain migration,
 * deactivation (with automatic pre-rotation teardown), and witness proof signing.
 *
 * # Example
 *
 * ```no_run
 * use didwebvh_rs::prelude::*;
 * use didwebvh_rs::update::{UpdateDIDConfig, update_did};
 *
 * # async fn run(webvh_state: DIDWebVHState, current_key: Secret, new_key_multibase: Multibase)
 * #     -> Result<(), DIDWebVHError> {
 * // Rotate keys
 * let config = UpdateDIDConfig::builder()
 *     .state(webvh_state)
 *     .signing_key(current_key)
 *     .update_keys(vec![new_key_multibase])
 *     .build()?;
 * let result = update_did(config).await?;
 * # Ok(())
 * # }
 * ```
 */

use crate::{
    DIDWebVHError, DIDWebVHState, Multibase, Signer, Version, create::sign_witness_proofs,
    ensure_object_mut, log_entry::LogEntry, parameters::Parameters, url::WebVHURL,
    witness::Witnesses,
};
use affinidi_secrets_resolver::secrets::Secret;
use ahash::HashMap;
use serde_json::Value;
use std::sync::Arc;
use url::Url;

/// Configuration for updating an existing DID.
///
/// Generic over `A` (signing key) and `W` (witness signer), both defaulting to [`Secret`].
///
/// Use [`UpdateDIDConfig::builder()`] to construct. At minimum, `state` and `signing_key`
/// are required. All other fields are optional — only the fields you set will be changed.
///
/// # Examples
///
/// Update the DID document:
///
/// ```no_run
/// use didwebvh_rs::prelude::*;
/// use didwebvh_rs::update::{UpdateDIDConfig, update_did};
/// # use serde_json::Value;
///
/// # async fn run(webvh_state: DIDWebVHState, key: Secret, new_doc: Value)
/// #     -> Result<(), DIDWebVHError> {
/// let config = UpdateDIDConfig::builder()
///     .state(webvh_state)
///     .signing_key(key)
///     .document(new_doc)
///     .build()?;
/// let result = update_did(config).await?;
/// # Ok(())
/// # }
/// ```
///
/// Rotate authorization keys:
///
/// ```no_run
/// use didwebvh_rs::prelude::*;
/// use didwebvh_rs::update::UpdateDIDConfig;
///
/// # fn run(webvh_state: DIDWebVHState, current_key: Secret, new_key_multibase: Multibase)
/// #     -> Result<(), DIDWebVHError> {
/// let config = UpdateDIDConfig::builder()
///     .state(webvh_state)
///     .signing_key(current_key)
///     .update_keys(vec![new_key_multibase])
///     .build()?;
/// # Ok(())
/// # }
/// ```
///
/// Deactivate a DID:
///
/// ```no_run
/// use didwebvh_rs::prelude::*;
/// use didwebvh_rs::update::UpdateDIDConfig;
///
/// # fn run(webvh_state: DIDWebVHState, key: Secret) -> Result<(), DIDWebVHError> {
/// let config = UpdateDIDConfig::builder()
///     .state(webvh_state)
///     .signing_key(key)
///     .deactivate(true)
///     .build()?;
/// # Ok(())
/// # }
/// ```
///
/// Migrate to a new domain:
///
/// ```no_run
/// use didwebvh_rs::prelude::*;
/// use didwebvh_rs::update::UpdateDIDConfig;
///
/// # fn run(webvh_state: DIDWebVHState, key: Secret) -> Result<(), DIDWebVHError> {
/// let config = UpdateDIDConfig::builder()
///     .state(webvh_state)
///     .signing_key(key)
///     .migrate_to("https://new-domain.example.com/")
///     .build()?;
/// # Ok(())
/// # }
/// ```
pub struct UpdateDIDConfig<A: Signer = Secret, W: Signer = Secret> {
    /// The DID WebVH state to update (must have at least one log entry).
    pub state: DIDWebVHState,
    /// The signer for this update (must be an active authorization key or pre-rotation key).
    pub signing_key: A,
    /// Further signers, each adding a proof to the entry (did:webvh v1.1
    /// and v2.0 proof sets, e.g. an Ed25519 key with an ML-DSA key). v1.0 entries
    /// take a single signer, so this must be empty for them.
    pub additional_signing_keys: Vec<A>,
    /// Upgrade the DID to this did:webvh version ([`Version::V1_1`] with
    /// feature `experimental-pqc`, [`Version::V2_0`] with
    /// `experimental-v2_0`). `None` = keep the current version.
    /// Upgrading from v1.0 drops `updateKeys`; set
    /// [`next_key_hashes`](Self::next_key_hashes) as well unless v1.0
    /// pre-rotation is active.
    pub method: Option<Version>,
    /// New DID document. `None` = keep current document.
    pub document: Option<Value>,
    /// New authorization keys. `None` = keep current.
    pub update_keys: Option<Vec<Multibase>>,
    /// New pre-rotation key hashes. `None` = keep current. `Some(vec![])` = disable pre-rotation.
    pub next_key_hashes: Option<Vec<Multibase>>,
    /// New witness configuration. `None` = keep current. `Some(Witnesses::Empty{})` = disable.
    pub witness: Option<Witnesses>,
    /// New watcher URLs. `None` = keep current. `Some(vec![])` = disable.
    pub watchers: Option<Vec<String>>,
    /// New TTL in seconds. `None` = keep current.
    pub ttl: Option<u32>,
    /// Set the heartbeat, an ISO 8601 duration (did:webvh v2.0). It can be set
    /// once and never changed. `None` = keep current.
    pub heartbeat: Option<String>,
    /// Disable portability. Only applicable if currently portable. `None` = keep current.
    pub portable: Option<bool>,
    /// Deactivate the DID permanently. Creates a final log entry with empty update_keys.
    /// If pre-rotation is active, an intermediate entry is created to disable it first.
    pub deactivated: bool,
    /// Migrate the DID to a new URL. Rewrites all DID references in the document and
    /// adds the previous DID to `alsoKnownAs`. Requires `portable = true` on the DID.
    pub migrate_to: Option<String>,
    /// Witness signing secrets keyed by witness DID.
    pub witness_secrets: HashMap<String, W>,
    /// Explicit versionTime for the new log entry. `None` (default) stamps
    /// `now`. Set this to control the entry timestamp — e.g. to backdate it so a
    /// rapid create-then-update sequence stays strictly increasing and not in the
    /// future (versionTime serializes at second granularity).
    pub version_time: Option<std::time::SystemTime>,
}

/// Builder for constructing an [`UpdateDIDConfig`].
///
/// Only `state` and `signing_key` are required.
/// All parameter fields default to `None` (no change).
pub struct UpdateDIDConfigBuilder<A: Signer = Secret, W: Signer = Secret> {
    state: Option<DIDWebVHState>,
    signing_key: Option<A>,
    additional_signing_keys: Vec<A>,
    method: Option<Version>,
    document: Option<Value>,
    update_keys: Option<Vec<Multibase>>,
    next_key_hashes: Option<Vec<Multibase>>,
    witness: Option<Witnesses>,
    watchers: Option<Vec<String>>,
    ttl: Option<u32>,
    heartbeat: Option<String>,
    portable: Option<bool>,
    deactivated: bool,
    migrate_to: Option<String>,
    witness_secrets: HashMap<String, W>,
    version_time: Option<std::time::SystemTime>,
}

impl<A: Signer, W: Signer> UpdateDIDConfigBuilder<A, W> {
    fn new() -> Self {
        Self {
            state: None,
            signing_key: None,
            additional_signing_keys: Vec::new(),
            method: None,
            document: None,
            update_keys: None,
            next_key_hashes: None,
            witness: None,
            watchers: None,
            ttl: None,
            heartbeat: None,
            portable: None,
            deactivated: false,
            migrate_to: None,
            witness_secrets: HashMap::default(),
            version_time: None,
        }
    }

    /// Set the DID WebVH state to update. Required.
    pub fn state(mut self, state: DIDWebVHState) -> Self {
        self.state = Some(state);
        self
    }

    /// Set the signing key for this update. Required.
    pub fn signing_key(mut self, key: A) -> Self {
        self.signing_key = Some(key);
        self
    }

    /// Add a further signer: the entry gets one proof per signer (from
    /// did:webvh v1.1).
    pub fn additional_signing_key(mut self, key: A) -> Self {
        self.additional_signing_keys.push(key);
        self
    }

    /// Upgrade the DID to `method` with this entry (e.g. [`Version::V1_1`]).
    pub fn method(mut self, method: Version) -> Self {
        self.method = Some(method);
        self
    }

    /// Set a new DID document. If not called, the current document is preserved.
    pub fn document(mut self, doc: Value) -> Self {
        self.document = Some(doc);
        self
    }

    /// Set new authorization keys. Replaces the current `update_keys`.
    pub fn update_keys(mut self, keys: Vec<Multibase>) -> Self {
        self.update_keys = Some(keys);
        self
    }

    /// Set new pre-rotation key hashes. Pass an empty vec to disable pre-rotation.
    pub fn next_key_hashes(mut self, hashes: Vec<Multibase>) -> Self {
        self.next_key_hashes = Some(hashes);
        self
    }

    /// Set new witness configuration. Pass `Witnesses::Empty{}` to disable witnesses.
    pub fn witness(mut self, witnesses: Witnesses) -> Self {
        self.witness = Some(witnesses);
        self
    }

    /// Set new watcher URLs. Pass an empty vec to disable watchers.
    pub fn watchers(mut self, watchers: Vec<String>) -> Self {
        self.watchers = Some(watchers);
        self
    }

    /// Set a new TTL in seconds.
    pub fn ttl(mut self, ttl: u32) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// Set the heartbeat (did:webvh v2.0): an ISO 8601 duration such as
    /// `P30D`, within which every entry must be followed by the next one, or
    /// the DID is deactivated. It can never be changed.
    pub fn heartbeat(mut self, heartbeat: impl Into<String>) -> Self {
        self.heartbeat = Some(heartbeat.into());
        self
    }

    /// Disable portability. Only valid if the DID currently has `portable = true`.
    pub fn disable_portability(mut self) -> Self {
        self.portable = Some(false);
        self
    }

    /// Deactivate the DID permanently. This is irreversible.
    /// If pre-rotation is active, an intermediate log entry is created to disable it first.
    pub fn deactivate(mut self, deactivated: bool) -> Self {
        self.deactivated = deactivated;
        self
    }

    /// Migrate the DID to a new URL or DID address. Requires `portable = true`.
    /// All DID references in the document are rewritten, and the previous DID
    /// is added to `alsoKnownAs`.
    pub fn migrate_to(mut self, address: impl Into<String>) -> Self {
        self.migrate_to = Some(address.into());
        self
    }

    /// Add a witness signing secret keyed by witness DID.
    pub fn witness_secret(mut self, did: impl Into<String>, secret: W) -> Self {
        self.witness_secrets.insert(did.into(), secret);
        self
    }

    /// Set all witness signing secrets at once.
    pub fn witness_secrets(mut self, secrets: HashMap<String, W>) -> Self {
        self.witness_secrets = secrets;
        self
    }

    /// Set an explicit versionTime for the new log entry (default: `now`).
    pub fn version_time(mut self, version_time: std::time::SystemTime) -> Self {
        self.version_time = Some(version_time);
        self
    }

    /// Build the [`UpdateDIDConfig`], returning an error if required fields are missing.
    pub fn build(self) -> Result<UpdateDIDConfig<A, W>, DIDWebVHError> {
        let state = self
            .state
            .ok_or_else(|| DIDWebVHError::DIDError("state is required".to_string()))?;
        let signing_key = self
            .signing_key
            .ok_or_else(|| DIDWebVHError::DIDError("signing_key is required".to_string()))?;

        if state.log_entries().is_empty() {
            return Err(DIDWebVHError::LogEntryError(
                "State must have at least one log entry to update".to_string(),
            ));
        }

        Ok(UpdateDIDConfig {
            state,
            signing_key,
            additional_signing_keys: self.additional_signing_keys,
            method: self.method,
            document: self.document,
            update_keys: self.update_keys,
            next_key_hashes: self.next_key_hashes,
            witness: self.witness,
            watchers: self.watchers,
            ttl: self.ttl,
            heartbeat: self.heartbeat,
            portable: self.portable,
            deactivated: self.deactivated,
            migrate_to: self.migrate_to,
            witness_secrets: self.witness_secrets,
            version_time: self.version_time,
        })
    }
}

impl UpdateDIDConfig {
    /// Create a new builder for `UpdateDIDConfig` using default signer types (`Secret`).
    pub fn builder() -> UpdateDIDConfigBuilder {
        UpdateDIDConfigBuilder::new()
    }
}

impl<A: Signer, W: Signer> UpdateDIDConfig<A, W> {
    /// Create a new builder for `UpdateDIDConfig` with custom signer types.
    pub fn builder_generic() -> UpdateDIDConfigBuilder<A, W> {
        UpdateDIDConfigBuilder::new()
    }
}

/// Result of updating a DID.
#[derive(Debug)]
pub struct UpdateDIDResult {
    /// The DID identifier (may change after migration).
    did: String,
    /// The new log entry (the last one created). For deactivation with pre-rotation,
    /// two entries are created — this is the final deactivation entry.
    log_entry: LogEntry,
    /// The full DID WebVH state with all log entries and witness proofs.
    state: DIDWebVHState,
}

impl UpdateDIDResult {
    /// The DID identifier after the update.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The newly created log entry.
    pub fn log_entry(&self) -> &LogEntry {
        &self.log_entry
    }

    /// The full DID WebVH state (all log entries + witness proofs).
    /// Use this to save the updated state to files.
    pub fn state(&self) -> &DIDWebVHState {
        &self.state
    }

    /// Consume the result and take ownership of the state.
    pub fn into_state(self) -> DIDWebVHState {
        self.state
    }
}

/// Update an existing DID using the provided configuration.
///
/// This is the main library entry point for DID updates. It handles:
///
/// 1. **Document updates** — Replace the DID document with a new version
/// 2. **Key rotation** — Change authorization keys (`update_keys`)
/// 3. **Parameter changes** — Modify witnesses, watchers, TTL, pre-rotation, portability
/// 4. **Migration** — Move the DID to a new domain (rewrites identifiers, adds alias)
/// 5. **Deactivation** — Permanently deactivate the DID (with automatic pre-rotation
///    teardown if needed)
/// 6. **Witness signing** — Signs witness proofs for all new log entries
///
/// # Examples
///
/// ```no_run
/// use didwebvh_rs::prelude::*;
/// use didwebvh_rs::update::{UpdateDIDConfig, update_did};
/// # use serde_json::Value;
///
/// # async fn run(webvh_state: DIDWebVHState, key: Secret, new_doc: Value)
/// #     -> Result<(), DIDWebVHError> {
/// // Update the document
/// let result = update_did(
///     UpdateDIDConfig::builder()
///         .state(webvh_state)
///         .signing_key(key)
///         .document(new_doc)
///         .build()?
/// ).await?;
///
/// // Save results
/// result.log_entry().save_to_file("did.jsonl")?;
/// result.state().witness_proofs().save_to_file("did-witness.json")?;
/// # Ok(())
/// # }
/// ```
pub async fn update_did<A: Signer, W: Signer>(
    mut config: UpdateDIDConfig<A, W>,
) -> Result<UpdateDIDResult, DIDWebVHError> {
    // Handle migration separately — it modifies the document
    if config.migrate_to.is_some() {
        let new_address = config.migrate_to.clone().unwrap();
        return do_migrate(config, new_address).await;
    }

    // Handle deactivation separately — may need pre-rotation teardown
    if config.deactivated {
        return do_deactivate(config).await;
    }

    // Standard update: build parameters and create log entry
    let last_params = config
        .state
        .log_entries()
        .last()
        .map(|e| e.validated_parameters.clone())
        .ok_or_else(|| DIDWebVHError::LogEntryError("No log entries exist".to_string()))?;

    let document = config.document.take().unwrap_or_else(|| {
        config
            .state
            .log_entries()
            .last()
            .unwrap()
            .get_state()
            .clone()
    });

    let mut params = last_params;
    apply_param_overrides(&mut params, &mut config);

    let signing_keys = signers(&config.signing_key, &config.additional_signing_keys);
    config
        .state
        .create_log_entry_with_signers(config.version_time, &document, &params, &signing_keys)
        .await?;

    // Sign witness proofs
    sign_new_entry_witnesses(&mut config.state, &config.witness_secrets).await?;

    build_result(config.state)
}

/// Handle DID migration to a new domain.
/// Overlays the caller's requested parameter changes onto `params`.
///
/// Each field is taken from `config`, so this must only be called once per
/// update. Shared by the standard update path and by `do_migrate` — these were
/// previously two copy-pasted blocks, and the migrate copy silently omitted
/// `portable`, so `.migrate_to(..).disable_portability()` dropped the
/// portability change without error.
fn apply_param_overrides<A: Signer, W: Signer>(
    params: &mut Parameters,
    config: &mut UpdateDIDConfig<A, W>,
) {
    // First, so that an explicit `update_keys` below still reaches (and is
    // refused by) the later versions' checks rather than being silently dropped.
    if let Some(method) = config.method.take() {
        params.method = Some(method);
        if method.is_v2_0_or_later() {
            params.update_keys = None;
            params.pre_rotation_active = false;
        }
    }
    if let Some(keys) = config.update_keys.take() {
        params.update_keys = Some(Arc::new(keys));
    }
    if let Some(hashes) = config.next_key_hashes.take() {
        params.next_key_hashes = Some(Arc::new(hashes));
    }
    if let Some(witness) = config.witness.take() {
        params.witness = Some(Arc::new(witness));
    }
    if let Some(watchers) = config.watchers.take() {
        params.watchers = Some(Arc::new(watchers));
    }
    if let Some(ttl) = config.ttl.take() {
        params.ttl = Some(ttl);
    }
    if let Some(heartbeat) = config.heartbeat.take() {
        params.heartbeat = Some(Arc::new(heartbeat));
    }
    if let Some(portable) = config.portable.take() {
        params.portable = Some(portable);
    }
}

async fn do_migrate<A: Signer, W: Signer>(
    mut config: UpdateDIDConfig<A, W>,
    new_address: String,
) -> Result<UpdateDIDResult, DIDWebVHError> {
    let last_entry = config
        .state
        .log_entries()
        .last()
        .ok_or_else(|| DIDWebVHError::LogEntryError("No log entries exist".to_string()))?;

    if last_entry.validated_parameters.portable != Some(true) {
        return Err(DIDWebVHError::ParametersError(
            "DID must have portable=true to migrate".to_string(),
        ));
    }

    let did = last_entry
        .get_state()
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DIDWebVHError::DIDError("DID not found in log entry state".to_string()))?
        .to_string();

    let did_url = WebVHURL::parse_did_url(&did)?;

    // Parse the new address
    let mut new_did_url = if new_address.starts_with("did:") {
        WebVHURL::parse_did_url(&new_address)?
    } else {
        let url = Url::parse(&new_address)
            .map_err(|e| DIDWebVHError::DIDError(format!("Invalid URL: {e}")))?;
        WebVHURL::parse_url(&url)?
    };
    new_did_url.scid = did_url.scid.clone();

    // Rewrite all DID references in the document
    let doc_str = serde_json::to_string(last_entry.get_state())
        .map_err(|e| DIDWebVHError::DIDError(format!("Failed to serialize document: {e}")))?;
    let new_doc_str = doc_str.replace(&did_url.to_string(), &new_did_url.to_string());
    let mut new_doc: Value = serde_json::from_str(&new_doc_str)
        .map_err(|e| DIDWebVHError::DIDError(format!("Failed to parse document: {e}")))?;

    // Add previous DID to alsoKnownAs
    if let Some(alias) = new_doc.get_mut("alsoKnownAs") {
        if let Some(arr) = alias.as_array_mut() {
            arr.push(Value::String(did));
        }
    } else {
        ensure_object_mut(&mut new_doc)?.insert(
            "alsoKnownAs".to_string(),
            Value::Array(vec![Value::String(did)]),
        );
    }

    // Build parameters (apply any additional changes from config)
    let mut params = last_entry.validated_parameters.clone();
    apply_param_overrides(&mut params, &mut config);

    let signing_keys = signers(&config.signing_key, &config.additional_signing_keys);
    config
        .state
        .create_log_entry_with_signers(config.version_time, &new_doc, &params, &signing_keys)
        .await?;

    sign_new_entry_witnesses(&mut config.state, &config.witness_secrets).await?;

    build_result(config.state)
}

/// Every signer of the entry: `signing_key`, then `additional_signing_keys`.
fn signers<'a, A: Signer>(signing_key: &'a A, additional: &'a [A]) -> Vec<&'a dyn Signer> {
    std::iter::once(signing_key as &dyn Signer)
        .chain(additional.iter().map(|k| k as &dyn Signer))
        .collect()
}

/// Handle DID deactivation, with automatic pre-rotation teardown if needed.
async fn do_deactivate<A: Signer, W: Signer>(
    mut config: UpdateDIDConfig<A, W>,
) -> Result<UpdateDIDResult, DIDWebVHError> {
    let last_entry = config
        .state
        .log_entries()
        .last()
        .ok_or_else(|| DIDWebVHError::LogEntryError("No log entries exist".to_string()))?;

    // did:webvh v2.0: one entry, `nextKeyHashes: []` so that no key can sign
    // a later one (there are no updateKeys and no pre-rotation mode).
    let v2_0 = config
        .method
        .or(last_entry.validated_parameters.method)
        .unwrap_or_default()
        .is_v2_0_or_later();
    if v2_0 {
        let doc = last_entry.get_state().clone();
        let mut params = Parameters {
            deactivated: Some(true),
            next_key_hashes: Some(Arc::new(Vec::new())),
            ..Default::default()
        };
        if let Some(method) = config.method.take() {
            params.method = Some(method);
        }
        let signing_keys = signers(&config.signing_key, &config.additional_signing_keys);
        config
            .state
            .create_log_entry_with_signers(config.version_time, &doc, &params, &signing_keys)
            .await?;
        sign_new_entry_witnesses(&mut config.state, &config.witness_secrets).await?;
        return build_result(config.state);
    }

    let signing_keys = signers(&config.signing_key, &config.additional_signing_keys);

    // If pre-rotation is active, create an intermediate entry to disable it first
    if last_entry.validated_parameters.pre_rotation_active {
        let doc = last_entry.get_state().clone();
        let keys = signing_keys
            .iter()
            .map(|key| {
                let vm = key.verification_method();
                let did = vm.split('#').next().unwrap_or(vm);
                Multibase::new(did.strip_prefix("did:key:").unwrap_or(did))
            })
            .collect();

        let disable_params = Parameters {
            method: config.method,
            update_keys: Some(Arc::new(keys)),
            next_key_hashes: Some(Arc::new(Vec::new())),
            ..Default::default()
        };

        config
            .state
            // Deactivation can append two entries (pre-rotation teardown + final);
            // a single caller-supplied `version_time` can't keep them distinct, so
            // this multi-entry path keeps the default per-entry `now()` stamping.
            .create_log_entry_with_signers(None, &doc, &disable_params, &signing_keys)
            .await?;

        // Sign witness proofs for the intermediate entry
        sign_new_entry_witnesses(&mut config.state, &config.witness_secrets).await?;
    }

    // Create the final deactivation entry
    let doc = config
        .state
        .log_entries()
        .last()
        .unwrap()
        .get_state()
        .clone();

    let deactivate_params = Parameters {
        method: config.method,
        deactivated: Some(true),
        update_keys: Some(Arc::new(Vec::new())),
        ..Default::default()
    };

    config
        .state
        // See the deactivation note above: keep the default `now()` here too.
        .create_log_entry_with_signers(None, &doc, &deactivate_params, &signing_keys)
        .await?;

    sign_new_entry_witnesses(&mut config.state, &config.witness_secrets).await?;

    build_result(config.state)
}

/// Sign witness proofs for the most recent log entry in the state.
async fn sign_new_entry_witnesses<W: Signer>(
    state: &mut DIDWebVHState,
    witness_secrets: &HashMap<String, W>,
) -> Result<(), DIDWebVHError> {
    let (log_entries, witness_proofs) = state.log_entries_and_witness_proofs_mut();
    let entry = log_entries
        .last()
        .ok_or_else(|| DIDWebVHError::LogEntryError("No log entries after update".to_string()))?;

    sign_witness_proofs(
        witness_proofs,
        entry,
        &entry.get_active_witnesses(),
        witness_secrets,
    )
    .await?;

    Ok(())
}

/// Build the result from the final state.
fn build_result(state: DIDWebVHState) -> Result<UpdateDIDResult, DIDWebVHError> {
    let last_entry = state
        .log_entries()
        .last()
        .ok_or_else(|| DIDWebVHError::LogEntryError("No log entries after update".to_string()))?;

    let did = last_entry
        .get_state()
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    let log_entry = last_entry.log_entry.clone();

    Ok(UpdateDIDResult {
        did,
        log_entry,
        state,
    })
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use std::time::{Duration, SystemTime};
    #[allow(dead_code)]
    fn ts(t: SystemTime) -> affinidi_time::Rfc3339Timestamp {
        affinidi_time::Rfc3339Timestamp::from_system_time_secs(t).unwrap()
    }
    use super::*;
    use crate::{
        create::{CreateDIDConfig, create_did},
        log_entry_state::LogEntryValidationStatus,
        test_utils::{did_doc_with_key, generate_signing_key},
    };

    /// A create-then-update sequence performed back-to-back stamps both log
    /// entries with the same wall-clock `versionTime` (serialized at second
    /// granularity), which fails the resolver's strictly-increasing
    /// `versionTime` check. Passing explicit, spaced, backdated timestamps via
    /// the new `version_time` builder methods must let the chain validate.
    #[tokio::test]
    async fn create_then_update_with_spaced_version_times_validates() {
        let t_create = SystemTime::now() - Duration::from_secs(3600);
        let t_update = t_create + Duration::from_secs(60);

        // Genesis entry, backdated to now - 1h.
        let k1 = generate_signing_key();
        let pk1 = k1.get_public_keymultibase().unwrap();
        let doc = did_doc_with_key("did:webvh:{SCID}:example.com", &k1);
        let params = Parameters {
            update_keys: Some(Arc::new(vec![Multibase::new(&pk1)])),
            ..Default::default()
        };

        let create_result = create_did(
            CreateDIDConfig::builder()
                .address("https://example.com/")
                .authorization_key(k1.clone())
                .did_document(doc)
                .parameters(params)
                .version_time(t_create)
                .build()
                .unwrap(),
        )
        .await
        .expect("create genesis entry");

        // Rebuild a state from the genesis entry and validate once so the
        // entry's `validated_parameters` (update_keys, scid, ...) are populated
        // before we derive the next entry from them.
        let mut state = DIDWebVHState::from_log_entries(vec![create_result.log_entry().clone()]);
        let _ = state.validate().expect("genesis entry validates");

        // Update (rotate K1 -> K2), backdated to now - 1h + 1min so the
        // versionTime is strictly greater than the genesis entry's.
        let k2 = generate_signing_key();
        let pk2 = k2.get_public_keymultibase().unwrap();
        let cfg = UpdateDIDConfig::<_, Secret>::builder()
            .state(state)
            .signing_key(k1)
            .update_keys(vec![Multibase::new(&pk2)])
            .version_time(t_update)
            .build()
            .unwrap();
        let mut state = update_did(cfg).await.expect("update to K2").into_state();
        assert_eq!(state.log_entries().len(), 2);

        // Drive the full resolver validation path.
        for entry in state.log_entries_mut() {
            entry.validation_status = LogEntryValidationStatus::NotValidated;
        }

        let report = state
            .validate()
            .expect("spaced-versionTime chain must validate end-to-end");
        assert!(
            report.truncated.is_none(),
            "chain was truncated at {:?}",
            report.truncated
        );
        assert_eq!(state.log_entries().len(), 2);
        assert!(state.validated());
    }

    /// End-to-end regression for activating pre-rotation on a live DID.
    ///
    /// This is the shape an operator hits when a DID has been running without
    /// pre-rotation and they turn it on as part of an ordinary document edit:
    /// one entry that changes `state`, rotates `updateKeys`, and commits
    /// `nextKeyHashes` for the first time. It used to fail with
    /// `ValidationError: nextKeyHashes must be defined when pre-rotation is
    /// active`, because the updateKeys→nextKeyHashes check keyed on the entry's
    /// own freshly-set `pre_rotation_active` instead of the previous entry's.
    ///
    /// The third entry keeps the other half honest: once pre-rotation IS active,
    /// the next entry must reveal a pre-committed key and sign with it.
    #[tokio::test]
    async fn activate_pre_rotation_mid_chain_then_reveal_validates() {
        let t0 = SystemTime::now() - Duration::from_secs(3600);

        // v1: plain genesis, no pre-rotation.
        let k1 = generate_signing_key();
        let pk1 = k1.get_public_keymultibase().unwrap();
        let did = "did:webvh:{SCID}:example.com";
        let create_result = create_did(
            CreateDIDConfig::builder()
                .address("https://example.com/")
                .authorization_key(k1.clone())
                .did_document(did_doc_with_key(did, &k1))
                .parameters(Parameters {
                    update_keys: Some(Arc::new(vec![Multibase::new(&pk1)])),
                    ..Default::default()
                })
                .version_time(t0)
                .build()
                .unwrap(),
        )
        .await
        .expect("create genesis entry");

        let mut state = DIDWebVHState::from_log_entries(vec![create_result.log_entry().clone()]);
        let _ = state.validate().expect("genesis entry validates");

        // v2: document change + updateKeys rotation + pre-rotation ACTIVATED,
        // all in one entry, signed by the genesis update key.
        let k2 = generate_signing_key();
        let pk2 = k2.get_public_keymultibase().unwrap();
        let k3 = generate_signing_key();
        let pk3 = k3.get_public_keymultibase().unwrap();
        let hash3 = Secret::base58_hash_string(&pk3).unwrap();

        let mut edited_doc = state.current_document().unwrap();
        edited_doc["service"] = serde_json::json!([{
            "id": format!("{}#tsp", state.log_entries().last().unwrap().get_state()["id"].as_str().unwrap()),
            "type": "TSPTransport",
            "serviceEndpoint": "did:webvh:QmMediator:example.com",
        }]);

        let state = update_did(
            UpdateDIDConfig::<_, Secret>::builder()
                .state(state)
                .signing_key(k1)
                .document(edited_doc)
                .update_keys(vec![Multibase::new(&pk2)])
                .next_key_hashes(vec![Multibase::new(&hash3)])
                .version_time(t0 + Duration::from_secs(60))
                .build()
                .unwrap(),
        )
        .await
        .expect("activating pre-rotation alongside a document edit must succeed")
        .into_state();
        assert_eq!(state.log_entries().len(), 2);

        // v3: reveal the pre-committed key. Pre-rotation is active now, so the
        // entry must restate `updateKeys` with the revealed key, sign with it,
        // and commit the next hash.
        let k4 = generate_signing_key();
        let hash4 = Secret::base58_hash_string(&k4.get_public_keymultibase().unwrap()).unwrap();
        let mut state = update_did(
            UpdateDIDConfig::<_, Secret>::builder()
                .state(state)
                .signing_key(k3)
                .update_keys(vec![Multibase::new(&pk3)])
                .next_key_hashes(vec![Multibase::new(&hash4)])
                .version_time(t0 + Duration::from_mins(2))
                .build()
                .unwrap(),
        )
        .await
        .expect("revealing a pre-committed key must succeed")
        .into_state();
        assert_eq!(state.log_entries().len(), 3);

        // Drive the full resolver validation path over the whole chain.
        for entry in state.log_entries_mut() {
            entry.validation_status = LogEntryValidationStatus::NotValidated;
        }
        let report = state
            .validate()
            .expect("activate-then-reveal chain must validate end-to-end");
        assert!(
            report.truncated.is_none(),
            "chain was truncated at {:?}",
            report.truncated
        );
        assert!(state.validated());
    }
}
