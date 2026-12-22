# did:webvh implementation

[![Crates.io](https://img.shields.io/crates/v/didwebvh-rs.svg)](https://crates.io/crates/didwebvh-rs)
[![Documentation](https://docs.rs/didwebvh-rs/badge.svg)](https://docs.rs/didwebvh-rs)
[![Rust](https://img.shields.io/badge/rust-1.95.0%2B-blue.svg?maxAge=3600)](https://github.com/decentralized-identity/didwebvh-rs)

A complete implementation of the [did:webvh](https://identity.foundation/didwebvh/v1.0/)
method in Rust. Supports version 1.0 of the spec and, behind off-by-default
features, the v1.1 (`experimental-pqc`) and v2.0 (`experimental-v2_0`) drafts.

A helpful implementation site is the [webvh DID Method Information](https://didwebvh.info/)
site

## [Change log](CHANGELOG.md)

## Features

- [x] Create a did:webvh LogEntry and DID Document
- [x] Resolve a did:webvh method
- [x] Validate webvh LogEntries to v1.0 specification
- [x] Update webvh DID
- [x] Revoke webvh DID
- [x] Witness webvh DID
- [x] Migration of DID (portability)
- [x] Validate witness information
- [x] DID Query Parameters versionId, versionTime, and versionNumber implemented
- [x] WebVH DID specification version support (v1.0 and pre-v1.0)
- [x] Export WebVH to a did:web document
- [x] Generate did:scid:vh alsoKnownAs alias from did:webvh DIDs
- [x] URL validation rejects IP addresses per spec (domain names required before the v2.0 draft)
- [x] WASM friendly for inclusion in other projects (resolution only — `cli` feature excluded)
- [x] WebVH DID Create routines to make it easier to create DIDs programmatically
- [x] Embeddable interactive CLI flows for 3rd-party applications (`cli` feature)
- [x] Pluggable signing via the `Signer` trait — use HSMs, KMS, or any external
  signing service without exposing secret key material to the library
- [x] Structured error types for programmatic error handling (e.g. `NetworkError`
  exposes `url`, `status_code`, and `message` fields)
- [x] Convenience API: `update_document()`, `rotate_keys()`, `deactivate()` on `DIDWebVHState`
- [x] `WitnessesBuilder` for ergonomic witness configuration
- [x] Cache serialization: `save_state()` / `load_state()` for offline caching
- [x] `async_trait` re-exported so `Signer` implementors don't need a separate dependency
- [x] Feature flags: `network` (default), `rustls`, `native-tls` for TLS backend selection
- [x] In-memory log verification via `resolve_log()` — verify DID documents without filesystem or network access

## Usage

Add this to your `Cargo.toml`:

```toml
[dependencies]
didwebvh-rs = "0.12"
```

Then:

```rust
use didwebvh_rs::prelude::*;

let mut webvh = DIDWebVHState::default();

// Load LogEntries from a file
webvh.load_log_entries_from_file("did.jsonl")?;
```

The `prelude` module re-exports the most commonly needed types:

- Always available: `DIDWebVHError`, `DIDWebVHState`, `Multibase`,
  `TruncationReason`, `ValidationReport`, `CreateDIDConfig`, `create_did`,
  `UpdateDIDConfig`, `update_did`, `LogEntryMethods`, `Parameters`,
  `Witnesses`, `WitnessProofCollection`, `HostPolicy`, and the
  `generate_did_key` helper.
- Re-exported from third-party crates: `Signer`
  (`affinidi_data_integrity`), `KeyType` and `Secret`
  (`affinidi_secrets_resolver`), and `async_trait`.
- Requires the `network` feature: `ResolveOptions`.
- Requires the `cli` feature: `InteractiveCreateConfig`,
  `InteractiveCreateResult`, `interactive_create_did`,
  `InteractiveUpdateConfig`, `InteractiveUpdateResult`, `UpdateOperation`,
  `UpdateSecrets`, `interactive_update_did`.

> **Version skew note:** third-party types (`Signer`, `KeyType`, `Secret`,
> `async_trait`) are not exposed at the crate root. Reach for them via
> `prelude::*` or depend on the source crates in your own Cargo.toml. This
> shields your build from version skew introduced by whatever didwebvh-rs
> happens to pin.
>
> The whole-crate `didwebvh_rs::affinidi_secrets_resolver` re-export was
> deprecated in 0.5.0 and **removed in 0.6.0**. Replace
> `didwebvh_rs::affinidi_secrets_resolver::secrets::Secret` with
> `didwebvh_rs::prelude::Secret`, or add `affinidi-secrets-resolver` to your
> own `Cargo.toml` if you need its full surface.

## Network resolution and host policy

`DIDWebVHState::resolve()` fetches `did.jsonl` (and `did-witness.json` when
needed) from the host named in the DID. Because the DID chooses the host,
resolution only contacts **public hosts** by default (`HostPolicy::PublicOnly`):

- `localhost`, `*.localhost`, `*.local`, `*.internal`, `home.arpa` and
  single-label names are refused with `DIDWebVHError::BlockedHost` before any
  request is made. IP-address hosts are always rejected by did:webvh parsing.
- On native targets, the default HTTP client refuses a name if any address it
  resolves to is non-public (loopback, private, carrier-grade NAT, link-local,
  unique-local, reserved, or an IPv4-mapped / NAT64 / 6to4 form of those). It
  connects only to the addresses it checked, does not follow redirects, and
  ignores system proxy settings.
- Every fetch uses `https://`.

For local development against `did:webvh:{SCID}:localhost%3A8000`, opt in to
`HostPolicy::AllowPrivate`. `localhost` and `*.localhost` are then fetched
over `http://`:

```rust
use didwebvh_rs::prelude::*;

let options = ResolveOptions::default().with_host_policy(HostPolicy::AllowPrivate);
let mut webvh = DIDWebVHState::default();
let (log_entry, metadata) = webvh.resolve("did:webvh:{SCID}:localhost%3A8000", options).await?;
```

> **`localhost` is for local testing only.** It is the one host that resolves
> and renders over `http://` (including the implicit `#files` / `#whois`
> endpoints from `get_http_url()`), so that a DID served from a developer
> machine works without TLS. Don't publish production DIDs on `localhost`, and
> don't enable `AllowPrivate` in production unless every did:webvh host you
> resolve is trusted.

To use your own `reqwest::Client` (custom TLS roots, a required proxy, shared
connection pool), pass it with `ResolveOptions::with_http_client()`. The host
policy's name checks still apply, but **your client owns the connect-time
checks**: DNS answers, redirects and proxies. To keep the default protection
on native targets:

```rust
use didwebvh_rs::{host_policy::guarded_dns_resolver, resolve::ResolveOptions};

let client = reqwest::Client::builder()
    .dns_resolver(guarded_dns_resolver())
    .redirect(reqwest::redirect::Policy::none())
    .no_proxy()
    .build()?;
let options = ResolveOptions::default().with_http_client(client);
```

In a browser (`wasm32-unknown-unknown`) only the name checks apply: DNS is not
observable there, and reqwest's wasm client follows redirects.

## Feature Flags

| Feature | Default | Description |
|---------|---------|-------------|
| `network` | **yes** | Enables HTTP(S) resolution via `reqwest`. Disable with `default-features = false` for local-only validation. |
| `ssi` | no | Enables integration with the [ssi](https://crates.io/crates/ssi) crate (implies `network`). |
| `rustls` | no | Use `rustls` TLS backend (implies `network`). |
| `native-tls` | no | Use platform-native TLS backend (implies `network`). |
| `cli` | no | Interactive CLI flows for DID creation and updates. Adds `dialoguer` and `console`. Not included in WASM builds. |
| `experimental-pqc` | no | **Experimental, draft spec.** Resolves and writes did:webvh v1.1 logs, which add post-quantum (ML-DSA) keys. Without it, a `did:webvh:1.1` log is refused. Does not change how v1.0 logs are handled. See "Experimental did:webvh v1.1" below. |
| `experimental-v2_0` | no | **Experimental, draft spec.** Resolves and writes did:webvh v2.0 logs. Without it, a `did:webvh:2.0` log is refused. Includes `experimental-pqc`. See "Experimental did:webvh v2.0" below. |
| `arbitrary` | no | Implements [`arbitrary::Arbitrary`](https://crates.io/crates/arbitrary) on the public log-entry and parameters types for structure-aware fuzzing. No effect on default builds and no new always-on dependency. See README "Fuzzing" below. |

To use the library without network support (e.g. for local file validation only):

```toml
[dependencies]
didwebvh-rs = { version = "0.12", default-features = false }
```

## Convenience API

`DIDWebVHState` provides high-level methods for common DID lifecycle operations:

```rust
// Update the DID document
state.update_document(new_doc, &signing_key).await?;

// Rotate update keys
state.rotate_keys(vec![new_key], &signing_key).await?;

// Deactivate the DID
state.deactivate(&signing_key).await?;
```

See the `examples/update_did.rs`, `examples/rotate_keys.rs`, and
`examples/deactivate_did.rs` examples for full usage.

## Updating a DID Programmatically

The `update` module provides `update_did()` for programmatic DID updates,
complementing `create_did()`. It handles document changes, key rotation,
parameter updates, domain migration, deactivation, and witness signing:

```rust
use didwebvh_rs::prelude::*;

// Update the DID document
let result = update_did(
    UpdateDIDConfig::builder()
        .state(webvh_state)
        .signing_key(key)
        .document(new_doc)
        .build()?
).await?;

// Rotate authorization keys
let result = update_did(
    UpdateDIDConfig::builder()
        .state(webvh_state)
        .signing_key(current_key)
        .update_keys(vec![new_key_multibase])
        .build()?
).await?;

// Migrate to a new domain (requires portable=true)
let result = update_did(
    UpdateDIDConfig::builder()
        .state(webvh_state)
        .signing_key(key)
        .migrate_to("https://new-domain.example.com/")
        .build()?
).await?;

// Deactivate permanently
let result = update_did(
    UpdateDIDConfig::builder()
        .state(webvh_state)
        .signing_key(key)
        .deactivate(true)
        .build()?
).await?;

// Access results
result.log_entry().save_to_file("did.jsonl")?;
result.state().witness_proofs().save_to_file("did-witness.json")?;
```

Multiple changes can be combined in a single update (e.g. document + TTL + watchers).
For deactivation with active pre-rotation, the function automatically creates an
intermediate log entry to disable pre-rotation first.

## Examples

The `examples/` directory contains runnable demonstrations of the library's API:

| Example | Command | Description |
|---------|---------|-------------|
| `create` | `cargo run --example create` | Create a new DID with `create_did()`, `{DID}` placeholders, and aliases |
| `update_did` | `cargo run --example update_did` | Update a DID document (add a service endpoint) using `update_did()` |
| `rotate_keys` | `cargo run --example rotate_keys` | Rotate authorization keys using `update_did()` |
| `deactivate_did` | `cargo run --example deactivate_did` | Permanently deactivate a DID using `update_did()` |
| `custom_signer` | `cargo run --example custom_signer` | Implement the `Signer` trait for HSM/KMS integration |
| `resolve` | `cargo run --example resolve -- <DID>` | Resolve a did:webvh DID over HTTP(S) and display the document |
| `wizard` | `cargo run --example wizard --features cli` | Interactive CLI wizard for DID creation, updates, and resolution |
| `generate_history` | `cargo run --release --example generate_history -- -c 200` | Generate large DID histories for performance testing |
| `generate_large_did` | `cargo run --release --example generate_large_did` | Generate a 1 MB+ DID file for benchmarking |

## WitnessesBuilder

Build witness configurations ergonomically:

```rust
use didwebvh_rs::prelude::*;

let witnesses = Witnesses::builder()
    .threshold(2)
    .witness(Multibase::new("z6Mk..."))
    .witness(Multibase::new("z6Mk..."))
    .build()?;
```

## Cache Serialization

Save and load `DIDWebVHState` for offline caching:

```rust
// Save state to disk
state.save_state("cache.json")?;

// Load state from disk (re-validate before use)
let state = DIDWebVHState::load_state("cache.json")?;
```

**Important:** Loaded state should be re-validated because computed fields
(`active_update_keys`, `active_witness`) use `#[serde(skip)]` and will be
at their defaults after deserialization.

## Embedding Interactive CLI Flows in Your Application

The `cli` feature provides interactive terminal flows that 3rd-party applications
can embed directly in their own CLIs. These give your users the same guided
DID creation and management experience as the built-in wizard.

```toml
[dependencies]
didwebvh-rs = { version = "0.12", features = ["cli"] }
```

### Interactive DID Creation

Run the full interactive DID creation flow, or pre-configure parts of it:

```rust
use didwebvh_rs::prelude::*;
use serde_json::json;

// Fully interactive — prompts for everything
let result = interactive_create_did(InteractiveCreateConfig::default()).await?;

// Or pre-configure services and address, prompt for the rest
let config = InteractiveCreateConfig::builder()
    .address("https://example.com/")
    .service(json!({
        "id": "{DID}#messaging",
        "type": "DIDCommMessaging",
        "serviceEndpoint": "https://example.com/didcomm"
    }))
    .portable(true)
    .also_known_as_web(true)
    .build();
let result = interactive_create_did(config).await?;

// Access results
println!("Created DID: {}", result.did());
result.log_entry().save_to_file("did.jsonl")?;
result.witness_proofs().save_to_file("did-witness.json")?;
```

Use `{DID}` as a placeholder in pre-configured services and verification method IDs —
it is automatically replaced with the actual DID identifier (including SCID) during creation.

### Interactive DID Updates

Update an existing DID with the same guided flow: modify the document or
parameters, migrate to a new domain, revoke the DID, or (with a draft-version
feature) upgrade it to a later did:webvh version.

```rust
use didwebvh_rs::prelude::*;

// Fully interactive — loads state from files, prompts for operation
let result = interactive_update_did(InteractiveUpdateConfig::default()).await?;

// Or pre-load state and choose the operation
let config = InteractiveUpdateConfig::builder()
    .state(webvh_state)
    .secrets(update_secrets)
    .operation(UpdateOperation::Modify)
    .build();
let result = interactive_update_did(config).await?;

// Save updated state
result.log_entry().save_to_file("did.jsonl")?;
result.state().witness_proofs().save_to_file("did-witness.json")?;
```

> **Note:** The `cli` feature is intentionally excluded from WASM builds.
> WASM targets should use the core library API (`create_did`, `resolve`, etc.) directly.

## Everyone likes a wizard

Getting started with webvh at first can be daunting given the complexity of the
specification and supporting infrastructure such as witness and watcher nodes.

To help with getting started, a wizard for webvh has been created to help you.

To run this wizard, you need to have [Rust](https://www.rust-lang.org/)
installed on your machine.

```Bash
cargo run --example wizard --features cli
```

> **_WARNING:_** _This wizard will generate secrets locally on your machine, and
> display the secret on the screen._
>
> **The wizard is meant for demonstration purposes only. Use in a production
> environment is not recommended.**

### Default Wizard Files

`did.jsonl` is the default WebVH LogEntry file that the wizard will create.

`did-witness.json` where Witness Proofs are saved.

`did.jsonl-secrets` is the default file containing key secrets

## Is WebVH performant?

There is a lot going on with the WebVH DID method. A lot of keys, signing and
validations

Depending on how often you are creating LogEntries, number of witnesses etc can
have a big impact on performance.

To help with testing different usage scenario's, there is an example tool that can
help you with testing real-world performance of the WebVH method.

To get options for the `generate_history` performance tool, run:

```Bash
cargo run --release --example generate_history -- --help
```

For example, to generate 200 LogEntries with 10 witnesses each, you can run:

```Bash
cargo run --release --example generate_history -- -c 200 -w 10
```

This tool will save the output to

- did.jsonl (LogEntries)
- did-witness.json (Witness Proofs)

To compare did:webvh 1.0 with the drafts on the same 10-year scenario
(120 monthly key rotations, 3 witnesses), add `--spec`:

```Bash
cargo run --release --example generate_history \
    --features experimental-pqc -- --spec v1.1 -k ml-dsa-65
cargo run --release --example generate_history \
    --features experimental-v2_0 -- --spec v2.0 -k ml-dsa-65
```

### Criterion Benchmarks (stable Rust)

Run the full benchmark suite using [Criterion](https://crates.io/crates/criterion):

```Bash
cargo bench --bench did_benchmarks
```

Run a specific benchmark group or individual benchmark:

```Bash
cargo bench --bench did_benchmarks -- "did_creation"
cargo bench --bench did_benchmarks -- "did_creation/basic"
```

HTML reports are generated in `target/criterion/`.

### Nightly Benchmarks

If you have the Rust nightly toolchain installed, you can also run the built-in
`#[bench]` benchmarks:

```Bash
cargo +nightly bench --bench did_benchmarks_nightly
```

### Benchmark Groups

| Group            | Benchmarks                                         | Description                                                   |
| ---------------- | -------------------------------------------------- | ------------------------------------------------------------- |
| `did_creation`   | `basic`, `with_aliases`                            | DID creation with minimal config and with alsoKnownAs aliases |
| `did_resolution` | `single_entry`, `large_with_witnesses_120_entries` | File-based DID resolution with 1 and 120+ log entries         |
| `validation`     | `single_entry`, `large_with_witnesses_120_entries` | Log entry and witness proof validation                        |

## Creating a DID Programmatically

The `create` module provides a library API for creating a DID without any
interactive prompts. Use `CreateDIDConfig::builder()` to construct the
configuration:

```rust
use didwebvh_rs::prelude::*;
use serde_json::json;
use std::sync::Arc;

// Generate or load a signing key
let signing_key = Secret::generate_ed25519(None, None);

// Build parameters with the signing key as an update key
let parameters = Parameters {
    update_keys: Some(Arc::new(vec![Multibase::new(
        signing_key.get_public_keymultibase().unwrap(),
    )])),
    portable: Some(true),
    ..Default::default()
};

// Build the DID document
let did_document = json!({
    "id": "did:webvh:{SCID}:example.com",
    "@context": ["https://www.w3.org/ns/did/v1"],
    "verificationMethod": [{
        "id": "did:webvh:{SCID}:example.com#key-0",
        "type": "Multikey",
        "publicKeyMultibase": signing_key.get_public_keymultibase().unwrap(),
        "controller": "did:webvh:{SCID}:example.com"
    }],
    "authentication": ["did:webvh:{SCID}:example.com#key-0"],
    "assertionMethod": ["did:webvh:{SCID}:example.com#key-0"],
});

// Create the DID
let config = CreateDIDConfig::builder()
    .address("https://example.com/")
    .authorization_key(signing_key)
    .did_document(did_document)
    .parameters(parameters)
    .also_known_as_web(true)
    .also_known_as_scid(true)
    .build()
    .unwrap();

let result = create_did(config).await.unwrap();

// Access results via accessor methods
println!("Created DID: {}", result.did());
result.log_entry().save_to_file("did.jsonl")?;
result.witness_proofs().save_to_file("did-witness.json")?;
```

### Bring Your Own Signer (HSM / KMS)

The library does not require you to hold secret key material in memory. All
signing operations go through the `Signer` trait, so you can delegate to an
HSM, cloud KMS, or any other external signing service. The built-in `Secret`
type implements `Signer` for local Ed25519 keys, but you can replace it with
your own implementation:

```rust
use didwebvh_rs::prelude::*; // async_trait is re-exported here

struct MyKmsSigner { /* your KMS client, key ID, etc. */ }

#[async_trait]
impl Signer for MyKmsSigner {
    fn key_type(&self) -> KeyType {
        KeyType::Ed25519
    }

    fn verification_method(&self) -> &str {
        // Must be the key's did:key verification method:
        // "did:key:{multibase}#{multibase}", or "did:key:u...#vm" for an
        // ML-DSA / SLH-DSA key (w3c-ccg/did-key-spec#78)
        "did:key:z6Mk...#z6Mk..."
    }

    async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, affinidi_data_integrity::DataIntegrityError> {
        // Call your KMS / HSM here — no private key bytes needed locally
        todo!()
    }
}
```

Then use your custom signer with `CreateDIDConfig::builder_generic()`:

```rust
let kms_signer = MyKmsSigner { /* ... */ };

let config = CreateDIDConfig::builder_generic()
    .address("https://example.com/")
    .authorization_key(kms_signer)
    .did_document(did_document)
    .parameters(parameters)
    .build()
    .unwrap();

let result = create_did(config).await.unwrap();
```

The same applies to witness signing — `sign_witness_proofs()` accepts any
`HashMap<String, W>` where `W: Signer`.

### Witness Support

If your DID uses witnesses, provide the witness signers via the builder:

```rust
// For each witness, add its DID and signer
let config = CreateDIDConfig::builder()
    .address("https://example.com/")
    .authorization_key(signing_key)
    .did_document(did_document)
    .parameters(parameters)
    .witness_secret("z6Mkw...", witness_key)
    .build()
    .unwrap();
```

The `sign_witness_proofs()` function is also available separately if you need
to sign witness proofs outside of the full DID creation flow.

## Experimental did:webvh v1.1

The `experimental-pqc` feature implements the **draft** did:webvh v1.1 as
written in
[decentralized-identity/didwebvh#324](https://github.com/decentralized-identity/didwebvh/pull/324).
The draft is not merged and may still change. v1.1 logs written now may not
resolve with a later version of this crate: use it for interop testing only.

```toml
[dependencies]
didwebvh-rs = { version = "0.12", features = ["experimental-pqc"] }
```

v1.1 is v1.0 plus post-quantum keys. `updateKeys`, pre-rotation, witnesses and
the SCID work as they do in v1.0. What a v1.1 log
(`"method": "did:webvh:1.1"`) adds:

- **ML-DSA keys** may sign log entries and witness proofs: see the
  cryptosuites table below.
- **A post-quantum proof cannot be dropped.** Once an entry has one, every
  later entry must have one. Keep at least one ML-DSA key in `updateKeys`, or
  its hash in `nextKeyHashes`, from then on, or the DID can no longer be
  updated.
- **Proof sets.** An entry may have several proofs, each by a different
  authorized key, and every one is verified.
- **Each key has one form.** ML-DSA keys are base64url multikeys (`u…`) in
  `updateKeys`, `nextKeyHashes` input and witness ids, and their verification
  method is `did:key:u…#vm`
  ([did-key-spec#78](https://github.com/w3c-ccg/did-key-spec/pull/78)).
  Ed25519 keeps `did:key:z6Mk…#z6Mk…`. Any other form is refused.
  `did_key::generate_did_key` produces the right form, and the hash for
  `nextKeyHashes` is `Secret::get_public_multikey_hash()`.
- **New witnesses approve the entry that adds them**, when the DID had none
  before.

```rust
use didwebvh_rs::prelude::*;
use std::sync::Arc;

let (_, ed) = generate_did_key(KeyType::Ed25519)?;
let (_, pq) = generate_did_key(KeyType::MlDsa65)?;

let params = Parameters {
    method: Some(Version::V1_1),
    update_keys: Some(Arc::new(vec![
        Multibase::new(ed.get_public_multikey()?),
        Multibase::new(pq.get_public_multikey()?),
    ])),
    ..Default::default()
};
let mut state = DIDWebVHState::default();
// Two proofs: every resolver of this DID must verify both.
state
    .create_log_entry_with_signers(None, &doc, &params, &[&ed, &pq])
    .await?;
```

### Upgrading a DID

An upgrade keeps the SCID, and a DID never goes back to an earlier version.
The upgrading entry is signed by a key the current version authorizes: one
hashed in `nextKeyHashes` if pre-rotation is active, otherwise one in the
active `updateKeys`. `DIDWebVHState::upgrade_to(version, next_key_hashes,
signers)` and `UpdateDIDConfig::builder().method(version)` both do this.

Moving a v1.0 DID to ML-DSA keys takes two entries, because v1.0 authorizes
Ed25519 keys only. The upgrading entry introduces the ML-DSA key and is signed
with Ed25519. The ML-DSA key signs the next one:

```rust
let config = UpdateDIDConfig::builder()
    .state(state)
    .signing_key(ed25519_key)
    .method(Version::V1_1)
    .update_keys(vec![Multibase::new(ml_dsa_key.get_public_multikey()?)])
    .build()?;
let result = update_did(config).await?;
```

Upgrading to v2.0 drops `updateKeys`. The upgrading entry must set a non-empty
`nextKeyHashes`, unless pre-rotation was active.

The interactive wizard (`--features cli,experimental-pqc`) offers the draft
versions at creation and an *Upgrade* operation for existing DIDs.

## Experimental did:webvh v2.0

The `experimental-v2_0` feature implements the **draft** did:webvh v2.0: the
v2.0-alpha text plus these open pull requests of
[decentralized-identity/didwebvh](https://github.com/decentralized-identity/didwebvh).
None of them is merged, and any of them may change or be dropped. Use it for
interop testing only.

```toml
[dependencies]
didwebvh-rs = { version = "0.12", features = ["experimental-v2_0"] }
```

A v2.0 log (`"method": "did:webvh:2.0"`) has v1.1's cryptosuites, key forms,
proof sets and post-quantum rule. A DID can move to it from v1.0 or v1.1. It
changes how keys and witnesses are named
([#316](https://github.com/decentralized-identity/didwebvh/pull/316),
[#319](https://github.com/decentralized-identity/didwebvh/pull/319)):

- **No `updateKeys`.** An entry that has it is refused.
- **The creators are bound into the SCID.** The `versionId` input to the
  SCID is the *signing key string*: every key that signs the first
  entry, as a multikey, sorted and joined by single spaces. Exactly that
  set must sign the first entry. `create_did` signs it with every
  authorization key.
- **Later keys are authorized by hash.** Each key that signs a later
  entry must have its hash in the active `nextKeyHashes`. That list is
  required in the first entry and carries forward until replaced
  (`DIDWebVHState::rotate_next_key_hashes()`). `nextKeyHashes: []` stops all
  updates, and is what `deactivate` sets.
- **Used keys cannot be committed again.** A key that has signed an
  entry, or was in a v1.x `updateKeys`, may never be put in a later
  `nextKeyHashes`, including one in the entry it signs.
- **Witnesses are identified by hash.** A witness `id` is the hash of the
  witness's multikey instead of its `did:key`. `Witnesses::to_hashed()`
  converts a list. A list set under v1.x stays valid, with its `did:key`
  ids, until an entry replaces it.
- **`verificationHash`.** Once a key has been named in an entry's proof,
  later proofs may name it by its 46-character hash, which saves about 1.7 KB
  (ML-DSA-44) or 2.6 KB (ML-DSA-65) per entry. It is always accepted when
  resolving. `DIDWebVHState::shorten_last_proofs()` writes it.

And beyond keys and witnesses:

- **No implicit services.** `#files` and `#whois` are no longer added to the
  document, or to its did:web export. Entries of earlier versions still get
  them.
- **Strict identifiers.** A domain name is written in ASCII (`xn--…` for an
  international name), and two DIDs are the same only if they match character
  for character, apart from the case of percent-encoding.
- **`heartbeat`** ([#318](https://github.com/decentralized-identity/didwebvh/pull/318)).
  An ISO 8601 duration such as `P30D`, within which every entry must be
  followed by the next. It can never be changed. Miss it once and the DID is
  deactivated for good: resolution succeeds with `deactivated: true` and no
  document, and versions published in time can still be asked for.
- **Optional `state`** ([#320](https://github.com/decentralized-identity/didwebvh/pull/320)).
  An entry that does not change the document is written without it.
  `LogEntry::get_state()` still returns the document in effect, and
  `published_state()` returns what the entry itself contains.
- **IP address DIDs** ([#329](https://github.com/decentralized-identity/didwebvh/pull/329)),
  such as `did:webvh:{SCID}:203.0.113.10` or
  `did:webvh:{SCID}:%5B2001%3Adb8%3A%3A1%5D`. Addresses that are not public
  are not contacted unless you choose `HostPolicy::AllowPrivate`. Such a DID
  has no did:web form.
- **Witness proof limit** ([#321](https://github.com/decentralized-identity/didwebvh/pull/321)).
  `did-witness.json` may hold no more proofs for an entry than the entry has
  witnesses.

```rust
// Upgrade a v1.0 or v1.1 DID, and promise an entry at least every 90 days.
let config = UpdateDIDConfig::builder()
    .state(state)
    .signing_key(signing_key)
    .method(Version::V2_0)
    .next_key_hashes(vec![Multibase::new(next.get_public_multikey_hash()?)])
    .heartbeat("P90D")
    .build()?;
let result = update_did(config).await?;
```

## Post-quantum cryptosuites

did:webvh v1.1 and v2.0 permit these suites for log-entry and witness proofs.
v1.0 permits `eddsa-jcs-2022` only, whatever features are enabled.

| Key type | Cryptosuite | Multikey |
|---|---|---|
| Ed25519 | `eddsa-jcs-2022` | `z6Mk…` |
| ML-DSA-44 | `mldsa44-jcs-2024` | `ukC…` |
| ML-DSA-65 | `mldsa65-jcs-2024` | `ukS…` |

A proof's suite must be the one its key's type takes. `mldsa87-jcs-2024` is
refused because the drafts still list it as pending, and so is SLH-DSA, which
they do not list.

Every example under `examples/` takes a `--key-type` flag. The post-quantum
values need the `experimental-pqc` feature, and create a `did:webvh:1.1` DID:

```bash
cargo run --features experimental-pqc --example create -- --key-type ml-dsa-44
cargo run --features experimental-pqc --example rotate_keys -- --key-type ml-dsa-65

# Benchmark a 120-entry history signed with ML-DSA-44, with 3 witnesses
cargo run --release --features experimental-pqc --example generate_history -- \
    --key-type ml-dsa-44 -c 120 -w 3
```

### Runtime opt-in for other witness suites

`WitnessVerifyOptions::with_extra_allowed_suite` accepts a witness
cryptosuite the active version does not permit, such as an ML-DSA witness proof
on a `did:webvh:1.0` entry. It needs the `experimental-pqc` feature. The suite must
still take the witness key's type.

```rust
use didwebvh_rs::prelude::*;
use didwebvh_rs::witness::WitnessVerifyOptions;
use affinidi_data_integrity::crypto_suites::CryptoSuite;

let options = WitnessVerifyOptions::new()
    .with_extra_allowed_suite(CryptoSuite::MlDsa44Jcs2024);

// `validate_with` takes `&mut self`, so `state` must be a `mut` binding
let mut state = DIDWebVHState::default();
state.validate_with(&options)?.assert_complete()?;
```

Accepting a suite the spec does not permit is a deliberate deviation; it is
an escape hatch for testing, not a production recommendation.

## Conformance

`tests/test_suite_interop.rs` runs the committed
[didwebvh-test-suite](https://github.com/decentralized-identity/didwebvh-test-suite)
vectors: **13 of 13 scenarios, none ignored**.

One scenario is asserted to **fail**, deliberately. The `witness-update` vector
contains a log entry that lowers its *own* witness configuration — from
`{threshold: 2, witnesses: [A, B]}` to `{threshold: 1, witnesses: [A]}` — and
supplies a single proof. Its expected result has that entry resolving. This
resolver rejects it.

didwebvh 1.0 requires proofs "from a threshold of the **then active**
witnesses", and specifies that changing a DID's witnesses takes effect only
*after* the entry declaring the change is published. The then-active threshold
for that entry is therefore 2, and only one proof is present.

The stricter reading matters: if an entry's own witness configuration governed
its own approval, an attacker holding a compromised update key could publish
`{threshold: 1, witnesses: [attacker]}`, sign the single required proof, and
have it accepted — bypassing witnessing entirely. Containing exactly that
compromise is what witnesses are for.

If you are comparing this implementation against another and see a divergence
on `witness-update`, this is why.

## Fuzzing

The `fuzz/` crate provides structure-aware, coverage-guided fuzzing of the
chain verifier via [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz).
Raw byte/string mutation almost never produces input that survives `LogEntry`
deserialization, let alone a multi-entry chain whose hashes link — so the
off-by-default `arbitrary` feature implements `Arbitrary` on the public
log-entry and parameters types, letting the fuzzer generate
structurally-valid-but-semantically-mutated chains that actually exercise the
transition and verification logic.

`fuzz/` is a workspace-detached crate (its own empty `[workspace]` table), so
`cargo build` / `cargo test` / `cargo clippy` at the repo root never compile it
and the nightly-only libfuzzer toolchain stays out of normal CI.

| Target | Surface |
|--------|---------|
| `parameters_validate` | `Parameters::validate` — pure parameter-transition rules (no crypto; highest ROI) |
| `logentry_deserialize` | `LogEntry::deserialize_string` — version detection + serde paths |
| `chain_validate` | `DIDWebVHState::validate` — full chain walk over an arbitrary `Vec<LogEntry>` |
| `proof_verify` | `LogEntry::validate_witness_proof` — structural proof path (shape, did:key resolution, cryptosuite gating) |

```sh
cargo install cargo-fuzz            # one-time
rustup toolchain install nightly

cd fuzz
cargo +nightly fuzz list
cargo +nightly fuzz run parameters_validate
cargo +nightly fuzz run chain_validate -- -max_total_time=300
```

To drive the verifier from an in-memory chain (in a harness or a test), use
`DIDWebVHState::from_log_entries()` with a `Vec<LogEntry>`, then call
`validate()`. See `fuzz/README.md` for details.

## License

Licensed under:

- Apache License, Version 2.0, ([LICENSE](LICENSE) or <https://www.apache.org/licenses/LICENSE-2.0>)
