//! Example: Create a new DID using `create_did()`.
//!
//! Demonstrates the high-level programmatic API for DID creation with
//! `{DID}` placeholders, `also_known_as` aliases, and portability.
//!
//! Run with: `cargo run --example create`
//!
//! Try a different cryptographic suite — classical always-on, PQC under
//! the `experimental-v1_1` feature:
//!
//! ```text
//! cargo run --example create -- --key-type p-256
//! cargo run --example create --features experimental-v1_1 -- --key-type ml-dsa-44
//! ```

#[path = "common/suite.rs"]
mod suite;

use clap::Parser;
use didwebvh_rs::{did_key::generate_did_key, prelude::*};
use serde_json::json;

use suite::Suite;

#[derive(Parser, Debug)]
#[command(about = "Create a new did:webvh DID with a chosen cryptographic suite.")]
struct Args {
    /// Cryptographic suite for the initial update key.
    #[arg(short = 'k', long, value_enum, default_value_t = Suite::default())]
    key_type: Suite,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    // Generate a signing key with the required did:key ID format
    let (_did, signing_key) = generate_did_key(args.key_type.key_type()).unwrap();

    // The key that signs the next update. did:webvh 1.1 commits to it now;
    // under 1.0 (Ed25519) this example doesn't pre-rotate, so it goes unused.
    let (_did, next_key) = generate_did_key(args.key_type.key_type()).unwrap();

    // Build parameters — these control who can modify the DID
    let parameters = Parameters {
        portable: Some(true),
        ..args.key_type.genesis_parameters(&signing_key, &next_key)
    };

    // Build the DID document — use "{DID}" as a placeholder for the final DID identifier.
    // It will be replaced with the actual DID (including SCID) during creation.
    let did_document = json!({
        "id": "{DID}",
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": "{DID}#key-0",
            "type": "Multikey",
            "publicKeyMultibase": signing_key.get_public_multikey().unwrap(),
            "controller": "{DID}"
        }],
        "authentication": ["{DID}#key-0"],
        "assertionMethod": ["{DID}#key-0"],
    });

    // Create the DID
    let config = CreateDIDConfig::builder()
        .address("https://example.com:8080/a/path")
        .authorization_key(signing_key)
        .did_document(did_document)
        .parameters(parameters)
        .also_known_as_web(true)
        .also_known_as_scid(true)
        .build()
        .unwrap();

    let result = create_did(config).await.unwrap();

    // result.did()        — the resolved DID identifier (with SCID)
    // result.log_entry()  — the signed first log entry (serialize to JSON for did.jsonl)
    // result.witness_proofs() — witness proofs (empty if no witnesses configured)
    println!("DID: {}", result.did());
    println!(
        "Log Entry: {}",
        serde_json::to_string_pretty(result.log_entry()).unwrap()
    );
}
