//! Example: Create a DID and then update its document using `update_did()`.
//!
//! Demonstrates adding a service endpoint to an existing DID document
//! using the high-level programmatic update API.
//!
//! Run with: `cargo run --example update_did`
//! Try PQC: `cargo run --example update_did --features experimental-v1_1 -- --key-type ml-dsa-44`

#[path = "common/suite.rs"]
mod suite;

use clap::Parser;
use didwebvh_rs::{did_key::generate_did_key, prelude::*};
use serde_json::json;

use suite::Suite;

#[derive(Parser, Debug)]
#[command(about = "Create a DID and add a service endpoint via update_did().")]
struct Args {
    #[arg(short = 'k', long, value_enum, default_value_t = Suite::default())]
    key_type: Suite,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let (_did, signing_key) = generate_did_key(args.key_type.key_type()).unwrap();
    let pk = signing_key.get_public_multikey().unwrap();

    // did:webvh 1.1 (post-quantum suites) commits to the next signer up front;
    // 1.0 keeps signing with the same key.
    let (_did, next_key) = generate_did_key(args.key_type.key_type()).unwrap();
    let parameters = args.key_type.genesis_parameters(&signing_key, &next_key);

    // Create the DID using the high-level API
    let create_config = CreateDIDConfig::builder()
        .address("https://example.com/")
        .authorization_key(signing_key.clone())
        .did_document(json!({
            "id": "{DID}",
            "@context": ["https://www.w3.org/ns/did/v1"],
            "verificationMethod": [{
                "id": "{DID}#key-0",
                "type": "Multikey",
                "publicKeyMultibase": pk,
                "controller": "{DID}"
            }],
            "authentication": ["{DID}#key-0"],
            "assertionMethod": ["{DID}#key-0"],
        }))
        .parameters(parameters.clone())
        .build()
        .expect("Failed to build create config");

    let create_result = create_did(create_config)
        .await
        .expect("Failed to create DID");
    println!("Created DID: {}", create_result.did());

    // Build a new document with a service endpoint added
    let mut state = DIDWebVHState::default();
    state
        .create_log_entry(
            None,
            create_result.log_entry().get_state(),
            &parameters,
            &signing_key,
        )
        .await
        .expect("Failed to rebuild state");

    let mut updated_doc = state.log_entries().last().unwrap().get_state().clone();
    let did_id = create_result.did().to_string();
    updated_doc.as_object_mut().unwrap().insert(
        "service".to_string(),
        json!([{
            "id": format!("{did_id}#service-1"),
            "type": "LinkedDomains",
            "serviceEndpoint": "https://example.com"
        }]),
    );

    // Update the DID using the high-level API
    let update_signer = args.key_type.second_signer(signing_key, next_key);
    let update_config = UpdateDIDConfig::builder()
        .state(state)
        .signing_key(update_signer)
        .document(updated_doc)
        .build()
        .expect("Failed to build update config");

    let update_result = update_did(update_config)
        .await
        .expect("Failed to update DID");

    println!("Updated DID: {}", update_result.did());
    println!("New version: {}", update_result.state().log_entries().len());
    println!(
        "Updated document:\n{}",
        serde_json::to_string_pretty(
            update_result
                .state()
                .log_entries()
                .last()
                .unwrap()
                .get_state()
        )
        .unwrap()
    );
}
