//! Example: Resolve a did:webvh DID over HTTP(S) and display the document.
//!
//! Fetches the DID's log file, validates all signatures and parameter
//! transitions, and displays the resolved DID Document and metadata.
//!
//! Run with: `cargo run --example resolve -- did:webvh:<scid>:example.com`
#[allow(unused_imports)]
use std::time::{Duration, SystemTime};

use clap::Parser;
use console::style;
use didwebvh_rs::prelude::*;
use didwebvh_rs::resolve::ResolveOptions;
use tracing_subscriber::filter;

#[derive(Parser, Debug)]
#[command(
    version,
    about = "Resolve a did:webvh DID",
    long_about = "Resolve a did:webvh DID by fetching and verifying its log entries over HTTP(S).\n\n\
        The resolver downloads the DID's did.jsonl (and optionally did-witness.json),\n\
        validates all log entry signatures and parameter transitions, and displays\n\
        the resolved DID Document along with WebVH metadata.\n\n\
        Examples:\n  \
          resolve did:webvh:<scid>:example.com\n  \
          resolve did:webvh:<scid>:example.com%3A8080\n  \
          resolve did:webvh:<scid>:example.com:custom:path\n  \
          resolve did:webvh:<scid>:example.com --max-size-kb 500\n  \
          resolve \"did:webvh:<scid>:example.com?versionId=2-Qm...\""
)]
struct Args {
    /// The DID to resolve (e.g. "did:webvh:<scid>:example.com")
    did: String,

    /// Maximum HTTP response size in KB. Responses larger than this limit are
    /// rejected to prevent memory exhaustion. Applies independently to each
    /// downloaded file (default: 20480 for did.jsonl, 1024 for
    /// did-witness.json).
    #[arg(short = 'l', long)]
    max_size_kb: Option<u64>,

    /// Allow non-public hosts such as `localhost` (development only). By
    /// default resolution only contacts public hosts.
    #[arg(long)]
    allow_private_hosts: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    // construct a subscriber that prints formatted traces to stdout
    let subscriber = tracing_subscriber::fmt()
        // Use a more compact, abbreviated log format
        .with_env_filter(filter::EnvFilter::from_default_env())
        .finish();
    // use that subscriber to process traces emitted after this point
    tracing::subscriber::set_global_default(subscriber).expect("Logging failed, exiting...");

    let defaults = ResolveOptions::default();
    let max_bytes = args.max_size_kb.map(|kb| kb.saturating_mul(1024));
    let options = ResolveOptions {
        max_log_bytes: max_bytes.unwrap_or(defaults.max_log_bytes),
        max_witness_bytes: max_bytes.unwrap_or(defaults.max_witness_bytes),
        host_policy: if args.allow_private_hosts {
            HostPolicy::AllowPrivate
        } else {
            HostPolicy::PublicOnly
        },
        ..defaults
    };

    let elapsed = resolve(&args.did, options).await;
    println!();
    println!(
        "{}{}{}",
        style("Time Taken: ").color256(69),
        style(elapsed.as_millis()).color256(141),
        style("ms").color256(69)
    );
}

async fn resolve(did: &str, options: ResolveOptions) -> Duration {
    let max_kb = options.max_log_bytes / 1024;
    println!(
        "{}{}",
        style("Max did.jsonl size: ").color256(69),
        style(format!("{max_kb} KB")).color256(141),
    );

    let mut webvh = DIDWebVHState::default();
    let start = std::time::Instant::now();
    let (log_entry, meta) = match webvh.resolve(did, options).await {
        Ok(res) => res,
        Err(e) => {
            panic!("Error: {e:?}");
        }
    };
    let stop = std::time::Instant::now();

    let did_document = match log_entry.get_did_document() {
        Ok(doc) => doc,
        Err(e) => {
            panic!("Error: {e:?}");
        }
    };

    println!(
        "{}\n{}",
        style("DID Document:").color256(69),
        style(serde_json::to_string_pretty(&did_document).unwrap()).color256(34)
    );

    println!();
    println!(
        "{}\n{}",
        style("WebVH Metadata:").color256(69),
        style(serde_json::to_string_pretty(&meta).unwrap()).color256(214)
    );

    stop - start
}
