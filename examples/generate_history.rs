//! Generate a large WebVH DID
//!
//! Test different complex larger history DIDs
//!
//! Example:
//! Model an business DID with the following characteristics
//! 1. Must be used for 10 years
//! 2. They rotate webVH keys every month (two keys per update)
//! 3. They swap a witness node once every 6 months (maintaining 3 threashold, 4 witnesses)
//! 4. They swap a watcher node once every 6 months (maintaining 3 watchers)
//!
//! Try PQC with `--features experimental-pqc -- --key-type ml-dsa-44` to
//! benchmark post-quantum signatures on a realistic history.
//!
//! Compare did:webvh v1.0 and the draft v1.1 on the same scenario with
//! `--features experimental-v1_1 -- --spec v1.1` (add `experimental-pqc` for
//! the ML-DSA key types). Under v1.1 there is no `updateKeys`: each month's
//! signer is authorized by the hash committed the month before.

// Benchmarking / display math casts are intentional: timing results fit
// easily in f64 even with precision loss, and entry-count loop counters
// are bounded by the `--count` CLI arg (u32).
#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_lossless
)]

#[path = "common/suite.rs"]
mod suite;

use affinidi_data_integrity::{DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite};
use affinidi_secrets_resolver::{SecretsResolver, SimpleSecretsResolver, secrets::Secret};
use anyhow::{Result, anyhow, bail};
use byte_unit::{Byte, UnitType};
use clap::Parser;
use console::style;
use didwebvh_rs::{
    DIDWebVHState, Multibase, Version,
    did_key::generate_did_key,
    parameters::Parameters,
    witness::{Witness, WitnessVerifyOptions, Witnesses},
};
use format_num::format_num;
use rand::{RngExt, distr::Alphabetic};
use serde_json::json;
use std::{
    fs::OpenOptions,
    io::Write,
    sync::Arc,
    thread::sleep,
    time::{Duration, SystemTime},
};
use suite::Suite;
use tracing_subscriber::filter;

/// Counters tracked across a generate_history run so the summary at the
/// end can report keys generated, proofs created, and rotation events
/// without re-deriving them from the log.
#[derive(Default)]
struct Stats {
    update_keys_generated: u64,
    witness_keys_generated: u64,
    witness_swaps: u32,
    watcher_swaps: u32,
    proofs_created: u64,
}

/// Which did:webvh version the generated log follows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
enum Spec {
    /// did:webvh 1.0: `updateKeys` plus pre-rotation `nextKeyHashes`.
    #[default]
    #[value(name = "v1.0")]
    V1_0,
    /// did:webvh 1.1 (draft): no `updateKeys`; signers authorized by hash.
    #[cfg(feature = "experimental-v1_1")]
    #[value(name = "v1.1")]
    V1_1,
}

impl Spec {
    fn is_v1_1(self) -> bool {
        self != Spec::V1_0
    }
}

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// did:webvh version of the generated log. `v1.1` (draft) needs the
    /// `experimental-v1_1` Cargo feature.
    #[arg(long, value_enum, default_value_t = Spec::default())]
    spec: Spec,

    /// v1.1 only: write ML-DSA did:key verification methods in the long form
    /// `did:key:<mk>#<mk>` (as the did:webvh v1.1 draft does) instead of the
    /// `#vm` fragment of did-key-spec#78. For size comparisons.
    #[arg(long)]
    long_fragment: bool,

    /// Number of LogEntries to generate (default: 120)
    #[arg(short, long, default_value_t = 120)]
    count: u32,

    /// Enables Witnesses with a given threshold (set to 0 to disable)
    #[arg(short, long, default_value_t = 3)]
    witnesses: u32,

    /// Enables Interactive mode (user presses enter to proceed to next step)
    #[arg(short, long)]
    interactive: bool,

    /// Cryptographic suite used for update keys and witness signatures.
    /// PQC options are gated on the `experimental-pqc` Cargo feature.
    #[arg(short = 'k', long, value_enum, default_value_t = Suite::default())]
    key_type: Suite,
}

#[tokio::main]
pub async fn main() -> Result<()> {
    let args: Args = Args::parse();

    // construct a subscriber that prints formatted traces to stdout
    let subscriber = tracing_subscriber::fmt()
        // Use a more compact, abbreviated log format
        .with_env_filter(filter::EnvFilter::from_default_env())
        .finish();
    // use that subscriber to process traces emitted after this point
    tracing::subscriber::set_global_default(subscriber).expect("Logging failed, exiting...");

    let mut didwebvh = DIDWebVHState::default();
    let mut secrets = SimpleSecretsResolver::new(&[]).await;
    let mut stats = Stats::default();

    println!(
        "{}{:?}{}{:?}",
        style("Spec: ").color256(34),
        args.spec,
        style("  Key type: ").color256(34),
        args.key_type,
    );
    println!(
        "{}{}{}{}{}",
        style("Generate History: LogEntries (").color256(34),
        style(args.count).color256(69),
        style(") Witnesses (").color256(34),
        style(args.witnesses).color256(69),
        style(")").color256(34),
    );

    if args.interactive {
        print!(
            "{}",
            style("Interactive mode enabled - press ENTER to proceed to each step").color256(214)
        );
        std::io::stdout().flush().unwrap();
        let mut input = String::new();
        let _ = std::io::stdin().read_line(&mut input);
        println!();
    } else {
        println!(
            "{}",
            style("System rest - Sleeping for 3 seconds...").color256(214)
        );
        sleep(Duration::from_secs(3));
    }

    println!(
        "{}",
        style("Generating complete WebVH DID with history...").color256(214),
    );
    let start = SystemTime::now();

    // Use a fixed start date in the past with 1-second increments to ensure
    // each versionTime is strictly greater than the previous (required by spec)
    let base_time: SystemTime = SystemTime::now() - Duration::from_secs(u64::from(args.count) + 10);

    // Generate initial DID
    let mut next = generate_did(&mut didwebvh, &mut secrets, &mut stats, &args, base_time).await?;

    // Loop for count months (first entry represents the first month)
    for i in 2..=args.count {
        let version_time = base_time + Duration::from_secs(u64::from(i));
        next = create_log_entry(
            &mut didwebvh,
            &mut secrets,
            &mut stats,
            &next,
            i,
            &args,
            version_time,
        )
        .await?;
    }

    let end = SystemTime::now();
    let webvh_generate_duration = end.duration_since(start).unwrap().as_millis();

    // Write records to disk
    let start = SystemTime::now();
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open("did.jsonl")?;

    let mut byte_count: u64 = 0;
    for entry in didwebvh.log_entries() {
        // Convert LogEntry to JSON and write to file
        let json_entry = serde_json::to_string(&entry.log_entry)?;
        file.write_all(json_entry.as_bytes())?;
        file.write_all("\n".as_bytes())?;
        byte_count += 2 + json_entry.len() as u64; // 2 for newline characters
    }
    let end = SystemTime::now();
    let webvh_le_save_duration = end.duration_since(start).unwrap().as_millis();

    let bytes = Byte::from_u64(byte_count).get_appropriate_unit(UnitType::Decimal);

    println!(
        "\t{}{}",
        style("DID First LogEntry created: ").color256(34),
        style(didwebvh.log_entries().first().unwrap().get_version_id()).color256(69)
    );
    println!(
        "\t{}{}",
        style("DID Last LogEntry created: ").color256(34),
        style(didwebvh.log_entries().last().unwrap().get_version_id()).color256(69)
    );

    println!(
        "\t{}{} {}{}",
        style("LogEntries Count: ").color256(34),
        style(format_num!(",.0", didwebvh.log_entries().len() as f64)).color256(69),
        style("File Size (bytes): ").color256(34),
        style(format!("{bytes:#.2}")).color256(199),
    );

    let throughput = (1000.0 / (webvh_generate_duration + webvh_le_save_duration) as f64)
        * didwebvh.log_entries().len() as f64;

    let throughput = format_num!(",.02", throughput);

    println!(
        "\t{}{}{}{}\n\t{}{}{}{}{}",
        style("Timing: Generating WebVH: ").color256(34),
        style(format!("{webvh_generate_duration}ms")).color256(141),
        style(", save to disk: ").color256(34),
        style(format!("{webvh_le_save_duration}ms")).color256(141),
        style("Total Time: ").color256(34),
        style(format!(
            "{}ms",
            webvh_generate_duration + webvh_le_save_duration
        ))
        .color256(141),
        style(" @ ").color256(34),
        style(throughput).color256(69),
        style(" LogEntries/Second").color256(34),
    );

    if args.witnesses > 0 {
        println!();
        println!(
            "\t{}{}",
            style("Witnesses enabled with threshold: ").color256(34),
            style(args.witnesses).color256(69)
        );
        let start = SystemTime::now();
        // Witness proofs
        didwebvh.witness_proofs_mut().write_optimise_records()?;
        let bytes = didwebvh.witness_proofs().save_to_file("did-witness.json")?;
        let end = SystemTime::now();
        let bytes = Byte::from_u64(bytes).get_appropriate_unit(UnitType::Decimal);

        println!(
            "\t{}{} {}{}",
            style("Witness Proof Count: ").color256(34),
            style(didwebvh.witness_proofs().get_total_count().to_string()).color256(69),
            style("File Size (bytes): ").color256(34),
            style(format!("{bytes:#.2}")).color256(199),
        );
        println!(
            "\t{}{}",
            style("WebVH DID Witness-Proofs Save Duration: ").color256(34),
            style(format!(
                "{}ms",
                end.duration_since(start).unwrap().as_millis()
            ))
            .color256(141)
        );
    }

    println!();
    println!(
        "{}",
        style("Resetting state... ready for verification").color256(214)
    );

    let mut verify_state = DIDWebVHState::default();
    if args.interactive {
        print!(
            "{}",
            style("Press ENTER to proceed to verifying this WebVH DID").color256(214)
        );
        std::io::stdout().flush().unwrap();
        let mut input = String::new();
        let _ = std::io::stdin().read_line(&mut input);
        println!();
    } else {
        println!(
            "{}",
            style("System rest - Sleeping for 3 seconds...").color256(214)
        );
        sleep(Duration::from_secs(3));
    }

    let start = SystemTime::now();
    verify_state.load_log_entries_from_file("did.jsonl")?;
    let end = SystemTime::now();

    let throughput = (1000.0 / end.duration_since(start).unwrap().as_millis() as f64)
        * verify_state.log_entries().len() as f64;

    let throughput = format_num!(",.02", throughput);

    println!("{}", style("Reading data - no validation").color256(214));
    println!(
        "\t{}{} {} {}{}",
        style("Reading LogEntries from file Duration: ").color256(34),
        style(format!(
            "{}ms",
            end.duration_since(start).unwrap().as_millis()
        ))
        .color256(141),
        style("@").color256(34),
        style(throughput).color256(69),
        style(" LogEntries/Second throughput").color256(34),
    );
    let mut total_validation = end.duration_since(start).unwrap().as_millis();

    // Only touch did-witness.json when this run actually wrote it. Loading
    // unconditionally would otherwise pick up a stale file from a previous
    // run with `--witnesses > 0` and report bogus proof counts.
    if args.witnesses > 0 {
        if !args.interactive {
            println!("{}", style("Sleeping for 3 seconds...").color256(214));
            sleep(Duration::from_secs(3));
        }

        let start2 = SystemTime::now();
        verify_state.load_witness_proofs_from_file("did-witness.json");
        let end = SystemTime::now();

        let throughput = (1000.0 / end.duration_since(start2).unwrap().as_millis() as f64)
            * verify_state.witness_proofs().get_total_count() as f64;
        let throughput = format_num!(",.02", throughput);

        println!(
            "\t{}{} {} {}{}",
            style("Reading Witness-Proofs from file Duration: ").color256(34),
            style(format!(
                "{}ms",
                end.duration_since(start2).unwrap().as_millis()
            ))
            .color256(141),
            style("@").color256(34),
            style(throughput).color256(69),
            style(" Witness-Proofs/Second throughput").color256(34),
        );

        total_validation += end.duration_since(start2).unwrap().as_millis();
    }

    if !args.interactive {
        println!("{}", style("Sleeping for 3 seconds...").color256(214));
        sleep(Duration::from_secs(3));
    }

    // Witness proofs inherit their cryptosuite from the signer's key type.
    // The didwebvh 1.0 spec mandates `eddsa-jcs-2022` for witnesses, so
    // anything else (notably the PQC suites this example can opt into via
    // `--key-type`) must be explicitly admitted at verify time.
    // (v1.1 permits the ML-DSA-44/65 suites for witnesses itself.)
    let mut verify_options = WitnessVerifyOptions::new();
    if !args.spec.is_v1_1()
        && let Some(suite) = CryptoSuite::default_for_key_type(args.key_type.key_type())
        && suite != CryptoSuite::EddsaJcs2022
    {
        verify_options = verify_options.with_extra_allowed_suite(suite);
    }

    let start3 = SystemTime::now();
    verify_state
        .validate_with(&verify_options)?
        .assert_complete()?;
    let end = SystemTime::now();

    println!();
    println!("{}", style("Validating history...").color256(214));
    println!(
        "\t{}{}",
        style("WebVH DID History Validation Duration: ").color256(34),
        style(format!(
            "{}ms",
            end.duration_since(start3).unwrap().as_millis()
        ))
        .color256(141)
    );
    total_validation += end.duration_since(start3).unwrap().as_millis();

    let throughput = (1000.0 / total_validation as f64) * verify_state.log_entries().len() as f64;
    let throughput = format_num!(",.02", throughput);
    println!();
    println!(
        "{}{} {} {}{}",
        style("Total Validation including data load: ").color256(34),
        style(format!("{total_validation}ms")).color256(141),
        style("@").color256(34),
        style(throughput).color256(69),
        style(" Entries/Second throughput").color256(34),
    );

    print_run_summary(&stats, &didwebvh, &verify_state, &args);

    Ok(())
}

fn print_run_summary(
    stats: &Stats,
    didwebvh: &DIDWebVHState,
    verify_state: &DIDWebVHState,
    args: &Args,
) {
    let total_keys = stats.update_keys_generated + stats.witness_keys_generated;
    let proofs_after_optimise = didwebvh.witness_proofs().get_total_count();
    let proofs_loaded = verify_state.witness_proofs().get_total_count();

    println!();
    println!("{}", style("=== Run Summary ===").color256(214));
    println!(
        "\t{}{}",
        style("Cryptographic suite: ").color256(34),
        style(format!("{:?}", args.key_type.key_type())).color256(69),
    );
    println!(
        "\t{}{}",
        style("Log entries created: ").color256(34),
        style(format_num!(",.0", didwebvh.log_entries().len() as f64)).color256(69),
    );
    println!(
        "\t{}{} {}",
        style("Update keys generated: ").color256(34),
        style(format_num!(",.0", stats.update_keys_generated as f64)).color256(69),
        style("(1 initial signing key + 2 next-key hashes per entry)").color256(245),
    );
    println!(
        "\t{}{} {}",
        style("Witness keys generated: ").color256(34),
        style(format_num!(",.0", stats.witness_keys_generated as f64)).color256(69),
        style(format!(
            "({} initial + {} swap{})",
            args.witnesses,
            stats.witness_swaps,
            if stats.witness_swaps == 1 { "" } else { "s" },
        ))
        .color256(245),
    );
    println!(
        "\t{}{}",
        style("Total keys generated: ").color256(34),
        style(format_num!(",.0", total_keys as f64)).color256(69),
    );
    println!(
        "\t{}{}",
        style("Witness swaps: ").color256(34),
        style(stats.witness_swaps).color256(69),
    );
    println!(
        "\t{}{}",
        style("Watcher swaps: ").color256(34),
        style(stats.watcher_swaps).color256(69),
    );
    println!(
        "\t{}{} {}",
        style("Witness proofs created: ").color256(34),
        style(format_num!(",.0", stats.proofs_created as f64)).color256(69),
        style(format!(
            "({} entries × {} witnesses)",
            args.count, args.witnesses
        ))
        .color256(245),
    );
    println!(
        "\t{}{} {}",
        style("Witness proofs after optimisation: ").color256(34),
        style(format_num!(",.0", proofs_after_optimise as f64)).color256(69),
        style(format!(
            "(saved {})",
            format_num!(
                ",.0",
                stats
                    .proofs_created
                    .saturating_sub(proofs_after_optimise as u64) as f64
            )
        ))
        .color256(245),
    );
    println!(
        "\t{}{} {}",
        style("Log entries verified: ").color256(34),
        style(format_num!(",.0", verify_state.log_entries().len() as f64)).color256(69),
        style("(reloaded from did.jsonl)").color256(245),
    );
    println!(
        "\t{}{} {}",
        style("Witness proofs loaded for verification: ").color256(34),
        style(format_num!(",.0", proofs_loaded as f64)).color256(69),
        style("(from did-witness.json)").color256(245),
    );
}

/// A fresh key for `args`: under v1.1 in the encoding v1.1 requires
/// (base64url for ML-DSA), with `secret.id` = `did:key:<mk>#<mk>`.
fn new_key(args: &Args) -> Result<(String, Secret)> {
    #[cfg(feature = "experimental-v1_1")]
    if args.spec.is_v1_1() {
        let (did, mut key) =
            didwebvh_rs::did_key::generate_did_key_canonical(args.key_type.key_type())?;
        if args.long_fragment {
            let mk = key.get_public_multikey()?;
            key.id = format!("did:key:{mk}#{mk}");
        }
        return Ok((did, key));
    }
    Ok(generate_did_key(args.key_type.key_type())?)
}

/// The key's `nextKeyHashes` value for `args.spec`.
fn key_hash(args: &Args, key: &Secret) -> Result<String> {
    Ok(if args.spec.is_v1_1() {
        key.get_public_multikey_hash()?
    } else {
        key.get_public_keymultibase_hash()?
    })
}

async fn generate_did(
    didwebvh: &mut DIDWebVHState,
    secrets: &mut SimpleSecretsResolver,
    stats: &mut Stats,
    args: &Args,
    version_time: SystemTime,
) -> Result<Vec<Secret>> {
    let raw_did = r#"{
    "@context": [
        "https://www.w3.org/ns/did/v1"
    ],
    "assertionMethod": [
        "did:webvh:{SCID}:test.affinidi.com#key-0"
    ],
    "authentication": [
        "did:webvh:{SCID}:test.affinidi.com#key-0"
    ],
    "id": "did:webvh:{SCID}:test.affinidi.com",
    "service": [
        {
        "id": "did:webvh:{SCID}:test.affinidi.com#service-0",
        "serviceEndpoint": [
            {
            "accept": [
                "didcomm/v2"
            ],
            "routingKeys": [],
            "uri": "http://mediator.affinidi.com:/api"
            }
        ],
        "type": "DIDCommMessaging"
        }
    ],
    "verificationMethod": [
        {
        "controller": "did:webvh:{SCID}:test.affinidi.com",
        "id": "did:webvh:{SCID}:test.affinidi.com#key-0",
        "publicKeyMultibase": "test1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "type": "Multikey"
        }
    ]
    }"#;

    let did_document = serde_json::from_str::<serde_json::Value>(raw_did).unwrap();

    // ***** Generate Parameters *****

    // Generate updateKey for first log entry
    let signing_did1_secret = new_key(args)?.1;
    secrets.insert(signing_did1_secret.clone()).await;
    stats.update_keys_generated += 1;

    // Generate next_key_hashes
    let next_key1 = new_key(args)?.1;
    secrets.insert(next_key1.clone()).await;
    let next_key2 = new_key(args)?.1;
    secrets.insert(next_key2.clone()).await;
    stats.update_keys_generated += 2;

    // Generate witnesses
    let witness = if args.witnesses > 0 {
        let mut witness_nodes = Vec::new();

        for _ in 0..args.witnesses {
            let (w_did, w_secret) = new_key(args)?;
            secrets.insert(w_secret.clone()).await;
            witness_nodes.push(Witness {
                id: Multibase::new(w_did),
            });
        }
        stats.witness_keys_generated += u64::from(args.witnesses);

        Some(Witnesses::Value {
            threshold: args.witnesses,
            witnesses: witness_nodes,
        })
    } else {
        None
    };

    let mut builder = Parameters::new();
    if args.spec.is_v1_1() {
        // v1.1: the signer is bound into the SCID instead of `updateKeys`.
        builder.with_method(Version::V1_1);
    } else {
        builder.with_update_keys(vec![signing_did1_secret.get_public_keymultibase()?]);
    }
    builder
        .with_portable(true)
        .with_next_key_hashes(vec![
            key_hash(args, &next_key1)?,
            key_hash(args, &next_key2)?,
        ])
        .with_watchers(vec![
            "https://watcher-1.affinidi.com/v1/webvh".to_string(),
            "https://watcher-2.affinidi.com/v1/webvh".to_string(),
            "https://watcher-3.affinidi.com/v1/webvh".to_string(),
        ])
        .with_ttl(3600);
    if let Some(w) = witness {
        builder.with_witnesses(w);
    }
    let params = builder.build();

    let _ = didwebvh
        .create_log_entry(
            Some(version_time),
            &did_document,
            &params,
            &secrets.get_secret(&signing_did1_secret.id).await.unwrap(),
        )
        .await?;

    // Witness LogEntry
    witness_log_entry(didwebvh, secrets, stats, args).await?;

    Ok(vec![next_key1, next_key2])
}

async fn witness_log_entry(
    didwebvh: &mut DIDWebVHState,
    secrets: &SimpleSecretsResolver,
    stats: &mut Stats,
    args: &Args,
) -> Result<()> {
    let (log_entries, witness_proofs) = didwebvh.log_entries_and_witness_proofs_mut();
    let log_entry = log_entries
        .last()
        .ok_or_else(|| anyhow!("Couldn't find a LogEntry to witness"))?;

    let Some(witnesses) = &log_entry.get_active_witnesses() else {
        println!(
            "{}",
            style("Witnesses are not being used for this LogEntry. No witnessing is required")
                .color256(69)
        );
        return Ok(());
    };

    let Some(witness_nodes) = witnesses.witnesses() else {
        bail!("No witness nodes found!");
    };

    for witness in witness_nodes {
        let key = witness.id.as_str().split_at(8);
        // Get secret for Witness: its id is the witness's verification method
        // (`did:key:<mk>#vm` for an ML-DSA key under v1.1, else `#<mk>`).
        #[cfg(feature = "experimental-v1_1")]
        let vm = if args.long_fragment {
            [witness.id.as_str(), "#", key.1].concat()
        } else {
            didwebvh_rs::did_key::did_key_verification_method(key.1)
        };
        #[cfg(not(feature = "experimental-v1_1"))]
        let vm = {
            let _ = args;
            [witness.id.as_str(), "#", key.1].concat()
        };
        let Some(secret) = secrets.get_secret(&vm).await else {
            bail!("Couldn't find secret for witness ({})!", witness.id)
        };

        // Generate Signature
        let proof = DataIntegrityProof::sign(
            &json!({"versionId": log_entry.get_version_id()}),
            &secret,
            SignOptions::new(),
        )
        .await
        .map_err(|e| anyhow!("Couldn't generate Data Integrity Proof for LogEntry. Reason: {e}"))?;

        // Save proof to collection
        witness_proofs
            .add_proof(log_entry.get_version_id(), &proof, false)
            .map_err(|e| anyhow!("Error adding proof: {e}"))?;
        stats.proofs_created += 1;
    }

    Ok(())
}

async fn create_log_entry(
    didwebvh: &mut DIDWebVHState,
    secrets: &mut SimpleSecretsResolver,
    stats: &mut Stats,
    previous_keys: &[Secret],
    count: u32,
    args: &Args,
    version_time: SystemTime,
) -> Result<Vec<Secret>> {
    let old_log_entry = didwebvh
        .log_entries()
        .last()
        .ok_or_else(|| anyhow!("No previous log entry found. Please generate a DID first."))?;
    let new_state = old_log_entry.get_state().clone();

    let mut new_params = old_log_entry.validated_parameters.clone();

    // Generate next_key_hashes
    let next_key1 = new_key(args)?.1;
    secrets.insert(next_key1.clone()).await;
    let next_key2 = new_key(args)?.1;
    secrets.insert(next_key2.clone()).await;
    stats.update_keys_generated += 2;

    new_params.next_key_hashes = Some(Arc::new(vec![
        Multibase::new(key_hash(args, &next_key1)?),
        Multibase::new(key_hash(args, &next_key2)?),
    ]));

    // v1.0: reveal this entry's update keys (they must hash into the previous
    // nextKeyHashes). v1.1 has no updateKeys: the signer's hash is enough.
    if !args.spec.is_v1_1() {
        let update_keys = previous_keys
            .iter()
            .map(|s| Multibase::new(s.get_public_keymultibase().unwrap()))
            .collect();
        new_params.update_keys = Some(Arc::new(update_keys));
    }

    // Swap a witness node?
    if args.witnesses > 0 && count % 6 == 3 {
        swap_witness(&mut new_params, secrets, stats, args).await?;
    }

    // Swap a watcher node?
    if count.is_multiple_of(6) {
        swap_watcher(&mut new_params)?;
        stats.watcher_swaps += 1;
    }

    let _ = didwebvh
        .create_log_entry(
            Some(version_time),
            &new_state,
            &new_params,
            previous_keys
                .first()
                .ok_or_else(|| anyhow!("No next key provided for log entry creation"))?,
        )
        .await?;

    // Witness LogEntry
    witness_log_entry(didwebvh, secrets, stats, args).await?;

    Ok(vec![next_key1, next_key2])
}

async fn swap_witness(
    params: &mut Parameters,
    secrets: &mut SimpleSecretsResolver,
    stats: &mut Stats,
    args: &Args,
) -> Result<()> {
    // Pick a random witness and remove it
    let mut rng = rand::rng();

    let Some(witnesses) = &params.witness else {
        bail!("Witnesses incorrectly configured for this test!");
    };

    let (threshold, mut new_witnesses) = match &**witnesses {
        Witnesses::Value {
            threshold,
            witnesses,
        } => (threshold, witnesses.clone()),
        _ => bail!("Witnesses incorrectly configured for this test!"),
    };

    let rn = rng.random_range(0..new_witnesses.len());

    // remove random witness
    new_witnesses.remove(rn);

    let (new_witness_did, secret) = new_key(args)?;
    secrets.insert(secret.clone()).await;
    stats.witness_keys_generated += 1;
    stats.witness_swaps += 1;

    new_witnesses.push(Witness {
        id: Multibase::new(new_witness_did),
    });

    params.witness = Some(Arc::new(Witnesses::Value {
        threshold: threshold.to_owned(),
        witnesses: new_witnesses,
    }));

    Ok(())
}

/// Removes a random watcher and adds a new one
fn swap_watcher(params: &mut Parameters) -> Result<()> {
    // Instantiate RNG
    let mut rng = rand::rng();

    let mut watchers = if let Some(watchers) = params.watchers.as_deref() {
        watchers.to_owned()
    } else {
        bail!("Watchers incorrectly configured for this test!");
    };

    // remove a random watcher
    watchers.remove(rng.random_range(0..watchers.len()));

    // Generate random watcher ID for new watcher
    let new_watcher_id: String = rng
        .sample_iter(&Alphabetic)
        .take(4)
        .map(char::from)
        .collect();

    watchers.push(
        [
            "https://watcher-",
            &new_watcher_id,
            ".affinidi.com/v1/webvh",
        ]
        .concat(),
    );

    Ok(())
}
