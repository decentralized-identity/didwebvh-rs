# didwebvh-rs Changelog history

## Unreleased

### Release 0.12.0 — experimental did:webvh v1.1 and v2.0 (breaking)

Both versions are unmerged drafts, off by default. v1.0 is unaffected unless
listed under *Changed* or *Fixed*.

#### Added

- **`experimental-v1_1` feature: the draft did:webvh v1.1**
  ([didwebvh#325](https://github.com/decentralized-identity/didwebvh/pull/325)).
  Without it a `did:webvh:1.1` log is refused.
  - There is no `updateKeys`. The first entry's signers are bound into the SCID
    through the signing key string. Later signers are authorized by hash in
    `nextKeyHashes`, which `[]` stops. Used keys cannot be re-committed, items
    must be unique SHA-256 multihashes, and every proof of a proof set is
    verified.
  - Witness `id`s are the hash of the witness's multikey. A list inherited from
    v1.0 keeps its `did:key` ids until it is replaced. Witnesses introduced
    where there were none must approve the entry that introduces them.
  - `verificationHash`: a proof may name a key that an earlier entry's proof
    revealed by its hash. `DIDWebVHState::shorten_last_proofs` writes it.
  - ML-DSA verification methods must be `did:key:u…#vm`
    ([did-key-spec#78](https://github.com/w3c-ccg/did-key-spec/pull/78)), with
    base64url multikeys and `proofValue`s.
  - An entry's `proof` may be a single object as well as an array. It is always
    written as an array.
  - The draft's SCID examples are tested (`tests/v1_1.rs`).
- **`experimental-v2_0` feature: the draft did:webvh v2.0** — the v2.0-alpha
  text plus didwebvh PRs
  [#316](https://github.com/decentralized-identity/didwebvh/pull/316),
  [#318](https://github.com/decentralized-identity/didwebvh/pull/318),
  [#319](https://github.com/decentralized-identity/didwebvh/pull/319),
  [#320](https://github.com/decentralized-identity/didwebvh/pull/320),
  [#321](https://github.com/decentralized-identity/didwebvh/pull/321) and
  [#329](https://github.com/decentralized-identity/didwebvh/pull/329).
  Without it a `did:webvh:2.0` log is refused. It has v1.1's key and witness
  rules, and:
  - no implicit `#files` and `#whois` services;
  - strict identifier syntax and character-for-character DID comparison;
  - the `heartbeat` parameter. A missed heartbeat deactivates the DID:
    resolution returns a withheld entry (`LogEntry::is_withheld`) without a
    document, not an error;
  - optional `state`, left out when the document does not change
    (`LogEntry::published_state`);
  - IP address DIDs, subject to `HostPolicy`;
  - at most as many witness proofs per entry as it has witnesses.
- Upgrading from v1.0 to v1.1 or v2.0, and from v1.1 to v2.0. The SCID is
  kept, and downgrades are refused.
- `DIDWebVHState::create_log_entry_with_signers`, `deactivate_with_signers`,
  `rotate_next_key_hashes`, `upgrade_to`, `upgrade_to_v1_1` and
  `heartbeat_missed`; `UpdateDIDConfig` `additional_signing_key(..)`,
  `method(..)` and `heartbeat(..)`; `Witnesses::to_hashed`;
  `Version::V2_0` and `Version::is_supported()`. `create_did` signs a first
  entry from v1.1 on with every authorization key.
- **gzip.** The resolver asks for gzip-compressed files and decompresses them.
  The size limits apply to the decompressed bytes, so a small response cannot
  expand past them. This adds reqwest's `gzip` feature (`async-compression`,
  `flate2`) to builds with `network`.
- `MetaData::updatable` and `Parameters::is_updatable()`. Resolution metadata
  includes `"updatable": false` when no key can sign another entry or the DID
  is deactivated. The field is left out while the DID can still be updated.
- CLI: a version choice when creating, *Upgrade* operations, ML-DSA-44/65 key
  choices, multi-key signing and a heartbeat prompt.

#### Changed (breaking)

- **`did:webvh:1.1` means a different draft.** 0.11.x implemented didwebvh#324
  under `experimental-pqc`: `updateKeys`, `did:key` witness ids, and `#<mk>`
  fragments for ML-DSA. `did:webvh:1.1` logs it wrote are refused.
  `experimental-pqc` alone no longer accepts `did:webvh:1.1`.
- **Response size limits.** `ResolveOptions::max_response_bytes` is replaced by
  `max_log_bytes` (default 20 MiB) and `max_witness_bytes` (default 1 MiB),
  the sizes the drafts require resolvers to accept. The limit was 200 KB for
  each file. The new defaults apply to v1.0 DIDs too: set lower limits if you
  resolve untrusted DIDs with little memory. `DEFAULT_MAX_RESPONSE_BYTES` is
  replaced by `DEFAULT_MAX_LOG_BYTES` and `DEFAULT_MAX_WITNESS_BYTES`.
- `Parameters` has new public fields: `heartbeat`, `key_history` and
  `post_quantum_proof_seen`. `MetaData` has `updatable` and `heartbeat`, and
  `ValidationReport` has `heartbeat_missed`.
- `LogEntry` has the variants `Spec1_1` and `Spec2_0`, and
  `cli_update::UpdateOperation` has `Upgrade(Version)`.
- `create_log_entry` takes the version from `parameters.method`, or from
  the previous entry when that is unset. It no longer resets it to v1.0.
- `load_state` no longer trusts the validation results in the file. Call
  `validate()` on the loaded state.

#### Fixed

- **`updateKeys: []` did not stop updates (v1.0).** The previous keys stayed
  active, so the "stopped" DID could still be updated, or upgraded, by its old
  key. An emptied `updateKeys` now authorizes no later entry.
- Validating an already validated state again failed with "No validated
  LogEntries exist".
- The order of the records in `did-witness.json` could decide whether a later
  proof covered earlier entries. The latest version now always counts.
- `did-witness.json` is read from disk through a buffer.

### Release 0.11.1 — drop the serde_with dependency

#### Changed

- **No `serde_with` dependency.** The five `Option<Option<T>>` parameters
  that tell an absent field from a `null` one (`updateKeys`,
  `nextKeyHashes`, `witness`, `watchers`, `ttl`) are now read and written by
  a small crate-private module, with the same JSON forms as before.
  `serde_with` listed chrono as an optional dependency, so it put chrono,
  which is unmaintained (RUSTSEC-2026-0543), in every consumer's
  `Cargo.lock` even though nothing compiled it.

### Release 0.11.0 — did:webvh v1.1 post-quantum rules (`experimental-pqc`)

Aligns the `experimental-pqc` feature with the did:webvh v1.1 draft
(decentralized-identity/didwebvh#324), with post-quantum verification
methods as w3c-ccg/did-key-spec#78 defines them (`did:key:u…#vm`).

#### Added

- **`Version::V1_1` (`did:webvh:1.1`).** Parsed and written with the
  `experimental-pqc` feature; same log-entry shape as 1.0. A DID opts in on
  its first entry or upgrades on a later one, and never moves back.
- **`Version::suite_for_key` and `Version::permitted_suites`** — the
  cryptosuite table of each version: 1.0 permits `eddsa-jcs-2022`; 1.1 adds
  `mldsa44-jcs-2024` (ML-DSA-44) and `mldsa65-jcs-2024` (ML-DSA-65), for
  log-entry and witness proofs alike.
- **`WitnessVerifyOptions::check_proof_shape_for(proof, version)`** — the
  witness-proof shape check for an entry of a given version.

#### Changed (breaking)

- **An unknown `method` is refused.** It used to be read silently as
  `did:webvh:1.0`; the spec requires resolution to stop.
- **The cryptosuite a proof may use follows the active `method`**, not the
  build feature. With `experimental-pqc`, an ML-DSA proof on a
  `did:webvh:1.0` entry is now refused (v1.1 failure example 8), and
  `mldsa87-jcs-2024` and `slhdsa128-jcs-2024` are refused under every
  version (v1.1 lists `mldsa87-jcs-2024` as pending and SLH-DSA not at all).
  `create_log_entry` refuses a signer the version does not permit, and signs
  with the version's suite for the key.
- **Once an entry has a post-quantum proof, every later entry must have
  one** (v1.1 §"Post-Quantum Proofs"), on creation and on resolution.
- **Every proof of a proof set is verified** (cryptosuite, purpose,
  authorization, signature), and a key may sign only one of them. Only the
  first proof was checked before.
- **Witness proofs follow the version of the entry they cover**: under 1.1
  an ML-DSA-44 / -65 witness proof needs no `extra_allowed_suites` opt-in.
- **Validated parameters carry the active `method`**
  (`LogEntryState::validated_parameters.method`), inherited from earlier
  entries, and `LogEntry::get_webvh_version` reports an entry's own
  `method` (`did:webvh:1.1` as `V1_1`).
- **The CLI writes multikeys in the encoding their type requires**
  (`get_public_multikey`): base64url (`u`) for ML-DSA update keys and
  `nextKeyHashes` inputs, as v1.1 requires; base58btc for Ed25519 as
  before. Base58btc ML-DSA keys in existing logs still authorize. The CLI
  creates a `did:webvh:1.1` DID when it is given post-quantum update keys.

#### Fixed

- The `generate_history` example looked up a post-quantum witness's secret
  under `did:key:u…#u…`; it now uses `Witness::as_did_key` (`#vm`).
- `fuzz/Cargo.lock` resolves the dependency floors 0.10.2 raised.

### Release 0.10.2 — did:key `#vm` verification methods for ML-DSA / SLH-DSA

Follows w3c-ccg/did-key-spec#78: an ML-DSA or SLH-DSA did:key uses the
base64url (`u`) header and the fixed `#vm` verification-method fragment
(`did:key:u…#vm`), so a multi-kilobyte key is not repeated in every proof's
`verificationMethod`. Classical keys keep `did:key:z…#z…`.

#### Changed

- **`generate_did_key` (`experimental-pqc`) produces `did:key:u…` DIDs and sets
  the secret's id to `did:key:u…#vm`.** It produced `did:key:z…#z…` before,
  which affinidi-did-common 0.6.5 and affinidi-data-integrity 0.11.1 refuse.
- **Log-entry proof authorization reads the key from the did:key DID, not the
  fragment, and checks the fragment against the key type.** `#vm` is accepted
  for ML-DSA / SLH-DSA, the multikey for every other key; the pre-#78
  `did:key:u…#u…` form is still accepted. A proof whose DID and fragment name
  different keys is still refused.
- **A post-quantum signer matches its update key or `nextKeyHashes` entry in
  either encoding** (`u` or `z`), so logs written with base58btc ML-DSA update
  keys keep validating with `#vm` proofs.
- **`Witness::as_did_key` returns `did:key:u…#vm` for a post-quantum witness.**
  New `Witness::as_legacy_did_key` gives the `did:key:{mb}#{mb}` form, which
  witness validation also looks up so older witness proofs still count.
- Requires affinidi-did-common 0.6.5, affinidi-data-integrity 0.11.1,
  affinidi-secrets-resolver 0.7.3 and affinidi-encoding 0.2.4 (new direct
  dependency).

### Release 0.10.1 — require affinidi-data-integrity 0.11

#### Changed

- Requires `affinidi-data-integrity` 0.11 (was `>=0.10.1, <0.12`). Its types
  cross this crate's API (the prelude re-exports `Signer`, and log entries
  carry `DataIntegrityProof`), so a lock that kept this crate on 0.10 beside a
  caller on 0.11 (the Affinidi TDK 0.55 generation) built two copies and
  failed to compile, as 0.8.5's ranges did before 0.8.6. A consumer that
  requires 0.10.1 now pulls the 0.11 generation with it. Both lockfiles move
  to it. No source change and no behaviour change.
- README dependency snippets show 0.10.1 (they still showed 0.9.1).

### Release 0.10.0 — std time types; strictly increasing `versionTime` (breaking)

Part of the coordinated removal of `chrono` (unmaintained, RUSTSEC-2026-0543)
from the Affinidi crates' public APIs (affinidi-tdk-rs #1176).

#### Changed (breaking)

- **No `chrono` type in the public API.** Instants are `std::time::SystemTime`;
  the dependency is gone.
  - `LogEntry1_0::version_time` and `LogEntry1_0Pre::version_time` are
    `affinidi_time::Rfc3339Timestamp` (was `DateTime<FixedOffset>`): the
    `versionTime` text **as received**, with `system_time()` for the instant.
  - `LogEntryMethods::get_version_time()` returns `SystemTime`;
    `get_version_time_string()` returns the received text.
  - `CreateDIDConfig::version_time`, `UpdateDIDConfig::version_time`, their
    builders' `version_time(..)`, `DIDWebVHState::create_log_entry` and
    `get_specific_log_entry` take `SystemTime`.
  - `DIDWebVHState::expires()` and `WebVHURL::query_version_time` are
    `SystemTime`.
- **`versionTime` keeps its received text.** A log entry read from a log is
  written back byte for byte, and its entry hash is checked over what the log
  actually holds. Before, `versionTime` was re-written as whole seconds with
  `Z`, so an entry from another implementation that used `+00:00` or
  fractional seconds would hash differently. Spec-conformant logs (`Z`, whole
  seconds) are unaffected. New entries are still stamped in whole seconds
  with `Z`.

#### Fixed

- **Back-to-back entries got the same `versionTime`, so the written log
  stopped before the second.** Entries were compared in memory with sub-second
  precision but written in whole seconds, so two entries within one second
  (always the case for deactivation, which writes two) passed validation in
  memory, but the log read back was truncated at the second entry: a resolver
  never saw the deactivation. `create_log_entry` now stamps whole seconds and,
  with no `version_time` given, waits for the next second when the previous
  entry has the current one; a caller-supplied `version_time` that is not
  later in whole seconds is refused with `LogEntryError`.
- `DIDWebVHState`'s `updated` metadata after an append is RFC 3339 text, as
  `created` is. It was chrono's display form (`2026-12-13 05:00:00 +00:00`).
- **Offline builds no longer pull tokio's `net` feature.** Log verification
  without the `network` feature (`default-features = false`) enables only
  tokio's `time`, so it builds for `wasm32-wasip3`, where `net` is
  unsupported. `network` turns `net` on for native targets only. tokio is no
  longer a dependency of `wasm32-unknown-unknown` builds of this crate.
  (#63, thanks to the contributor.)
- **The `network` feature builds for `wasm32-unknown-unknown` again.** The
  browser client reads response bodies as a stream, so `max_response_bytes`
  still stops an oversized download early. CI now lints this target with and
  without `network`.

#### Notes

- Accepts `affinidi-data-integrity` 0.11 as well as 0.10 (`>=0.10.1, <0.12`).
  0.11 changes only that crate's time types, which this crate does not use,
  so the Affinidi TDK's chrono-free release can share one copy with it.
- Current time comes from `affinidi_time::now()`, which also works on
  `wasm32-unknown-unknown`, where `SystemTime::now()` panics. On that target a
  second entry within the same second is refused rather than waited for.
- Requires `affinidi-time` 0.1.

### Release 0.9.1 — ML-DSA-65 and ML-DSA-87 log proofs under `experimental-pqc`

#### Added

- With the opt-in `experimental-pqc` feature, log-entry proofs may also use
  `mldsa65-jcs-2024` and `mldsa87-jcs-2024`, alongside `mldsa44-jcs-2024`
  and `slhdsa128-jcs-2024`.
  - `mldsa65-jcs-2024` is defined by the W3C Quantum-Resistant Cryptosuites
    draft (<https://w3c.github.io/vc-di-quantum-resistant/>), the successor to
    `di-quantum-safe` v0.3, which the error message and docs used to cite.
  - `mldsa87-jcs-2024` is **not defined by W3C**: the draft defines ML-DSA-44
    and ML-DSA-65 suites only. It is the Affinidi TDK's suite (ML-DSA-87 over
    JCS, SHA-512, base58btc `proofValue`), adopted by the Affinidi ecosystem.
    It follows the draft's naming, but other implementations of the draft do
    not know it.
- The interactive CLI key-type menu and the examples' `--key-type` offer
  ML-DSA-65 and ML-DSA-87 under the feature.

#### Changed

- **A proof's cryptosuite is bound to its key's type.** A log-entry proof is
  accepted only under the one suite for its did:key's type: an Ed25519 key
  with `eddsa-jcs-2022`, an ML-DSA-44 key with `mldsa44-jcs-2024`, an
  ML-DSA-65 key with `mldsa65-jcs-2024`, an ML-DSA-87 key with
  `mldsa87-jcs-2024`, and an SLH-DSA-SHA2-128s key with `slhdsa128-jcs-2024`.
  Every other pairing is refused with a `ValidationError` before signature
  verification. Witness proofs are bound the same way: their suite must take
  the witness key's type, whatever `WitnessVerifyOptions` allows. Such
  pairings already failed signature verification; they are now refused by
  name, so no key reaches a verifier for another parameter set.
- RDFC suites stay refused with the feature on, `mldsa65-rdfc-2024` included:
  didwebvh 1.0 mandates JCS. A build without the feature still refuses every
  post-quantum suite; CI now also runs clippy and the tests with default
  features, which is where that is tested.
- Requires `affinidi-data-integrity` 0.10.1 (`>=0.10.1, <0.11`), the release
  that adds the ML-DSA-65 and ML-DSA-87 suites.

### Release 0.9.0 — remove unused owned-resolve wrappers

Promoted to a minor release because public methods are removed.

#### Breaking

- Removed `DIDWebVHState::resolve_owned()` and
  `DIDWebVHState::resolve_file_owned()`. Each only called `resolve()` /
  `resolve_file()` and cloned the returned `LogEntry`; nothing in the affinidi
  workspaces calls them. Call `resolve()` or `resolve_file()` and clone the
  `LogEntry` yourself: `let (entry, meta) = state.resolve(did, options).await?;
  let entry = entry.clone();`. No behaviour change.

### Release 0.8.6 — require the current affinidi TDK generation

#### Changed

- Dependency floors raised to the affinidi TDK 0.53 generation:
  `affinidi-data-integrity` `>=0.10, <0.11`, `affinidi-did-common`
  `>=0.6, <0.7`, `affinidi-secrets-resolver` `>=0.7, <0.8`. The upper bounds
  are unchanged. 0.8.5's wide ranges let a lock that already held the previous
  generation keep it for this crate after the rest of the graph moved on, which
  built two copies of each TDK crate and failed to compile
  (`Secret: AffinidiSigner` and similar). A consumer that requires 0.8.6 now
  pulls the current generation with it. Both lockfiles move to that generation.
  No source change and no behaviour change.

### Release 0.8.5 — accept the next affinidi TDK generation

#### Changed

- Dependency requirements widened to accept the next affinidi TDK release
  alongside the current one: `affinidi-data-integrity` `>=0.8, <0.11`,
  `affinidi-did-common` `>=0.4, <0.7`, `affinidi-secrets-resolver`
  `>=0.5, <0.8`. The affinidi TDK is taking a coordinated breaking release that
  removes deprecated API (data-integrity 0.10 drops the non-interoperable
  `bbs_2023` module; `affinidi-crypto` 0.5 moves `KeyType`, so did-common 0.6
  and secrets-resolver 0.7 follow), and its DID resolver uses this crate;
  single-minor pins would build two copies of each crate there. Nothing this
  crate uses is removed, so it builds against either generation. No source
  change and no behaviour change; resolution against today's published versions
  is unchanged.

### Release 0.8.4 — dependency refresh

#### Changed

- Both lockfiles refreshed to the latest semver-compatible releases. Every
  direct dependency was already on its newest major version. This also moves
  the lock onto the current affinidi TDK generation that the 0.8.3 ranges
  admit (`affinidi-data-integrity` 0.9.2, `affinidi-did-common` 0.5.0,
  `affinidi-secrets-resolver` 0.6.0, `affinidi-crypto` 0.4.0). No manifest
  requirement changes and no behaviour change.

#### Security

- RUSTSEC-2026-0592 (`url` stack overflow in `Url::origin()` on nested `blob:`
  URLs): `url` 2.5.8 → 2.5.9.
- RUSTSEC-2026-0620 (`curve25519-dalek` AVX-512 scalar multiplication bug):
  the default build's copy moves 5.0.0 → 5.1.0, the patched release. The 4.1.3
  copy reached only through the optional `ssi` feature has no patched 4.x
  release; it is ignored in CI, with the reason recorded there, until `ssi`
  moves to `ed25519-dalek` 3. 4.x selects the affected backend only when built
  on nightly and run on an AVX-512 IFMA CPU.

### Release 0.8.3 — accept the next affinidi TDK generation

#### Changed

- Dependency requirements widened to accept the next affinidi TDK release
  alongside the current one: `affinidi-data-integrity` `>=0.8, <0.10`,
  `affinidi-did-common` `>=0.4, <0.6`, `affinidi-secrets-resolver`
  `>=0.5, <0.7`. The affinidi TDK is taking a coordinated breaking release
  (did-common 0.5, data-integrity 0.9, secrets-resolver 0.6), and its DID
  resolver uses this crate; single-minor pins would build two copies of each
  crate there. None of the APIs used here change in that release, so this crate
  builds against either generation. No source change and no behaviour change;
  resolution against today's published versions is unchanged.

### Release 0.8.2 — dependency refresh

#### Changed

- Lockfile refreshed to current semver-compatible releases; the fuzz lockfile
  likewise. Notable: `affinidi-did-common` 0.4.3 → 0.4.4, `crypto-bigint`
  0.7.5 → 0.7.9, `elliptic-curve` 0.14.1 → 0.14.3, `der` 0.8.2 → 0.8.3,
  `webpki-root-certs` 1.0.10 → 1.0.11, and the ICU 2.3 → 2.4 stack. No
  manifest requirement changes and no behaviour change.

#### Security

- RUSTSEC-2026-0387 (`crypto-bigint` timing variability) affects the 0.3.2 and
  0.5.5 copies reached only through the optional `ssi` feature (via `rsa` 0.6
  and `elliptic-curve` 0.13). This crate never calls that code; it is ignored
  in CI until `ssi` moves to `crypto-bigint` 0.7. Default builds use 0.7.9,
  which is not affected.

## 22nd October 2026

### Release 0.8.1 — did:scid:vh:1 conversions, dependency refresh

#### Security

- Lockfile refreshed to current semver-compatible releases, clearing
  RUSTSEC-2026-0338, RUSTSEC-2026-0340 and RUSTSEC-2026-0343 (`quinn-proto`
  0.11.17 → 0.11.18+) and RUSTSEC-2026-0347 / RUSTSEC-2026-0348 (`rustls`
  0.23.45 → 0.23.46+), among others; the fuzz lockfile likewise.
- `serde_json_canonicalizer` 0.3 → 0.4. It produces the JCS input to SCID and
  entry-hash computation; the output is unchanged (the full suite, including
  the log and SCID vectors, passes).

#### Added

- `DIDWebVHState::convert_scid_id_to_webvh_id`, the inverse of
  `convert_webvh_id_to_scid_id`: maps a `did:scid:vh:1:<SCID>?src=<source>`
  ID or DID URL to its `did:webvh` form, carrying a `#fragment` across.
  Returns `None` for anything else, including peer mode (no `src`).
- `did_web::to_scid_did_document`, with `DIDWebVHState::to_scid_did` and
  `LogEntryState::to_scid_did`: expresses a did:webvh DID document as the
  document of its `did:scid:vh:1:<SCID>` DID, the way `to_web_did` does for
  did:web. `id` becomes the bare did:scid DID (`?src=` is a locator, not part of
  it), and every reference to the did:webvh DID itself (verification method ids
  and controllers, relationship entries, service ids, `controller`) moves
  under it. `alsoKnownAs` gains the `did:scid:vh:1:<SCID>?src=…` DID URL of
  the log's location and the did:webvh DID. A did:scid resolver returns this,
  so the `id` is the DID that was resolved and its keys are found under it.

## 1st October 2026

### Release 0.8.0 — affinidi-data-integrity 0.8

Promoted to a minor release because `affinidi-data-integrity`, whose types are
part of this crate's public API, moves from 0.7 to 0.8.

#### Breaking

- Requires `affinidi-data-integrity` 0.8. Its types appear throughout this
  crate's API: the `Signer` re-exported from `prelude`, the `&dyn Signer`
  taken by `create_log_entry`, `update_document`, `rotate_keys` and
  `deactivate`, the `DataIntegrityProof`s in `LogEntry1_0`, `LogEntry1_0Pre`
  and `WitnessProof`, and the `CryptoSuite`s in `WitnessVerifyOptions`. Callers
  must use `affinidi-data-integrity` 0.8 (and so `affinidi-bbs` 0.4) too. A
  signer or proof built against 0.7 is a different type. No behaviour change.

  `affinidi-data-integrity` 0.7.14 already moved to `affinidi-bbs` 0.4, but as
  a patch release; 0.8.0 re-releases it under the version that change needed.

#### Maintenance

- Test assertions use `assert_ne!(x, "")` instead of `assert!(!x.is_empty())`,
  for the `clippy::assert_is_empty` lint new in Rust 1.99, which failed CI's
  `-D warnings` clippy job on `stable`.

## 11th September 2026

### Release 0.7.0 — resolution host policy and injectable HTTP client

Promoted to a minor release because the default resolution behaviour changes
for non-public hosts and `ResolveOptions` gains public fields.

#### Breaking

- `DIDWebVHState::resolve()` now contacts **public hosts only** by default
  (`HostPolicy::PublicOnly`). A DID whose host is `localhost`, `*.localhost`,
  `*.local`, `*.internal`, `home.arpa` / `*.home.arpa` or a single-label name
  fails with the new `DIDWebVHError::BlockedHost` before any request is made.
  On native targets the default HTTP client also refuses a name when *any* of
  its resolved addresses is non-public, and connects only to the addresses it
  checked. Non-public means loopback, unspecified, RFC 1918, carrier-grade NAT
  (100.64.0.0/10), link-local (including cloud metadata addresses),
  unique-local (fc00::/7), site-local, multicast, reserved, benchmarking and
  documentation space, IPv6 outside 2000::/3, and IPv4-mapped,
  IPv4-compatible, NAT64 and 6to4 addresses embedding any of those.
  Previously `did:webvh:{SCID}:localhost%3A<port>` was fetched over `http://`
  and any other name was fetched from whatever address it resolved to.
- The default native client no longer uses system proxy settings
  (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`). A proxy resolves the target name
  itself, outside the resolver's checks.
- `ResolveOptions` has two new public fields, `host_policy` and `http_client`.
  Struct literals that list every field must add `..ResolveOptions::default()`.

#### Added

- `host_policy::HostPolicy` with `PublicOnly` (default) and `AllowPrivate`.
  Also exported from `prelude` and re-exported from `resolve`.
- `ResolveOptions::host_policy` and `ResolveOptions::http_client`, with
  `with_host_policy()` and `with_http_client()` builders. A caller-supplied
  client is used for every fetch. The host policy's name checks still apply to
  it, but DNS answers, redirects and proxies are then the caller's
  responsibility.
- `host_policy::guarded_dns_resolver()` and
  `host_policy::guarded_dns_resolver_with(inner)` (native targets, `network`
  feature): the `reqwest::dns::Resolve` the default client uses, for
  installing on a caller-built client. Also re-exported from `resolve`.
- `WebVHURL::get_fetch_url(file_name, policy)`: the policy-checked URL used for
  fetching. The host is canonicalised (percent-decoding, IDNA, case, trailing
  dot) before it is checked.
- `DIDWebVHError::BlockedHost`. The message does not include resolved
  addresses.
- `examples/resolve.rs` takes `--allow-private-hosts`.

#### Changed

- Every resolution fetch (`did.jsonl` and `did-witness.json`, on the eager and
  deferred paths) is built with `get_fetch_url()`. Under
  `HostPolicy::AllowPrivate`, `http://` is used only for `localhost` and
  `*.localhost`; every other host uses `https://`.
- `WebVHURL::get_http_url()`, `get_http_whois_url()` and `get_http_files_url()`
  are unchanged: they render URLs for display and for the implicit `#files` /
  `#whois` service endpoints, and do not apply a host policy. They still render
  `localhost` as `http://`. That is a local-testing special case only, now
  documented as such; resolution never fetches a `localhost` DID without
  `HostPolicy::AllowPrivate`.
- With `http_client` set, `ResolveOptions::timeout` (when `Some`) is applied to
  each request.
- The `ssi` feature's `DIDWebVH` resolver uses `ResolveOptions::default()` and
  is therefore public-only.
- wasm32: the name checks apply. reqwest's wasm client has no redirect setting
  and the browser does not expose DNS, so redirect and resolved-address checks
  are not available there.
- `tokio`'s `net` feature is declared explicitly on non-wasm targets (the DNS
  guard uses `tokio::net::lookup_host`).

#### Migration

- Local development and tests against `localhost`:
  `ResolveOptions::default().with_host_policy(HostPolicy::AllowPrivate)`.
- Deployments whose did:webvh hosts are trusted and live on a private network:
  `HostPolicy::AllowPrivate`.
- Environments that must use an HTTP proxy: pass `http_client` built with the
  proxy. Resolved-address checks are then the proxy's job; name checks still
  apply.
- A custom client that should keep the default protection:
  `reqwest::Client::builder().dns_resolver(guarded_dns_resolver()).redirect(reqwest::redirect::Policy::none()).no_proxy()`.

#### Testing

- Classifier vectors for IP literals, WHATWG URL canonicalisation (alternate
  IPv4 spellings, mapped IPv6), special-use names, DID-to-fetch-URL mapping
  (including `did:webvh:…:example.com:localhost` staying on `https://`), and
  DNS answers through a stub resolver (single private, mixed public/private,
  mapped, NAT64, empty).
- Resolution tests: by default a `localhost` DID (and its case, trailing-dot,
  percent-encoded and subdomain variants) is refused with zero connections to a
  local listener on both download paths; `AllowPrivate` resolves it over
  `http://`; a 302 is not followed and its target receives no request; a mixed
  public/private DNS answer is refused with zero connections; the default
  client installs the DNS guard only under `PublicOnly`; a caller-supplied
  client without the guard connects where its resolver points.
- Existing mock-server resolution tests opt in to `HostPolicy::AllowPrivate`.

## 29th August 2026

### Release 0.6.1 — activating pre-rotation mid-chain

#### Fixed

- `Parameters::validate()` no longer rejects the log entry that *activates* key
  pre-rotation when that entry also sets `updateKeys`. The
  "every `updateKeys` multikey must hash into the previous entry's
  `nextKeyHashes`" rule was gated on the entry's own `pre_rotation_active` —
  which the entry's new `nextKeyHashes` had just flipped on — instead of the
  previous entry's. Since a not-yet-pre-rotating predecessor commits no hashes,
  the activating entry was unsatisfiable and failed with
  `ValidationError: nextKeyHashes must be defined when pre-rotation is active`.
  In practice that blocked the common operator flow of turning pre-rotation on
  as part of an ordinary document edit, which rotates `updateKeys` in the same
  entry.

  didwebvh 1.0 defines the trigger as the *previous* entry's commitment —
  verification algorithm step 7: "If Key Pre-Rotation is active (the previously
  active `nextKeyHashes` is non-empty)"; update algorithm step 7 checks "the
  array of `nextKeyHashes` parameter from the previous DID log entry" — and
  §Key Pre-Rotation lets a controller activate pre-rotation "in any DID log
  entry". The commitment binds the *next* entry, so the activating entry itself
  follows plain-rotation rules. `LogEntry::verify_log_entry()` and
  `check_signing_key()` already keyed on the previous entry; only
  `Parameters::validate()` diverged, so a chain that had somehow been written
  with such an entry would resolve while this crate could not produce one.

  The steady-state rule is unchanged: once the previous entry has committed
  `nextKeyHashes`, an entry must restate `updateKeys` explicitly and every key
  in it must hash into that commitment. So is the deactivation rule — an entry
  setting `nextKeyHashes: []` while a commitment is in force must still satisfy
  it.

## 19th July 2026

### Release 0.6.0 — affinidi-did-common 0.4, pre-release audit fixes

Originally scoped as 0.5.8 (the `affinidi-did-common` bump alone). Promoted to
0.6.0 because the audit fixes below include `#[non_exhaustive]` on already
published public enums, which is a breaking change for downstream code that
`match`es them exhaustively — shipping that in a patch release would violate
semver.

#### Breaking

- `DIDWebVHError`, `URLType` and `LogEntryValidationStatus` are now
  `#[non_exhaustive]`. Downstream `match` expressions over these types must add
  a wildcard `_ =>` arm. `DIDWebVHError` is the crate's primary public error
  type and gains variants as the spec evolves; making it non-exhaustive now
  means those additions no longer require a major bump every time. The struct
  variants `NetworkError` and `ResponseTooLarge` can likewise gain fields.

#### Fixed

- `update_did()` no longer silently discards `portable` on the migration path.
  `do_migrate` carried its own copy-pasted parameter-overlay block that omitted
  the `portable` arm, so `.migrate_to(..).disable_portability()` built and ran
  successfully while dropping the portability change. Both paths now share a
  single `apply_param_overrides` helper, so the two cannot drift again.
- The successor-version check in `LogEntry::verify_log_entry()` no longer
  overflows on a `versionId` of `u32::MAX`. The value is parsed from the
  untrusted log and `verify_log_entry` is public, so the previous bare `id + 1`
  was reachable with attacker-controlled input: a panic in debug builds, and a
  silent wrap to `0` in release builds that would have let a chain restart its
  numbering. Now returns a `ValidationError`.
- The interactive CLI update flow no longer panics when no authorization keys
  are active. `active_update_keys[0]` was indexed unconditionally in two places;
  a deactivated DID (empty `update_keys`) or deselecting every key in the
  key-selection prompt produced an index-out-of-bounds panic instead of an
  error. Both sites now return a `DIDError` explaining the condition.

#### Changed

- `WebVHURL` now derives `Debug`, `PartialEq` and `Eq`; `URLType` additionally
  derives `Eq`. `WebVHURL` previously derived only `Clone`, so consumers could
  not derive `Debug` on any type containing one, compare two, or call
  `.expect_err()` on a `Result` returning one.
- Direct dependencies refreshed: `async-trait` 0.1.91, `serde` 1.0.229,
  `thiserror` 2.0.19, `tokio` 1.53.0, plus `anyhow`/`clap` on the dev side.
- The CI security-audit job no longer passes four stale `--ignore` flags
  (`RUSTSEC-2026-0098/0099/0104`, `RUSTSEC-2025-0134`). Those advisories were
  rooted in the reqwest 0.11 dep chain, which disappeared when this crate moved
  to reqwest 0.13; a current audit does not report them. Stale ignores silently
  mask an advisory if the dependency ever returns.

#### Documentation

- Corrected two README examples that did not compile: `create_did()` was shown
  without `.await`, and `CreateDIDResult` was shown accessing `did` /
  `log_entry` / `witness_proofs` as fields when they are `pub(crate)` and
  reached via accessor methods. A third example built `update_keys` from a bare
  `String` rather than a `Multibase`.
- Fixed the MSRV badge (1.94.0 → 1.95.0, the real `rust-version`), a dead
  `LICENSE-APACHE` link, stale version numbers in four install snippets, two
  rustdoc intra-doc links that render broken in plain Markdown, and an
  incomplete prelude listing.
- Doc examples previously marked ```` ```ignore ```` are now ```` ```no_run ````
  where they can be, so they are type-checked on every `cargo test --doc`
  instead of being skipped. The two broken README examples above existed
  precisely because nothing compiled them.

#### Testing

- `tests/revoked.rs` no longer writes to fixed paths under the git-tracked
  `tests/test_vectors/`. `LogEntry::save_to_file` **appends**, and the files
  were only removed after the assertion, so any failed or interrupted run left
  a file that the next run appended to — producing a corrupt chain and a
  spurious failure. Each test now gets its own `TempDir`, removed on drop
  including on panic.
- Added regression coverage for the `portable`-on-migrate fix (verified to fail
  without it), for the other overlay fields on the migrate path, and for the
  `u32::MAX` successor-version boundary.
- The `witness-update` interop vector is no longer `#[ignore]`d. It is now an
  active test asserting that this resolver **rejects** it — see below. The
  interop suite runs 13 of 13 scenarios with nothing ignored.

#### Conformance note — `witness-update` test vector

The didwebvh-test-suite `witness-update` vector expects a log entry that lowers
its *own* witness configuration (from `{threshold: 2, witnesses: [A, B]}` to
`{threshold: 1, witnesses: [A]}`, supplying one proof) to resolve successfully.
This resolver rejects it, and that is deliberate.

didwebvh 1.0 requires proofs "from a threshold of the **then active**
witnesses", and states that "changing the witnesses for a DID take effect only
*after* the entry in which they are defined has been published". The
then-active configuration for that entry is the previous entry's — threshold 2
— and only one proof is present.

Evaluating the entry against the new configuration it declares would make
witnessing bypassable: an attacker holding a compromised update key could
publish `{threshold: 1, witnesses: [attacker]}`, sign the one required proof
themselves, and have it accepted. Bounding exactly that compromise is the
purpose of the witness mechanism, so the stricter reading is the correct one.

The divergence should be raised against didwebvh-test-suite. The test that
pins this behaviour is `witness_update_rejects_self_lowered_threshold` in
`tests/test_suite_interop.rs`; if it ever starts failing because the entry
resolves, that is a security regression rather than fixture drift.

Note also that this test's previous `#[ignore]` reason misdiagnosed the cause
as "witness proof signature on entry 2 fails verification" and pointed at a
`tasks/todo.md` that does not exist in the repository. The signature verifies
correctly; it is the threshold that is not met.

#### Dependencies

Bumps the `affinidi-did-common` requirement from `"0.3"` to `"0.4"`. No code
changes were required: `Document` gained a typed `also_known_as` field, which is
additive, and this crate does not construct `Document` by struct literal nor
re-export it from its public API.

`affinidi-data-integrity` is pinned to `"0.7.7"` in the same change. It is a
transitive consumer of `affinidi-did-common` and, left at `"0.7"`, resolves to
the published `0.7.6` which still requires `"0.3"` — putting a second copy of
`affinidi-did-common` in the graph for exactly the same reason.

This release must land on crates.io **before** `affinidi-did-common 0.4.0`
propagates to consumers. Per affinidi-tdk-rs ADR 0003 §3, a minor bump of
`affinidi-did-common` invalidates the `[patch.crates-io]` redirect held by any
external consumer still requiring `"0.3"`; leaving this crate on `"0.3"` would
put two copies of `affinidi-did-common` in the dependency graph and break
downstream builds with duplicate-type errors.

## 10th July 2026

### Release 0.5.7 — reject IP-literal hosts at parse time

Fixes the `negative-pct-encoded-ip-host` vector in the
[didwebvh-test-suite](https://github.com/decentralized-identity/didwebvh-test-suite)
(closes #47). Not a resolver vulnerability — a percent-encoded IP host was
already blocked before any HTTP request — but the spec requires the DID to be
rejected as `invalidDid` by the parser itself, with no fetch attempted.

#### Fixed

- `WebVHURL::parse_did_url()` now rejects a host segment that resolves to an
  IPv4 or IPv6 literal. The check previously ran `IpAddr::from_str` against the
  raw, still-percent-encoded segment, so `127%2E0%2E0%2E1` was classified as a
  domain name and parsing succeeded; `Url::parse` would then decode it back to
  `127.0.0.1`. The IP-rejection check now goes through `url::Host::parse`, which
  percent-decodes (case-insensitively, per RFC 3986 §2.1) and applies IDNA
  before classifying the host. `get_http_url()` / `get_http_whois_url()` /
  `get_http_files_url()` keep their post-normalisation host check as defense in
  depth.
- The same change closes a related parse-time gap: the alternate IPv4 spellings
  `2130706433`, `0x7f.0.0.1`, `127.1` and `0177.0.0.1` were also accepted as
  "domain names" (and, like the above, caught only later at URL-build time).
- A host segment that is empty or that decodes to something which is not a legal
  URL host (e.g. `a%2Fb`, `1.2.3.4.5`) is now rejected at parse time rather than
  being carried into `Url::parse`.

#### Changed

- Refreshed the dependency lockfile to the latest compatible versions (31
  crates). This clears RUSTSEC-2026-0204 (`crossbeam-epoch` 0.9.18 — invalid
  pointer dereference in the `fmt::Pointer` impl for `Atomic`/`Shared`),
  published 6th July 2026 and fixed in 0.9.20.

## 29th June 2026

### Release 0.5.6 — caller-settable `versionTime` on create/update

No public-API breakage — the new field is optional and defaults to the
previous `now()` behavior.

#### Added

- `CreateDIDConfig` / `UpdateDIDConfig` now accept an optional
  `version_time` (builder method `.version_time(...)`). `None` (default)
  stamps the entry with `now()` as before; set it to control the
  log-entry timestamp. This lets a caller creating several entries in
  quick succession (e.g. a back-to-back create-then-update) backdate and
  space them — `versionTime` serialises at second granularity and must be
  strictly increasing and not in the future, so same-second entries would
  otherwise serialise identically and make the DID unresolvable. Honoured
  on the single-entry operations (genesis create, standard update,
  migrate); the multi-entry deactivation path keeps per-entry `now()`.

#### Changed

- Refreshed the dependency lockfile to the latest compatible versions.

## 14th June 2026

### Release 0.5.5 — feature-gated `Arbitrary` derives + structure-aware fuzzing

Closes
[#44](https://github.com/decentralized-identity/didwebvh-rs/issues/44).
No public-API breakage — everything new is additive or behind an
off-by-default feature flag.

#### Added

- **Off-by-default `arbitrary` feature.** Implements
  [`arbitrary::Arbitrary`](https://crates.io/crates/arbitrary) on the public
  log-entry and parameters types so downstream consumers can do
  structure-aware, coverage-guided fuzzing of the chain verifier. The leaf
  types (`Version`, `Multibase`, `Witness`, `Witnesses`, `Parameters`,
  `Parameters1_0`, `Parameters1_0Pre`) derive it; the `LogEntry` types get
  hand-written impls because their `chrono::DateTime` / `serde_json::Value` /
  `DataIntegrityProof` fields are foreign types the orphan rule won't let us
  derive through. `state` is generated as a bounded JSON value and proofs are
  built from arbitrary parts via `DataIntegrityProof::new`, so the structural
  proof path (shape enforcement, did:key resolution, cryptosuite gating) is
  reachable without valid signatures. No effect on default builds and no new
  always-on dependency.
- **`DIDWebVHState::from_log_entries(Vec<LogEntry>)`.** Assembles an
  unvalidated state from an in-memory list of log entries (each wrapped as
  `NotValidated`), mirroring `load_log_entries_from_file` without touching the
  filesystem. The documented way to drive `validate()` from a `Vec<LogEntry>`
  (e.g. fuzzing); `version_number` is parsed best-effort so deliberately
  broken chains still reach the verifier.
- **`fuzz/` crate with cargo-fuzz targets** (`parameters_validate`,
  `logentry_deserialize`, `chain_validate`, `proof_verify`). It is a
  workspace-detached crate (its own empty `[workspace]` table), so normal
  `cargo build`/`test`/`clippy` never compile it and the nightly-only
  libfuzzer toolchain stays out of the default CI. A new `Fuzz` GitHub
  workflow runs the targets only on `workflow_dispatch` and a weekly cron.
  See README "Fuzzing".

#### Changed

- **Dependency refresh** (`cargo update`). Notably
  `affinidi-data-integrity` 0.7.1 → 0.7.6, which made `DataIntegrityProof`
  `#[non_exhaustive]`; the test/test-utility helpers that built it by struct
  literal now use `DataIntegrityProof::new()`.

## 7th June 2026

### Release 0.5.4 — spec: witness IDs as `did:key` + dependency refresh

Closes
[#42](https://github.com/decentralized-identity/didwebvh-rs/issues/42).
No public-API breakage. Pre-existing logs produced by spec-compliant
implementations continue to resolve unchanged.

#### Fixed

- **Witness `id` is now serialized as a `did:key` identifier.** The
  didwebvh 1.0 spec § "Witnesses" requires each entry in the `witnesses`
  array to carry a `did:key` `id` (`did:key:z6Mk…`), but a `Witness`
  built from a bare multibase key (`z6Mk…`) serialized the raw key,
  producing non-spec, non-interoperable DID logs (the
  `witness-threshold` / `witness-update` test-suite vectors showed
  `"id":"z6Mk…"` instead of `"id":"did:key:z6Mk…"`). `Witness` now
  canonicalizes its `id` to `did:key` form on both serialization and
  deserialization, so output is spec-compliant regardless of how the
  value was constructed. Canonicalization is a no-op for an
  already-`did:key` id, so logs from spec-compliant implementations
  round-trip byte-for-byte and their `entryHash` continues to verify.
  Duplicate detection in `Witnesses::validate()` now compares on the
  canonical form, and a new `Witness::new()` constructor applies the
  same normalization.

#### Changed

- **`affinidi-data-integrity` 0.6 → 0.7.** Picked up via the
  manifest bump; all other dependencies refreshed to their latest
  semver-compatible versions (`cargo update`), pruning stale duplicate
  trees (old `reqwest`, `hyper` 0.14, `rustls` 0.21, `bitflags` 1.x).

## 24th May 2026

### Release 0.5.3 — security: 15 patches from cross-implementation audit

Closes the issues raised in
[#39](https://github.com/decentralized-identity/didwebvh-rs/issues/39),
a cross-implementation review of the four open-source `did:webvh`
resolvers. Patch series tightens authorization, DID-URL parsing, and
witness-proof validation. No public-API breakage; consumers on `0.5.x`
should upgrade. Pre-existing logs continue to resolve; the changes
reject malformed or malicious inputs that previously slipped through.

MSRV: 1.94.0 → 1.95.0 (required by transitive lockfile bumps stable
since 2026-04-14).

#### Security

- **Reject mismatched `did:key` body/fragment in log-entry proof
  authorization.** `check_signing_key_authorized()` compared only the
  fragment of the proof's `verificationMethod` against
  `updateKeys`, but signature verification decoded the public key from
  the DID *body*. An attacker could set
  `verificationMethod = "did:key:<attacker-mb>#<authorized-mb>"` — the
  fragment matched an authorized key so authorization passed, while the
  signature was verified against the attacker's own key. This allowed
  anyone to forge arbitrary DID log entries for any `did:webvh` DID.
  The `verificationMethod` is now required to be exactly
  `did:key:{mb}#{mb}` where `{mb}` is an authorized multibase.
- **Disable HTTP redirects in DID resolution.** `reqwest` followed up
  to 10 redirects by default. A malicious host serving a `did:webvh`
  DID could 302-redirect the `did.jsonl` / `did-witness.json` fetch to
  an internal address (cloud metadata, localhost, RFC 1918), turning
  the resolver into an SSRF proxy and bypassing the existing
  IP-address rejection in `WebVHURL::parse_did_url()`. The native
  client now sets `redirect(Policy::none())`; the WASM path is
  unchanged (governed by the browser's fetch/CORS model).
- **Reject duplicate witness IDs.** `Witnesses::validate()` checked
  the count met the threshold but not for duplicates.
  `WitnessProofCollection::validate_log_entry()` increments
  `valid_proofs` once per listed witness, so a controller declaring
  `threshold: 3, witnesses: [W1, W1, W1]` could satisfy the threshold
  with a single proof from `W1`. Duplicate witness IDs are now
  rejected.
- **Reject path-traversal segments when converting DID → HTTP URL.**
  `WebVHURL::parse_did_url()` joined the colon-separated path
  components of a `did:webvh` identifier into the HTTP path with no
  validation. A DID such as `did:webvh:<scid>:example.com:..:..:other`
  resolved to `https://example.com/../../other/did.jsonl`. `.`, `..`,
  empty segments, and segments containing `/` are now rejected.
- **Percent-decode path segments before the traversal check.** The
  raw check could be defeated by encoding: `…:%2E%2E:x` passed the
  literal `..` test, became `…/%2E%2E/x/…`, and `Url::parse` collapsed
  it. Segments are now percent-decoded before the check. `\` is also
  rejected.
- **Match lowercase `%3a` when splitting host:port in DID URL
  parsing.** Percent-encoding is case-insensitive (RFC 3986 §2.1) but
  the parser only split on literal `%3A`. A DID using
  `did:webvh:<scid>:127.0.0.1%3a8080` left
  `domain = "127.0.0.1%3a8080"`, which did not parse as an `IpAddr`
  and slipped past `reject_ip_address()`. Both encodings are now
  recognised.
- **Re-check host after `Url::parse` to block percent-encoded IP
  bypass.** `reject_ip_address()` ran on the raw DID domain segment
  before percent-decoding, so `did:webvh:SCID:127%2E0%2E0%2E1` did not
  parse as `IpAddr` and passed — `Url::parse` then decoded the host to
  `127.0.0.1` and the resolver fetched from localhost. Same for
  `169.254.169.254` (cloud metadata). All three `get_http_*_url()`
  functions now re-check `url.host()` after parsing and reject
  `Host::Ipv4` / `Host::Ipv6`. The early `reject_ip_address()` remains
  as a cheap pre-check.
- **Don't re-include stripped fragment when DID URL has no query.**
  The query-split fallback used the wrong variable, gluing an
  already-stripped fragment back onto the prefix before scid/domain
  splitting. For `did:webvh:<scid>:127.0.0.1#x` this yielded
  `domain = "127.0.0.1#x"`, again bypassing
  `reject_ip_address()`.
- **Verify "later version" witness proofs before counting toward
  threshold.** A witness proof for published version `N > current` was
  counted toward the current entry's threshold without signature
  verification, on the assumption it would be verified when entry `N`
  itself was processed. But if the witness was rotated out before
  entry `N`, the proof was never verified anywhere — letting a
  compromised controller forge "later" proofs for rotated-out
  witnesses and satisfy the threshold for every earlier entry. The
  signature is now verified against its own versionId in this branch
  before incrementing `valid_proofs`.
- **Bind witness proofs to this log's versionIds.** A witness signs
  `{"versionId": X}`. Nothing in that payload names the DID, so a
  genuine signature `W` made for another DID's entry was
  cryptographically valid here too. Since the witness-proofs file is
  fetched from the (potentially compromised) DID host, an attacker
  could replay `W`'s proof from another DID into this one. After
  `generate_proof_state`, proofs whose versionId is not present in
  this log are now dropped.
- **Enforce `eddsa-jcs-2022` cryptosuite on controller proofs.**
  `verify_log_entry` checked `proofPurpose` but not `cryptosuite`,
  while witness proofs already enforced `eddsa-jcs-2022` via
  `enforce_witness_proof_shape()`. The didwebvh 1.0 spec mandates
  `eddsa-jcs-2022` for log-entry proofs too — without this check, the
  proof's suite chose the canonicalization pipeline while public-key
  bytes were decoded from `did:key` independently, an
  algorithm-substitution surface that grows as the upstream library
  adds suites. The widened check still admits `MlDsa44Jcs2024` and
  `SlhDsa128Jcs2024` when the `experimental-pqc` feature is enabled.
- **Bind the DID document's SCID to the verified `parameters.scid`.**
  `verify_scid()` proved that `parameters.scid` is the genesis
  self-hash, but nothing checked that the SCID embedded in
  `state["id"]` — the DID the resolver matches the request against —
  is that same value. An attacker could publish a genesis with
  `state.id = "did:webvh:<anything>:host"` while
  `parameters.scid = <real genesis hash>` and a user resolving
  `did:webvh:<anything>:host` got a "validated" log with no
  cryptographic binding between the resolved DID and the genesis. The
  third colon-segment of `state["id"]` is now required to equal
  `parameters.scid`.
- **Enforce SCID immutability across every entry, not just genesis.**
  `verify_portability()` let a portable DID change `state["id"]` to
  anything as long as the previous DID appeared in `alsoKnownAs` —
  including a new id with a different SCID segment, reopening the
  self-certifying bypass on every non-genesis entry. The SCID segment
  of `state["id"]` is now required to equal `parameters.scid` on every
  entry. The spec is explicit that portability moves the host/path;
  the SCID is the cryptographic anchor and never changes.
- **Require `updateKeys` when previous entry committed
  `nextKeyHashes`.** When entry `N` set `nextKeyHashes` (pre-rotation
  active), entry `N+1` could omit `updateKeys` entirely — the `None` /
  empty arms inherited `previous.active_update_keys` unchanged and the
  proof was then authorized against those inherited *old* keys. An
  attacker who compromised an old update key after the controller
  pre-committed its replacement could forge entry `N+1` by leaving
  `updateKeys` out, a complete bypass of the pre-rotation guarantee.
  Absent and empty `updateKeys` are now rejected when the previous
  entry had pre-rotation active.

#### Fixed

- **Don't panic on malformed `id` in
  `convert_webvh_id_to_web_id`.** The `id` passed in is read from the
  DID document's `state["id"]` field, which is attacker-controlled.
  A value with fewer than three `:` segments (e.g. `"foo"`) panicked
  on the `parts[3..]` slice, crashing any resolver that called
  `to_web_did()` on a hostile log. Malformed input now degrades to a
  bare `did:web` instead of a DoS.
- **Distinguish older-version proofs from current-version proofs in
  the witness verifier.** When the stored proof for a witness had
  `oldest_id < version_number`, the code fell through to the
  "current version" branch and tried to verify against the *current*
  entry's versionId — which the proof was not signed over. The
  verifier failed with "signature invalid", masking the actual
  semantic: this proof simply does not cover this entry. The
  threshold check at the end now correctly surfaces
  `"threshold (N) was not met. Only (M) proofs were validated"`
  instead of a misleading signature error. Surfaces a real
  cross-implementation interop issue: Python, Java, and Java-EECC
  witness files keep stale per-version proofs (they do not cull) so
  the threshold cannot be met by older-version proofs alone. Rust's
  culling behaviour (keep only the latest per witness) was already
  correct.

#### Changed

- **MSRV bumped 1.94.0 → 1.95.0.** Required by transitive
  dependencies pulled in by `cargo update` (stable since 2026-04-14).
  CI MSRV job's toolchain matrix updated accordingly. No source
  changes required.
- **`serde_with` constraint widened `3.18` → `3.20`** to reflect the
  actual minimum.
- **`Cargo.lock` refreshed.** `affinidi-crypto 0.1.5 → 0.1.6` (fixes
  upstream `ml-dsa` API drift on `KeyGen`), `tokio 1.52.1 → 1.52.3`,
  `reqwest 0.13.2 → 0.13.3`, `serde_json 1.0.149 → 1.0.150`,
  `serde_with 3.18.0 → 3.20.0`, plus transitive bumps (`tower-http`,
  `wasm-bindgen` family, `web-sys`, `winnow`, `zerofrom`). No
  major-version churn; no `Cargo.toml` constraints widened.

#### CI

- **`cargo audit`: ignore RUSTSEC-2026-0104** (rustls-webpki CRL
  panic). Same crate version (`0.101.7`) and same transitive chain
  (`reqwest 0.11` via the optional `ssi` feature) as already-ignored
  RUSTSEC-2026-0098 and RUSTSEC-2026-0099. The `ssi` feature is
  optional and not enabled in `default`, so the default build has
  zero advisories. Inline comments now separate vulnerabilities from
  unmaintained-package warnings to make triage easier.

## 30th April 2026

### Release 0.5.2 — DID Core service ID compliance

Fixes a resolution-time interop break with typed DID-Document parsers
(notably `affinidi-did-common::DIDDocument`, whose `service[].id` field
is `url::Url`). Resolution now produces documents that satisfy DID Core
1.0 §5.4.

#### Fixed

- **Implicit `#files` and `#whois` services now use absolute-URI IDs.**
  Previously the resolver emitted relative-fragment IDs (`"#files"`,
  `"#whois"`) to match the didwebvh-test-suite reference output and the
  didwebvh-ts implementation. DID Core 1.0 §5.4 requires service `id`
  to be a URI per RFC 3986 — which mandates a scheme — so a
  fragment-only relative reference is a URI-reference, not a URI, and
  is rejected by spec-compliant typed parsers with
  `"relative URL without a base: '#files'"`. `get_did_document()` and
  `to_web_did()` now emit `"<did>#files"` / `"<did>#whois"`. The
  duplicate-detection logic still recognises both forms, so existing
  user-supplied services keep working unchanged.

#### Examples

- **`generate_history` example.** Adds a "Run Summary" block reporting
  total keys generated (split into update vs witness), witness/watcher
  swap counts, witness proofs created, and witness proofs after
  optimisation. Fixes a panic on `--witnesses 0` and a stale
  `did-witness.json` load on the no-witness path. Wires up
  `WitnessVerifyOptions::with_extra_allowed_suite` so
  `--key-type ml-dsa-44` validates end-to-end without manual config.

## 22nd April 2026

### Release 0.5.1 — spec-compliance patch

Closes gaps flagged in
[didwebvh-test-suite PR #4](https://github.com/decentralized-identity/didwebvh-test-suite/pull/4).
Additive public surface change only: `MetaData` gains a `version_number`
field. Consumers that construct `MetaData` with `..Default::default()` or
that only read fields are unaffected. Positional struct-literal
construction would need the new field added — but `MetaData` is primarily
produced by the resolver and consumed by callers, so this is expected to
be transparent in practice.

#### Fixed

- **Deactivation accepts non-empty `updateKeys`.** Per didwebvh 1.0
  §Deactivate, `updateKeys` SHOULD be set to `[]` on the deactivation
  entry — it is not a MUST. The resolver previously rejected deactivation
  entries whose `updateKeys` was non-empty with
  `"DID Parameters say deactivated, yet updateKeys are not null!"`; it now
  accepts any shape. Logs produced by the TypeScript reference resolver
  that carry forward `updateKeys` on the deactivation entry now resolve.

#### Added

- **`MetaData::version_number: u32`.** The resolved DID document metadata
  now exposes the integer version number (e.g. `2` for versionId
  `"2-Qm..."`) alongside the existing `version_id` string, matching the
  shape emitted by `didwebvh-ts`. Consumers no longer need to parse the
  `versionId` prefix themselves.
- **Committed interop fixtures from didwebvh-test-suite PR #4** under
  `tests/test_vectors/test_suite/` with a matching walker in
  `tests/test_suite_interop.rs`. Twelve happy-path scenarios resolve; one
  (`witness-update`) is `#[ignore]`'d pending a follow-up investigation
  into TS-vs-Rust witness proof canonicalization after mid-chain witness
  configuration changes.

#### Changed

- **`affinidi-data-integrity` bumped to `0.6`.** No API impact on didwebvh-rs
  consumers — the upstream change is transparent through our wrappers.
- `tokio` loosened from `= "1.50"` to `"1"` to match the workspace-wide
  policy of tracking the minor line rather than pinning a patch.
- Transitive dependencies refreshed via `cargo update`:
  `affinidi-crypto 0.1.4 → 0.1.5`, `openssl 0.10.77 → 0.10.78`,
  `openssl-sys 0.9.113 → 0.9.114`, `rustls-webpki 0.103.12 → 0.103.13`,
  `sha3 0.10.8 → 0.10.9`, `typenum 1.19.0 → 1.20.0`, `winnow 1.0.1 → 1.0.2`.

## 18th April 2026

### Release 0.5.0 — breaking

#### Fixed

- **Fixed issue #35** — resolution rejected spec-compliant logs that used
  plain key rotation (no pre-rotation). The read path now authorises
  non-pre-committed log entries against the **previous** entry's
  `updateKeys`, matching `didwebvh 1.0` §"Authorized Keys" and the writer's
  pre-existing logic. Logs produced by other spec-compliant resolvers
  (e.g. the TypeScript reference resolver) that use plain rotation now
  resolve correctly.

#### Breaking

- **`DIDWebVHState::validate` returns `ValidationReport`**. Previously the
  function silently truncated the log and returned `Ok(())` on partial
  validation — the failure mode that surfaced #35. The new
  `#[must_use]` `ValidationReport` carries `ok_until: String` and
  `truncated: Option<TruncationReason>`; `ValidationReport::assert_complete()`
  is the one-call path for strict resolution.
- **Third-party types removed from top-level re-exports.**
  `didwebvh_rs::{Signer, KeyType, async_trait}` and
  `didwebvh_rs::affinidi_secrets_resolver::*` are gone; use
  `didwebvh_rs::prelude::*` or depend on the source crates directly. Avoids
  silent version skew via the crate-root convenience re-export.
- **Dropped `affinidi-tdk` as a runtime dep.** The `cli` feature no longer
  pulls in tdk (and its messaging-SDK / meeting-place transitive graph).
  Replaced the single callsite with `didwebvh_rs::did_key::generate_did_key`,
  a ~30-line wrapper over `affinidi-did-common` + `affinidi-secrets-resolver`.
- **Witness proofs now spec-strict by default.** `LogEntry::validate_witness_proof`
  and `WitnessProofCollection::validate_log_entry` take `&WitnessVerifyOptions`.
  The default options reject witness proofs that don't use `eddsa-jcs-2022`
  with `proofPurpose: assertionMethod`, matching `didwebvh 1.0` §"The
  Witness Proofs File". Use `WitnessVerifyOptions::with_extra_allowed_suite`
  for additive runtime opt-in; `DIDWebVHState::validate_with(options)` is the
  companion to `validate()` for callers that need this.
- **Deprecated `affinidi-data-integrity` APIs migrated off.** `sign_jcs_data`,
  `sign_rdfc_data*`, and `verify_data_with_public_key` replaced with the
  unified `DataIntegrityProof::sign(&doc, signer, SignOptions)` and
  `proof.verify_with_public_key(&doc, pk, VerifyOptions)` in 0.5.4.
- **MSRV bumped to 1.94.0** (required by upstream `affinidi-*` 0.5.x / 0.6.x).

#### Added

- **`didwebvh_rs::did_key::generate_did_key`** — creates a fresh
  `did:key` with a `Secret` (id set to `did:key:{mb}#{mb}`).
- **`didwebvh_rs::witness::WitnessVerifyOptions`** (`#[non_exhaustive]`)
  with `extra_allowed_suites: Vec<CryptoSuite>` for runtime cryptosuite
  opt-in.
- **`ValidationReport` + `TruncationReason`** re-exported at the crate root.
- **Regression test** for issue #35 (`tests/plain_rotation_issue_35.rs`),
  with a Node-based fixture generator committed under
  `tests/fixtures/plain-rotation/`.
- **[lints.rust] + [lints.clippy]** section in Cargo.toml with pedantic
  group enabled and a curated allowlist.
- **`experimental-pqc` Cargo feature** — forwards to
  `affinidi-data-integrity/post-quantum` +
  `affinidi-secrets-resolver/post-quantum` to unlock ML-DSA-{44,65,87}
  and SLH-DSA-SHA2-128s cryptosuites. Off-spec for didwebvh 1.0; use for
  interop testing with other PQC-aware implementations. The runtime
  `WitnessVerifyOptions::extra_allowed_suites` escape hatch stays
  available independently of the compile-time feature.

#### Chores

- **Bumped `ssi` requirement from 0.15 to 0.16** (optional feature). The
  old pin carried a transitive `libipld 0.14 → core2 ^0.4` chain whose
  sole `core2 0.4.0` version is yanked from crates.io, breaking
  `cargo update`. 0.16 dropped that chain.

#### Refactored

- `PublicKey::get_public_key_bytes` now delegates to
  `affinidi_data_integrity::did_vm::resolve_did_key`, which supports every
  multicodec registered upstream (Ed25519, secp256k1, P-256/384/521 today;
  ML-DSA / SLH-DSA when the upstream feature is enabled).

#### Known issues

- **`didwebvh-ts` interop test ignored** — the reference TypeScript
  resolver uses the literal `"{SCID}"` placeholder (not the previous
  entry's versionId) when computing entryHashes for non-genesis entries,
  contrary to the `didwebvh 1.0` spec §"Entry Hash Generation and
  Verification". The committed cross-impl fixture is behind
  `#[ignore]` pending upstream resolution.
- **`ssi` optional feature pulls known-advisory transitive crates.** The
  default build (no `ssi` feature) is advisory-clean. Enabling `ssi`
  pulls in a long transitive tree including the `did-*` adapters, which
  indirectly depend on `rsa 0.6.1` (RUSTSEC-2023-0071, Marvin Attack),
  `rustls-webpki 0.101.7` (RUSTSEC-2026-0098 + RUSTSEC-2026-0099, name
  constraint bugs), and four unmaintained crates (`derivative`,
  `proc-macro-error`, `rustls-pemfile`, `serde_cbor`). CI's `cargo audit`
  step explicitly ignores these with a reason comment; resolve by
  upgrading `ssi` when upstream drops the affected dep chains.

#### Migration notes

```rust
// Before (0.4.x)
use didwebvh_rs::{Signer, KeyType};
use didwebvh_rs::affinidi_secrets_resolver::secrets::Secret;
state.validate()?;

// After (0.5.0)
use didwebvh_rs::prelude::*;   // gets Signer, KeyType, Secret, ValidationReport, ...
state.validate()?.assert_complete()?;   // strict mode (recommended for resolvers)
// or
let report = state.validate()?;
if let Some(reason) = report.truncated { /* handle partial validation */ }
```

## 15th April 2026

### Release 0.4.2

#### Removed

- **Removed `multihash` dependency** — The `multihash` crate (and its transitive
  `core2` dependency) has been replaced with an inline SHA-256 multihash encoder.
  The `core2` crate has been yanked from crates.io, making `multihash 0.19`
  uninstallable for new users. The library only used multihash for a simple
  2-byte prefix encoding, so this is now handled directly without any external
  dependency. No public API changes.

#### Security

- **Updated `aws-lc-sys` to 0.39.1** — Fixes RUSTSEC-2026-0044 (X.509 Name
  Constraints Bypass via Wildcard/Unicode CN).
- **Updated `rustls-webpki` to 0.103.12** — Fixes RUSTSEC-2026-0049 (CRLs not
  considered authoritative by Distribution Point due to faulty matching logic).

#### Maintenance

- **Committed `Cargo.lock`** — Pinning resolved dependency versions to prevent
  CI and fresh builds from failing due to the yanked `core2` crate (transitive
  dependency of the `ssi` crate via `ssi-ucan → libipld → multihash 0.16`).

## 1st April 2026

### Release 0.4.1

#### New

- **`cli` feature flag** — Embeddable interactive CLI flows for 3rd-party
  applications. Adds `dialoguer`, `console`, and `affinidi-tdk` as optional
  dependencies. Not included in WASM builds.
- **`interactive_create_did()`** (`cli_create` module) — Interactive DID creation
  flow with the same guided experience as the built-in wizard. Third-party apps
  can embed this in their own CLIs. Supports:
  - Full interactivity (all values prompted) via `InteractiveCreateConfig::default()`
  - Partial pre-configuration via the builder (skip specific prompts)
  - Full pre-configuration (no prompts) for automated use
  - `{DID}` placeholder rewriting in pre-configured services and VM IDs
  - Returns the created DID, signed log entry, witness proofs, and all secrets
- **`interactive_update_did()`** (`cli_update` module) — Interactive DID update
  flow supporting three operations:
  - **Modify**: Edit DID document and/or parameters (auth keys, witnesses,
    watchers, TTL, portability, pre-rotation)
  - **Migrate**: Move DID to a new domain (rewrites identifiers, adds previous
    DID to `alsoKnownAs`)
  - **Deactivate**: Permanently deactivate the DID (handles pre-rotation teardown)
  - Returns the updated state, new log entry, and updated secrets
- **`UpdateSecrets`** — Secret management type with hash-based and public-key-based
  lookups, used for DID update operations. Compatible with the wizard's
  `ConfigInfo` JSON format for loading secrets from existing files.
- **`update_did()`** (`update` module) — Programmatic DID update API,
  complementing `create_did()`. Supports document changes, key rotation,
  parameter updates (witnesses, watchers, TTL, pre-rotation, portability),
  domain migration (with identifier rewriting), and deactivation (with
  automatic pre-rotation teardown). Handles witness proof signing. Uses the
  same builder pattern as `CreateDIDConfig`.
- **Shared CLI utilities** (`cli_common` module, internal) — Common prompt
  helpers, key generation, witness setup, and next-key-hash generation shared
  between create and update flows.

#### Improvements

- **Inline concept explanations** — All interactive prompts now explain key
  DID concepts in context: what witnesses and watchers do, how pre-rotation
  works, what verification relationships mean (authentication, assertionMethod,
  keyAgreement, etc.), what controllers are for, and what portability implies.
- **Key type guidance** — The verification method key selection now describes
  each algorithm (Ed25519 recommended, X25519 for encryption, P-256/P-384 for
  enterprise, secp256k1 for blockchain).
- **TTL and threshold recommendations** — Default TTL of 3600 seconds suggested,
  witness threshold explained with concrete example (e.g. "threshold=2 with 3
  witnesses means any 2 of 3 must sign").
- **Consistent terminology** — Standardized on "deactivate" (not "revoke"),
  "authorization keys" (not "updateKeys"), and consistent prompt phrasing
  throughout all CLI flows.
- **Format hints** — Input prompts now include format examples (e.g. multibase
  encoding `z6Mk...`, DID format `did:key:z6Mk...`, watcher URLs).
- **Wizard example refactored** — The `wizard` example now uses the library's
  `interactive_create_did()` and `interactive_update_did()` flows instead of its
  own standalone implementation. This reduced the wizard from ~1800 lines across
  9 files to ~280 lines across 3 files (`main.rs`, `did_web.rs`, `resolve.rs`).
  The wizard now requires the `cli` feature (`cargo run --example wizard --features cli`).

#### Maintenance

- Version bump: 0.4.0 → 0.4.1

## 27th March 2026

### Release 0.4.0

#### Breaking Changes

- **`resolve()` / `resolve_owned()` signature change** — The `timeout` and
  `eager_witness_download` parameters have been replaced with a single
  `ResolveOptions` struct. Callers should migrate from
  `resolve(did, None, false)` to `resolve(did, ResolveOptions::default())`.
  Custom timeout or eager witness download can be set via struct fields:
  ```rust
  ResolveOptions {
      timeout: Some(Duration::from_secs(5)),
      eager_witness_download: true,
      ..ResolveOptions::default()
  }
  ```

#### New

- **HTTP response size limits** — `download_file()` now enforces a maximum
  response body size to prevent memory exhaustion from malicious or
  misconfigured servers.
  - `Content-Length` header is checked first for early rejection before any
    body data is read.
  - Body is read in chunks via `response.chunk()` with a running byte counter,
    catching oversized responses even when `Content-Length` is absent or
    inaccurate (e.g. chunked transfer encoding).
  - Default limit: 200 KB (`DEFAULT_MAX_RESPONSE_BYTES`), configurable
    per-request via `ResolveOptions::max_response_bytes`.
- **`ResolveOptions` struct** — Bundles network resolution options (`timeout`,
  `eager_witness_download`, `max_response_bytes`) into a single configuration
  type with sensible defaults via `Default` trait. Re-exported from `prelude`
  behind the `network` feature gate.
- **`ResponseTooLarge` error variant** — New `DIDWebVHError::ResponseTooLarge`
  carries the offending URL and the configured byte limit, making it easy for
  consumers to distinguish size-limit rejections from other network errors.
- **`generate_large_did` example** — Generates a valid 1 MB+ `did.jsonl` file
  with backdated timestamps for benchmarking and testing. Accepts a URL via
  `--url` (properly parsed into WebVH DID format via `WebVHURL::parse_url()`),
  configurable target size (`--target-kb`), and includes generation, write, load,
  and validation timing.
- **`resolve` example CLI improvements** — Now uses `clap` for argument parsing
  with a `--max-size-kb` (`-l`) flag to set the response size limit from the
  command line.

## 19th March 2026

### Release 0.3.1

#### New

- **`resolve_log()` / `resolve_log_owned()`** — Accept raw JSONL log data and
  optional witness proofs as strings, enabling client-side cryptographic
  verification without filesystem or network access. Supports architectures
  where a cache server resolves DIDs and forwards the raw log alongside the
  document, allowing clients to independently verify the DID document has not
  been tampered with.
- **Public parsing helpers** — `parse_log_entries()`, `parse_witness_proofs()`,
  and `needs_witness_proofs()` are now public and available without the
  `network` feature, since they operate on in-memory data only.

## 14th March 2026

### Release 0.3.0

#### New

- **Convenience API** — `DIDWebVHState` now provides `update_document()`,
  `rotate_keys()`, and `deactivate()` methods for common DID lifecycle
  operations without manually constructing parameter diffs.
- **Feature flags** — `reqwest` is now optional behind the `network` feature
  (default on). Consumers who only need local file validation can opt out
  with `default-features = false`. TLS backend selection via `rustls` and
  `native-tls` features.
- **`WitnessesBuilder`** — Ergonomic builder for constructing witness
  configurations with threshold validation:
  `Witnesses::builder().threshold(2).witness(key).build()?`
- **`{SCID}` placeholder validation** — `CreateDIDConfigBuilder::build()`
  now validates that the DID document `id` field contains a `{SCID}` or
  `{DID}` placeholder, with a clear error message if missing.
- **Error context helpers** — `DIDWebVHError::validation()`,
  `DIDWebVHError::parameter()`, and `DIDWebVHError::log_entry()` stamp
  version/field context into error messages for easier debugging.
- **`async_trait` re-export** — `async_trait` moved from dev-dependencies to
  dependencies and re-exported from the crate root and `prelude`, so `Signer`
  implementors don't need a separate dependency.
- **Cache serialization** — `DIDWebVHState` now implements `Serialize` and
  `Deserialize`, with `save_state(path)` and `load_state(path)` convenience
  methods for offline caching. `LogEntryState`, `LogEntry`, `Parameters`, and
  `Version` now also derive `Deserialize`.
- **`resolve_owned()` / `resolve_file_owned()`** — Return owned (cloned)
  `(LogEntry, MetaData)` so callers don't need to borrow `DIDWebVHState`.
- **Property-based tests** — `proptest` added for Multibase serde round-trips
  and WitnessesBuilder threshold validation.
- **Lifecycle examples** — `examples/update_did.rs`, `examples/rotate_keys.rs`,
  and `examples/deactivate_did.rs` demonstrate the convenience API.
- **Pluggable signing via `Signer` trait** — all signing operations now go through
  the `Signer` trait from `affinidi-data-integrity`. This means secret key material
  no longer needs to be held in-process; you can delegate signing to an HSM, cloud
  KMS (e.g. AWS KMS, Azure Key Vault, HashiCorp Vault), or any external signing
  service by implementing the `Signer` trait.
  - `CreateDIDConfig<A, W>` is now generic over authorization and witness signer
    types, with defaults of `Secret` for full backward compatibility
  - `create_did()`, `sign_witness_proofs()`, and `DIDWebVHState::create_log_entry()`
    accept any `Signer` implementation
  - `Signer` trait and `KeyType` re-exported from the crate root and `prelude`
  - `CreateDIDConfig::builder_generic()` added for custom signer types;
    `CreateDIDConfig::builder()` continues to work with `Secret` as before
- **Structured `NetworkError`** — `DIDWebVHError::NetworkError` now carries
  typed fields (`url`, `status_code`, `message`) instead of a plain `String`.
  Consumers can programmatically distinguish HTTP errors (404, 500) from
  transport failures (timeouts, connection refused) by inspecting `status_code`.
- **Removed `regex` dependency** — DID string operations in `did_web.rs` now use
  `str::split_once()`, `str::strip_prefix()`, and a custom `replace_webvh_prefix()`
  function, eliminating the `regex` crate from the dependency tree.

#### Maintenance

- Dependencies updated: `affinidi-data-integrity` 0.4→0.5,
  `affinidi-secrets-resolver` 0.5.0→0.5.2
- Internal `ensure_did_key_id()` (which mutated `Secret` IDs) replaced with
  `validate_did_key_vm()` (validation only, no mutation) — signers are now
  required to provide a correctly formatted `did:key:` verification method
- Added `wiremock` dev-dependency for network failure testing
- Consolidated duplicate test helpers into shared `test_utils` module
- Added comprehensive documentation for `resolve()`, `validate()`, implicit
  services, and witness proof semantics
- Added network failure tests (HTTP 404/500, timeout, connection refused,
  malformed/empty responses)
- Added file I/O error tests for log entry and witness proof loading/saving
- Added unit tests for `LogEntryState` accessors
- Test count: 383 tests (370 unit + 12 integration + 1 doc-test)

## 5th March 2026

### Release 0.2.0

#### Spec Compliance Fixes

- IP addresses rejected in DID URLs per spec (`parse_did_url()` and `parse_url()`)
- Resolved DID validated against DID Document `id` (Read/Resolve step 6)
- DID portability enforced: `id` changes require `portable: true` and previous
  DID in `alsoKnownAs`
- `versionTime` ordering uses strict greater-than (equal timestamps rejected)
- Query parameter mutual exclusivity enforced at parse time (`versionId`,
  `versionTime`, `versionNumber`)
- Witness `{}` and watchers `[]` correctly treated as "not configured" instead of
  erroring
- Empty arrays for `watchers`, `nextKeyHashes`, `updateKeys` no longer error in
  diff calculation
- `Parameters1_0.deactivated` changed from `bool` to `Option<bool>` for lossless
  serialization round-trips

#### Improvements

- `resolve()` conditionally downloads `did-witness.json` only when witnesses are
  configured (`eager_witness_download` parameter)
- `prelude` module added for convenient imports (`use didwebvh_rs::prelude::*`)
- `NotFound` and `UnsupportedMethod` error variants now carry context strings
- All `unwrap()` calls in production code replaced with proper error handling
- Deduplicated log entry spec implementations via `impl_log_entry_common!` macro
  (~150 lines removed)
- Deduplicated resolver helpers (`validate_log_entries()`, `resolve_witness_proofs()`)
- Simplified `Parameters::validate()` (removed dead code, consolidated TTL validation)

#### New

- Benchmark harness: `cargo bench --bench did_benchmarks` (Criterion) and nightly
  benchmarks
- `WebVHURL::to_did_base()` helper for DID comparison without query/fragment

#### Maintenance

- Dependencies updated: `affinidi-data-integrity` 0.3→0.4, `criterion` 0.5→0.8,
  `ssi` 0.14→0.15, `rand` 0.9→0.10
- Fixed minimum Rust version badge in README (1.88→1.90)
- `generate_history` example uses deterministic timestamps; fixes `rand` 0.10 import
- Comprehensive test coverage: 353 tests (340 unit + 12 integration + 1 doc-test)
  with shared test utilities

## 5th February 2026

### Release 0.1.17

- **FEATURE:** New `create` module with a library API for programmatic DID creation
  - `create_did()` encapsulates the full DID creation flow (log entry creation,
    validation, witness signing) without any interactive prompts
  - `CreateDIDConfig::builder()` provides a fluent builder for constructing the
    configuration
  - `add_web_also_known_as()` and `add_scid_also_known_as()` are non-interactive
    helpers for adding aliases to the DID document
  - `sign_witness_proofs()` is a standalone function for signing witness proofs
    outside of the full creation flow
- **IMPROVEMENT:** Wizard example updated to delegate core logic to the new
  library API, reducing code duplication between the library and the example
- **MAINTENANCE:** Updated downstream dependencies
  - `SSI` crate updated to 0.14
- **MAINTENANCE:** Tests added for code coverage (@82.67% code coverage)

## 1st February 2026

### Release 0.1.16

- **MAINTENANCE:** Updated downstream dependencies

## 4th December 2025

### Release 0.1.13 --> 0.1.15

- **FIX:** Updated back to `affinid-data-integrity` 0.3.x after fixing cyclic
  dependency issue

### Release 0.1.12

- **FIX:** Downgrading `affinidi-data-integrity` to 0.2.x due to cyclic dependency
  issue

## 3rd December 2025

### Release 0.1.11

- **FEATURE:** Added the wizard the ability to easily add a did:scid:vh alsoKnownAs
  alias
  - This matches with making WebVH as reusable as possible, supporting did:web and
    did:scid in parallel
- **MAINTENANCE:** Updated `affinidi-data-integrity` to 0.3.x release
- **MAINTENANCE:** Updated downstream dependencies

## 3rd November 2025

### Release 0.1.10

- **MAINTENANCE:** Updated `affinidi-secrets-resolver` to 0.4.x release

## 3rd October 2025

### Release 0.1.9

- **MAINTENANCE:** Updated `affinidi-secrets-resolver` to 0.3.x release

## 30th September 2025

### Release 0.1.8

- **MAINTENANCE:** Crate dependencies updated
  - Removes a lot of the SSI crate dependencies from downstream crates simplifying
    the build
- **IMPROVEMENT:** Example `generate_history` now has interactive mode
  - `cargo run --release --example generate_history -- -i`
- **IMPROVEMENT:** `get_did_document()` added to `LogEntryState` and `LogEntry`
  - Use `get_did_document()` to get a full DID Document including implied WebVH
    Services
  - Use `get_state()` if you want to access the raw un-modified DID Document

## 13th September 2025

### Release 0.1.7

- **IMPROVEMENT:** `didwebvh-rs` is now WASM compile friendly.

## 11th September 2025

### Release 0.1.6

- **IMPROVEMENT:** Wizard will now assist with exporting to did:web format
  - The wizard will change DID Document values on your behalf
  - It can also add to the did:webvh Document `alsoKnownAs` records
- **IMPROVEMENT:** Resolver will now auto add implicit service records to the
  resolved DID Document where missing (#files and #whois)
- **IMPROVEMENT:** DID Secrets now stored in the `did-secrets.json` when using the
  Wizard
- **IMPROVEMENT:** Added X25519 key support for Encryption Keys (DID Doc)
- **IMPROVEMENT:** SSI Crate moved to a feature flag (`ssi`) so it becomes optional
- **FIX:** URL parsing would incorrectly handle trailing slashes on URL Path
- **FIX:** Wizard would exit with an error when aborting migrating the DID
- **MAINTENANCE:** Updated crate dependencies
- **MAINTENANCE:** Tests added for code coverage (@74.27% code coverage)

## 4th September 2025

### Release 0.1.5

- **IMPROVEMENT:** Removed Option on return from `create_log_entry`
  - Will now return an `Err` if something wrong internally occurs
  - Simplifies error handling on the client side

## 3rd September 2025

### Release 0.1.4

- **IMPROVEMENT:** Exporting Secrets Resolver via this crate so it is easier for
  developers to manage secrets required to manage DIDs
- **MAINTENANCE:** Bumped crate dependencies to latest versions

## 26th August 2025

### Release 0.1.3

- **IMPROVEMENT:** Added additional notes to the wizard when creating updateKeys
  and NextKeyHashes so it is clear that it is a loop until you decide you have
  enough keys
- **IMPROVEMENT:** Ability to resolve a WebVH DID from the wizard added
  - You can still use the example `resolve` as well
- **IMPROVEMENT:** Resolver Query parameter `versionNumber` implemented
  - Allows you to resolve a specific LogEntry version number instead of the full
    `versionId`
- **FIX:** DID Deactivation metadata is now stored at the DID level and not LogEntry
  - Once a DID has been deactivated, all LogEntries will show the DID as deactivated
- **MAINTENANCE:** Bumped crate dependencies to latest versions
  - `dialoguer` upgraded from 0.11 to 0.12
- **MAINTENANCE:** More tests added for code coverage (@73.15% code coverage)

## 18th August 2025

### Release 0.1.2

- **FIX:** [Issue #5](https://github.com/decentralized-identity/didwebvh-rs/issues/5)
  UpdateKey not propagating to new LogEntry Parameter set when pre-rotation is disabled
  - Secondary issue of changing update-key also results in an error
- **FIX:** Wizard would not reset an existing did.jsonl file for a new DID
- **FIX:** Parameter method was always being placed in each LogEntry, will now
  correctly skip if version is the same
- **MAINTENANCE:** More tests added for code coverage (@66.78% code coverage)

## 14th August 2025

### Release 0.1.1

- **FIX:** [Issue #2](https://github.com/decentralized-identity/didwebvh-rs/issues/2)
  Handle when there is no witness proof file on resolution
- **FIX:** [Issue #3](https://github.com/decentralized-identity/didwebvh-rs/issues/3)
  URL Conversions incorrectly including .well-known path for default location
  - Added unit test to test for inclusion of default paths in URL conversions
- **MAINTENANCE:** Updating crate dependencies to latest versions
- **MAINTENANCE:** Addressing rust-analyzer warnings
  - Chaining `if let` statements where multiple `if` statements were being used

## 1st August 2025

### Release 0.1.0

- **RELEASE:** Initial release of the `didwebvh-rs` library.
