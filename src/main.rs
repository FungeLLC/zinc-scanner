use anyhow::{anyhow, Result};
use bip39::Mnemonic;
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::collections::HashSet;

mod pczt_builder;
use base64::{engine::general_purpose, Engine as _};
use incrementalmerkletree::{
    frontier::CommitmentTree,
    witness::IncrementalWitness,
};
use orchard::{
    keys::{FullViewingKey, PreparedIncomingViewingKey, Scope},
    note::{ExtractedNoteCommitment, Nullifier},
    note_encryption::{CompactAction as OrchardCompactAction, OrchardDomain},
    tree::MerkleHashOrchard,
};
use zcash_address::unified::{Address as UnifiedAddress, Container as _, Encoding as _, Receiver};
use zcash_note_encryption::{try_compact_note_decryption, try_note_decryption, EphemeralKeyBytes};
use zcash_primitives::{consensus::Network, merkle_tree::read_commitment_tree};
use zip32::AccountId;

// Note: Merkle tree witness extraction is done by parsing the serialized frontier directly

#[derive(Parser)]
#[command(author, version, about = "Orchard UFVK & scan utility (stateless)")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Derive a UFVK from a BIP-39 mnemonic using ZIP-32 (m/32'/133'/0')
    /// Note: For testing only - derive client-side in production
    DeriveUfvk {
        /// BIP-39 mnemonic. When `--mnemonic-stdin` is set this argument is
        /// ignored and the seed is read from stdin instead — the preferred
        /// path because it keeps the mnemonic out of `ps`/`/proc/<pid>/cmdline`.
        /// A mnemonic is a SPEND secret, so this matters more than for a UFVK.
        #[arg(long, default_value = "")]
        mnemonic: String,
        /// Read the mnemonic from a single line on stdin instead of `--mnemonic`.
        #[arg(long, default_value_t = false)]
        mnemonic_stdin: bool,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long, default_value = "0")]
        account: String,
        #[arg(long, default_value = "133")]
        coin_type: String,
        #[arg(long, default_value = "32")]
        purpose: String,
        /// Ignored for ZIP-32 shielded derivation (kept for compatibility)
        #[arg(long, default_value = "0")]
        change: String,
        /// Ignored for ZIP-32 shielded derivation (kept for compatibility)
        #[arg(long, default_value = "0")]
        address_index: String,
    },
    /// Scan Orchard with UFVK via lightwalletd (view-only)
    ScanUfvk {
        /// UFVK to scan with. When `--ufvk-stdin` is set this argument is
        /// ignored and the UFVK is read from stdin instead — the preferred
        /// path for long-running daemons because it keeps the key out of
        /// `ps`/`/proc/<pid>/cmdline`.
        #[arg(long, default_value = "")]
        ufvk: String,
        /// Read the UFVK from a single line on stdin instead of `--ufvk`.
        #[arg(long, default_value_t = false)]
        ufvk_stdin: bool,
        #[arg(long)]
        server: String, // host:port
        #[arg(long, default_value_t = false)]
        tls: bool,
        #[arg(long)]
        tls_name: Option<String>,
        /// Starting block height (defaults to NU5 activation: 1687104 mainnet, 1842420 testnet)
        #[arg(long)]
        birthday: Option<u32>,
        #[arg(long)]
        end: Option<u32>,
        #[arg(long, default_value = "1000")]
        max_blocks: u32,
    },
    /// Generate a fresh 24-word BIP-39 mnemonic (256-bit entropy) for use
    /// as a listings/inbox-only sub-account seed. The spending key derived
    /// from this mnemonic should never be funded or used to broadcast a
    /// transaction; only its UFVK lives on the server.
    GenerateMnemonic {
        /// Word count (12, 15, 18, 21, or 24). Defaults to 24 for the
        /// strongest available entropy (256 bits).
        #[arg(long, default_value = "24")]
        words: u32,
    },
    /// Decode a unified ADDRESS into its receiver components (Orchard /
    /// Sapling / transparent). Offline & view-only — useful to confirm what
    /// a registry/listings UA actually contains before trusting a key.
    DecodeAddress {
        /// Unified address (`u1…`). When `--address-stdin` is set this is
        /// ignored and the address is read from stdin instead.
        #[arg(long, default_value = "")]
        address: String,
        #[arg(long, default_value_t = false)]
        address_stdin: bool,
    },
    /// Derive the Orchard receiver a UFVK owns and, with `--match-ua`, confirm
    /// whether it matches a known unified address (searches diversifiers).
    /// Offline & view-only — used to verify a UFVK belongs to a given UA.
    UfvkAddress {
        #[arg(long, default_value = "")]
        ufvk: String,
        #[arg(long, default_value_t = false)]
        ufvk_stdin: bool,
        /// Diversifier index to derive when not matching against a UA.
        #[arg(long, default_value = "0")]
        diversifier: u32,
        /// If set, search diversifiers for one whose Orchard receiver equals
        /// this unified address's Orchard receiver (proves UFVK owns the UA).
        #[arg(long, default_value = "")]
        match_ua: String,
    },
    /// Get latest block height
    Latest {
        #[arg(long)]
        server: String,
        #[arg(long, default_value_t = false)]
        tls: bool,
        #[arg(long)]
        tls_name: Option<String>,
    },
    /// Dump the TreeState for a given height (debug)
    DumpTreeState {
        #[arg(long)]
        server: String,
        #[arg(long, default_value_t = false)]
        tls: bool,
        #[arg(long)]
        tls_name: Option<String>,
        #[arg(long)]
        height: u64,
    },
    /// Build unsigned PCZT from provided Orchard notes (for client-side signing)
    BuildPczt {
        #[arg(long)]
        request_json: String, // JSON string or file path starting with '@'
    },
    /// Extract transaction from signed PCZT
    ExtractTx {
        #[arg(long)]
        signed_pczt: String, // Base64-encoded signed PCZT
    },
    /// Inspect PCZT structure (for debugging)
    InspectPczt {
        #[arg(long)]
        pczt: String, // Base64-encoded PCZT
    },
    /// Apply client-generated transparent signatures to a PCZT
    ApplyTransparentSignatures {
        #[arg(long)]
        request_json: String,
    },
    /// Extract the Orchard shielded sighash from a PCZT for FROST co-signing
    ExtractOrchardSighash {
        #[arg(long)]
        request_json: String,
    },
    /// Apply FROST-generated Orchard SpendAuth signatures, prove, and finalise
    ApplyOrchardFrost {
        #[arg(long)]
        request_json: String,
    },
    /// Extract the Sapling shielded sighash from a PCZT for FROST co-signing (no Orchard actions)
    ExtractSaplingSighash {
        #[arg(long)]
        request_json: String,
    },
    /// Apply FROST-generated Sapling spend-auth signatures, prove Sapling, and finalise
    ApplySaplingFrost {
        #[arg(long)]
        request_json: String,
    },
}

#[derive(Serialize)]
struct UfvkResponse {
    ufvk: String,
    sapling_fvk: Option<String>,
    transparent_fvk: Option<String>,
    /// Default Unified Address (Orchard-only) derived from the UFVK
    /// at diversifier index 0. Useful for showing a "deposit here" address
    /// matched to the UFVK for view-only scanning.
    unified_address: Option<String>,
}

#[derive(Serialize)]
struct NotesResponse {
    notes: Vec<serde_json::Value>,
}

fn derive_ufvk_from_mnemonic(
    mnemonic_str: &str,
    network_str: &str,
    account_str: &str,
    coin_type_str: &str,
    purpose_str: &str,
    change_str: &str,
    address_index_str: &str,
) -> Result<UfvkResponse> {
    // Parse network
    let _network = match network_str {
        "mainnet" => Network::MainNetwork,
        "testnet" => Network::TestNetwork,
        _ => return Err(anyhow!("Invalid network: use 'mainnet' or 'testnet'")),
    };

    // Parse mnemonic and derive seed
    let mnemonic = Mnemonic::parse(mnemonic_str)?;
    let seed = mnemonic.to_seed("");

    // Derive UFVK using ZIP-32 standard for shielded pools
    // ZIP-32 (shielded): m/32'/coin_type'/account' (3 levels only)
    // BIP-44 (transparent): m/44'/coin_type'/account'/change/address_index (5 levels)
    //
    // Note: For shielded pools (Sapling/Orchard), only coin_type and account are used.
    // The purpose is always 32, and change/address_index are not part of the derivation path.
    // Diversified addresses are generated from the account-level key without extending the path.
    let _purpose: u32 = purpose_str
        .parse()
        .map_err(|_| anyhow!("Invalid purpose"))?;
    let coin_type: u32 = coin_type_str
        .parse()
        .map_err(|_| anyhow!("Invalid coin type"))?;
    let account: u32 = account_str
        .parse()
        .map_err(|_| anyhow!("Invalid account number"))?;
    let _change: u32 = change_str.parse().map_err(|_| anyhow!("Invalid change"))?;
    let _address_index: u32 = address_index_str
        .parse()
        .map_err(|_| anyhow!("Invalid address index"))?;

    // TODO: Derive Sapling FVK using ZIP-32 account-level path
    // Currently skipped due to API changes in ChainSafe's zcash_primitives
    // For PCZT building, only Orchard is needed

    // Derive Orchard FVK using ZIP-32 account-level path (standard for shielded)
    // The orchard crate's from_zip32_seed correctly implements ZIP-32 3-level derivation
    let account_id =
        AccountId::try_from(account).map_err(|_| anyhow!("Account ID must be less than 2^31"))?;
    let orchard_sk_account =
        orchard::keys::SpendingKey::from_zip32_seed(&seed, coin_type, account_id).map_err(|e| {
            anyhow!(format!(
                "Orchard ZIP-32 derivation to account failed: {:?}",
                e
            ))
        })?;

    // This is the correct ZIP-32 derivation - account-level key is the standard
    // Diversified addresses are generated from this key without extending the HD path
    let orchard_sk = orchard_sk_account;
    let orchard_fvk = FullViewingKey::from(&orchard_sk);

    // Build UFVK with both Orchard and Sapling FVKs (standard for unified keys)
    let orchard_fvk_bytes = orchard_fvk.to_bytes();

    // Include only Orchard FVK in the UFVK (Sapling skipped due to API changes)
    let ufvk =
        zcash_address::unified::Ufvk::try_from_items(vec![zcash_address::unified::Fvk::Orchard(
            orchard_fvk_bytes,
        )])
        .map_err(|e| anyhow!(format!("Failed to construct UFVK: {:?}", e)))?;

    // Choose HRP based on network for encoding
    let net = match network_str {
        "testnet" => zcash_address::Network::Test,
        "regtest" => zcash_address::Network::Regtest,
        _ => zcash_address::Network::Main,
    };
    let ufvk_str = ufvk.encode(&net);

    // Derive default Unified Address from the Orchard FVK so callers can
    // immediately see the deposit address attached to this UFVK without
    // running a separate tool. We use diversifier index 0 (the canonical
    // "default address" choice).
    let default_diversifier = orchard::keys::DiversifierIndex::from(0u32);
    let orchard_addr = orchard_fvk.address_at(default_diversifier, Scope::External);
    let unified_addr_str = zcash_address::unified::Address::try_from_items(vec![
        zcash_address::unified::Receiver::Orchard(orchard_addr.to_raw_address_bytes()),
    ])
    .ok()
    .map(|ua| ua.encode(&net));

    Ok(UfvkResponse {
        ufvk: ufvk_str,
        sapling_fvk: None, // Skipped due to API changes
        transparent_fvk: None,
        unified_address: unified_addr_str,
    })
}

struct OrchardViewingKeys {
    fvk: FullViewingKey,
    pivk: PreparedIncomingViewingKey,
}

fn parse_ufvk_for_orchard(ufvk_str: &str) -> Result<OrchardViewingKeys> {
    let (_net_type, ufvk) = zcash_address::unified::Ufvk::decode(ufvk_str)
        .map_err(|e| anyhow!(format!("UFVK decode failed: {}", e)))?;
    // Find Orchard FVK item
    let mut orchard_fvk_bytes: Option<[u8; 96]> = None;
    for item in ufvk.items() {
        if let zcash_address::unified::Fvk::Orchard(bytes) = item {
            orchard_fvk_bytes = Some(bytes);
            break;
        }
    }
    let orchard_fvk_bytes =
        orchard_fvk_bytes.ok_or_else(|| anyhow!("UFVK has no Orchard component"))?;
    let orchard_fvk = orchard::keys::FullViewingKey::from_bytes(&orchard_fvk_bytes)
        .ok_or_else(|| anyhow!("Invalid Orchard FVK bytes in UFVK"))?;
    let ivk = orchard_fvk.to_ivk(Scope::External);
    let pivk = PreparedIncomingViewingKey::new(&ivk);
    Ok(OrchardViewingKeys { fvk: orchard_fvk, pivk })
}

pub(crate) const ORCHARD_DEPTH: u8 = orchard::NOTE_COMMITMENT_TREE_DEPTH as u8;

pub(crate) fn decode_tree_state_bytes(tree_state: &str) -> Result<Vec<u8>> {
    if tree_state.is_empty() {
        return Ok(Vec::new());
    }

    let is_hex = tree_state.chars().all(|c| c.is_ascii_hexdigit()) && tree_state.len() % 2 == 0;
    if is_hex {
        return Ok(hex::decode(tree_state)?);
    }

    Ok(general_purpose::STANDARD
        .decode(tree_state.as_bytes())
        .map_err(|e| anyhow!("Failed to decode orchard_tree base64: {}", e))?)
}

pub(crate) fn parse_orchard_commitment_tree(
    orchard_tree: &str,
) -> Result<CommitmentTree<MerkleHashOrchard, ORCHARD_DEPTH>> {
    let bytes = decode_tree_state_bytes(orchard_tree)?;
    if bytes.is_empty() {
        return Ok(CommitmentTree::empty());
    }

    read_commitment_tree::<MerkleHashOrchard, _, ORCHARD_DEPTH>(&bytes[..])
        .map_err(|e| anyhow!("Failed to parse orchard commitment tree: {}", e))
}

struct PendingNote {
    witness: IncrementalWitness<MerkleHashOrchard, ORCHARD_DEPTH>,
    block_height: u32,
    tx_hash: String,
    tx_hash_internal: Vec<u8>,
    value: u64,
    commitment: String,
    nullifier: String,
    note_nullifier: String,
    ephemeral_key: String,
    anchor_height: u32,
    diversifier_hex: String,
    pk_d_hex: String,
    rseed_hex: String,
    rho_hex: String,
    action_index_in_block: usize,
    block_action_total: usize,
    orchard_tree_hex: String,
}

async fn scan_with_ufvk(
    _ufvk: &str,
    _server: &str,
    _tls: bool,
    _tls_name: Option<String>,
    _birthday: Option<u32>,
    _end: Option<u32>,
    _max_blocks: u32,
) -> Result<NotesResponse> {
    // Phase 1: Prove live connectivity by fetching lightd info and latest block
    // The UFVK decryption will be implemented in the next phase
    let server = _server.to_string();
    let channel = if _tls {
        let tls_name = _tls_name.unwrap_or_else(|| "lightwalletd.zcash.winbit32.com".to_string());
        let tls = tonic::transport::ClientTlsConfig::new().domain_name(tls_name);
        tonic::transport::Channel::from_shared(format!("https://{}", server))?
            .tls_config(tls)?
            .timeout(std::time::Duration::from_secs(30))
            .connect()
            .await?
    } else {
        tonic::transport::Channel::from_shared(format!("http://{}", server))?
            .timeout(std::time::Duration::from_secs(30))
            .connect()
            .await?
    };

    // Generated client module path depends on proto package; try common path
    mod lwd {
        tonic::include_proto!("cash.z.wallet.sdk.rpc");
    }

    let mut client = lwd::compact_tx_streamer_client::CompactTxStreamerClient::new(channel);

    // GetLightdInfo
    let info = client.get_lightd_info(lwd::Empty {}).await?.into_inner();
    // GetLatestBlock
    let latest = client.get_latest_block(lwd::Empty {}).await?.into_inner();

    // Phase 1: Basic info and connectivity check
    let mut results = vec![serde_json::json!({
        "lightwalletd": {
            "vendor": info.vendor,
            "version": info.version,
        },
        "latest_block": latest.height,
    })];

    // Phase 2: Stream compact blocks from birthday to latest and decrypt Orchard notes
    // Default to NU5 activation height if no birthday provided (Orchard pool started at NU5)
    // Mainnet NU5: block 1687104, Testnet NU5: block 1842420
    const NU5_MAINNET: u64 = 1687104;

    // Always default to mainnet NU5 activation (can detect testnet from chain ID if needed)
    let default_birthday = NU5_MAINNET;
    let birthday = _birthday.map(|b| b as u64).unwrap_or(default_birthday);

    // Always scan if we have a UFVK (even if no explicit birthday given)
    {
        let start_height = birthday;
        let target_end_height = _end.map(|e| e as u64).unwrap_or(latest.height);
        let max_blocks_u64 = _max_blocks as u64;
        let end_height = std::cmp::min(target_end_height, start_height + max_blocks_u64 - 1);

        if start_height <= end_height && start_height <= latest.height {
            // Parse UFVK to get Orchard viewing key
            let orchard_keys = parse_ufvk_for_orchard(_ufvk)?;
            let pivk = orchard_keys.pivk;
            let orchard_fvk = orchard_keys.fvk;

            // Fetch tree state ONCE before scanning (eliminates N per-block gRPC calls).
            // Tree state at height H represents commitments through block H,
            // so start_height - 1 gives us the correct starting tree.
            let initial_anchor_height = start_height.saturating_sub(1);
            let tree_state = client
                .get_tree_state(lwd::BlockId {
                    height: initial_anchor_height,
                    hash: vec![],
                })
                .await?
                .into_inner();
            let initial_tree_hex = tree_state.orchard_tree.clone();
            let mut orchard_tree = parse_orchard_commitment_tree(&initial_tree_hex)
                .unwrap_or_else(|e| {
                    eprintln!("Warning: Failed to parse initial orchard tree state: {}", e);
                    CommitmentTree::empty()
                });

            let block_range = lwd::BlockRange {
                start: Some(lwd::BlockId {
                    height: start_height,
                    hash: vec![],
                }),
                end: Some(lwd::BlockId {
                    height: end_height,
                    hash: vec![],
                }),
            };

            let mut stream = client.get_block_range(block_range).await?.into_inner();
            let mut block_count: u64 = 0;
            let mut transaction_count = 0;
            let mut found_notes = Vec::new();
            let mut spent_nullifiers: HashSet<String> = HashSet::new();
            // Pending notes maintained across all blocks for cross-block witness updates
            let mut all_pending_notes: Vec<PendingNote> = Vec::new();
            let mut last_scanned_height: u64 = start_height;

            while let Some(compact_block) = stream.message().await? {
                block_count += 1;
                transaction_count += compact_block.vtx.len();
                let block_height_u32 = u32::try_from(compact_block.height).unwrap_or_else(|_| {
                    eprintln!(
                        "Warning: block height overflow {}, clamping to u32::MAX",
                        compact_block.height
                    );
                    u32::MAX
                });
                last_scanned_height = compact_block.height;

                // Tree is maintained incrementally across blocks (no per-block gRPC call)
                let block_action_total: usize = compact_block
                    .vtx
                    .iter()
                    .map(|tx| tx.actions.len())
                    .sum();
                let mut action_index_in_block: usize = 0;

                // Scan for OUR notes and compute witness data using incremental witnesses
                for compact_tx in &compact_block.vtx {
                    // Look for Orchard actions in this transaction
                    for action in &compact_tx.actions {
                        // Map protobuf action to Orchard CompactAction
                        let nf_bytes: [u8; 32] = match action.nullifier.as_slice().try_into() {
                            Ok(b) => b,
                            Err(_) => continue,
                        };
                        let cmx_bytes: [u8; 32] = match action.cmx.as_slice().try_into() {
                            Ok(b) => b,
                            Err(_) => continue,
                        };
                        let epk_bytes: [u8; 32] = match action.ephemeral_key.as_slice().try_into() {
                            Ok(b) => b,
                            Err(_) => continue,
                        };
                        let c_enc: [u8; 52] = match action.ciphertext.as_slice().try_into() {
                            Ok(b) => b,
                            Err(_) => continue,
                        };

                        let nullifier = match Nullifier::from_bytes(&nf_bytes).is_some().into() {
                            true => Nullifier::from_bytes(&nf_bytes).unwrap(),
                            false => continue,
                        };
                        let action_nullifier_hex = hex::encode(nullifier.to_bytes());
                        spent_nullifiers.insert(action_nullifier_hex.clone());
                        let cmx = match ExtractedNoteCommitment::from_bytes(&cmx_bytes)
                            .is_some()
                            .into()
                        {
                            true => ExtractedNoteCommitment::from_bytes(&cmx_bytes).unwrap(),
                            false => continue,
                        };
                        let epk = EphemeralKeyBytes(epk_bytes);

                        let oa =
                            OrchardCompactAction::from_parts(nullifier, cmx.clone(), epk.clone(), c_enc);

                        let cmx_hash = MerkleHashOrchard::from_cmx(&cmx);
                        if orchard_tree.append(cmx_hash).is_err() {
                            eprintln!("Warning: Orchard commitment tree is full");
                        }

                        for pending in all_pending_notes.iter_mut() {
                            let _ = pending.witness.append(cmx_hash);
                        }

                        // Create domain for this specific action
                        let domain = OrchardDomain::for_compact_action(&oa);

                        // Try to decrypt the note using our UFVK with the CompactAction
                        if let Some((note, recipient)) =
                            try_compact_note_decryption(&domain, &pivk, &oa)
                        {
                            // Extract plaintext fields
                            let value_u64: u64 = note.value().inner();
                            let rseed_hex = hex::encode(note.rseed().as_bytes());
                            let rho_hex = hex::encode(note.rho().to_bytes());
                            // Extract diversifier and pk_d from the decrypted recipient (raw encoding)
                            let addr_raw = recipient.to_raw_address_bytes();
                            let diversifier_hex = hex::encode(&addr_raw[..11]);
                            let pk_d_hex = hex::encode(&addr_raw[11..]);

                            // incrementalmerkletree 0.8: `from_tree` returns None only for an
                            // empty tree; we just appended this note's cmx above, so it is
                            // always Some here.
                            let witness = IncrementalWitness::from_tree(orchard_tree.clone())
                                .expect("Orchard tree is non-empty after appending this note's cmx");

                            let note_nullifier_hex = hex::encode(note.nullifier(&orchard_fvk).to_bytes());
                            all_pending_notes.push(PendingNote {
                                witness,
                                block_height: block_height_u32,
                                tx_hash: {
                                    let mut h = compact_tx.hash.clone();
                                    h.reverse();
                                    hex::encode(&h)
                                },
                                tx_hash_internal: compact_tx.hash.clone(),
                                value: value_u64,
                                commitment: hex::encode(cmx.to_bytes()),
                                nullifier: action_nullifier_hex,
                                note_nullifier: note_nullifier_hex,
                                ephemeral_key: hex::encode(epk.0),
                                anchor_height: block_height_u32,
                                diversifier_hex,
                                pk_d_hex,
                                rseed_hex: rseed_hex.clone(),
                                rho_hex,
                                action_index_in_block,
                                block_action_total,
                                orchard_tree_hex: initial_tree_hex.clone(),
                            });
                        }

                        action_index_in_block += 1;
                    }
                }

                // Use max_blocks parameter instead of hardcoded limit
                if block_count >= max_blocks_u64 {
                    break;
                }
            }

            // Finalize ALL pending notes after the scan loop.
            // Witnesses now reflect the full tree state at last_scanned_height,
            // giving the most up-to-date anchor roots for PCZT building.
            let final_anchor_height = u32::try_from(last_scanned_height).unwrap_or(u32::MAX);
            for pending in all_pending_notes {
                let Some(path) = pending.witness.path() else {
                    eprintln!("Warning: Unable to derive Merkle path for note {}", pending.commitment);
                    continue;
                };

                let leaf_position: u64 = path.position().into();
                let merkle_path_siblings: Vec<String> = path
                    .path_elems()
                    .iter()
                    .map(|sibling| hex::encode(sibling.to_bytes()))
                    .collect();
                let anchor_root_hex = hex::encode(pending.witness.root().to_bytes());

                found_notes.push(serde_json::json!({
                    "block_height": pending.block_height,
                    "tx_hash": pending.tx_hash,
                    "tx_hash_format": "display",
                    "value": pending.value,
                    "commitment": pending.commitment,
                    "nullifier": pending.nullifier,
                    "note_nullifier": pending.note_nullifier,
                    "rho": pending.rho_hex,
                    "ephemeral_key": pending.ephemeral_key,
                    "anchor_height": final_anchor_height,
                    "anchor_root": anchor_root_hex,
                    "leaf_position": leaf_position,
                    "merkle_path": {
                        "siblings": merkle_path_siblings
                    },
                    "orchard_tree": pending.orchard_tree_hex,
                    "action_index_in_block": pending.action_index_in_block,
                    "block_action_total": pending.block_action_total,
                    "rseed": pending.rseed_hex,
                    "note_plaintext": {
                        "diversifier": pending.diversifier_hex,
                        "pk_d": pending.pk_d_hex,
                        "value": pending.value,
                        "rseed": pending.rseed_hex
                    }
                }));
            }

            let mut spent_note_count = 0usize;
            found_notes.retain(|note| {
                let note_nf = note
                    .get("note_nullifier")
                    .and_then(|value| value.as_str());
                if let Some(note_nf) = note_nf {
                    if spent_nullifiers.contains(note_nf) {
                        spent_note_count += 1;
                        return false;
                    }
                }
                true
            });

            if spent_note_count > 0 {
                eprintln!("Filtered out {} spent Orchard notes", spent_note_count);
            }

            // ── Post-scan: fetch full transactions to extract memos ──
            {
                let mut unique_txids: HashSet<String> = HashSet::new();
                let mut tx_hash_map: std::collections::HashMap<String, Vec<u8>> = std::collections::HashMap::new();
                for note in &found_notes {
                    if let Some(th) = note.get("tx_hash").and_then(|v| v.as_str()) {
                        if unique_txids.insert(th.to_string()) {
                            let mut bytes = hex::decode(th).unwrap_or_default();
                            bytes.reverse(); // display -> internal (wire) order for gRPC
                            tx_hash_map.insert(th.to_string(), bytes);
                        }
                    }
                }

                if !unique_txids.is_empty() {
                    eprintln!("Fetching {} full transaction(s) for memo extraction...", unique_txids.len());
                }

                let nu5_branch = zcash_primitives::consensus::BranchId::Nu5;
                for (display_txid, internal_bytes) in &tx_hash_map {
                    let tx_filter = lwd::TxFilter {
                        block: None,
                        index: 0,
                        hash: internal_bytes.clone(),
                    };
                    let raw_tx = match client.get_transaction(tx_filter).await {
                        Ok(resp) => resp.into_inner(),
                        Err(e) => {
                            eprintln!("  Warning: could not fetch full tx {}: {}", &display_txid[..16], e);
                            continue;
                        }
                    };

                    let tx_bytes = &raw_tx.data;
                    let parsed_tx = match zcash_primitives::transaction::Transaction::read(
                        &tx_bytes[..],
                        nu5_branch,
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("  Warning: failed to parse tx {}: {}", &display_txid[..16], e);
                            continue;
                        }
                    };

                    let orchard_bundle = match parsed_tx.orchard_bundle() {
                        Some(b) => b,
                        None => continue,
                    };

                    for action in orchard_bundle.actions() {
                        let domain = OrchardDomain::for_action(action);
                        if let Some((decrypted_note, _recipient, memo_bytes)) =
                            try_note_decryption(&domain, &pivk, action)
                        {
                            let decrypted_value: u64 = decrypted_note.value().inner();
                            let decrypted_cmx = hex::encode(
                                ExtractedNoteCommitment::from(decrypted_note.commitment()).to_bytes(),
                            );

                            let memo_str = {
                                let trimmed: Vec<u8> = memo_bytes
                                    .iter()
                                    .rev()
                                    .skip_while(|&&b| b == 0)
                                    .cloned()
                                    .collect::<Vec<u8>>()
                                    .into_iter()
                                    .rev()
                                    .collect();
                                if trimmed.is_empty() {
                                    None
                                } else {
                                    String::from_utf8(trimmed).ok()
                                }
                            };

                            if let Some(memo_text) = memo_str {
                                for note in found_notes.iter_mut() {
                                    let note_tx = note.get("tx_hash").and_then(|v| v.as_str()).unwrap_or("");
                                    let note_val = note.get("value").and_then(|v| v.as_u64()).unwrap_or(0);
                                    let note_cmx = note.get("commitment").and_then(|v| v.as_str()).unwrap_or("");
                                    if note_tx == display_txid
                                        && note_val == decrypted_value
                                        && note_cmx == decrypted_cmx
                                    {
                                        note.as_object_mut().map(|obj| {
                                            obj.insert("memo".to_string(), serde_json::json!(memo_text));
                                        });
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let spent_nullifiers_vec: Vec<String> = spent_nullifiers.into_iter().collect();

            results.push(serde_json::json!({
                "scan_results": {
                    "start_height": start_height,
                    "end_height": last_scanned_height,
                    "blocks_scanned": block_count,
                    "transactions_scanned": transaction_count,
                    "notes_found": found_notes.len(),
                    "spent_nullifiers": spent_nullifiers_vec,
                    "notes": found_notes
                }
            }));
        }
    }

    Ok(NotesResponse { notes: results })
}

async fn dump_tree_state(
    _server: &str,
    _tls: bool,
    _tls_name: Option<String>,
    height: u64,
) -> Result<serde_json::Value> {
    let server = _server.to_string();
    let channel = if _tls {
        let tls_name = _tls_name.unwrap_or_else(|| "lightwalletd.zcash.winbit32.com".to_string());
        let tls = tonic::transport::ClientTlsConfig::new().domain_name(tls_name);
        tonic::transport::Channel::from_shared(format!("https://{}", server))?
            .tls_config(tls)?
            .timeout(std::time::Duration::from_secs(30))
            .connect()
            .await?
    } else {
        tonic::transport::Channel::from_shared(format!("http://{}", server))?
            .timeout(std::time::Duration::from_secs(30))
            .connect()
            .await?
    };

    mod lwd {
        tonic::include_proto!("cash.z.wallet.sdk.rpc");
    }

    let mut client = lwd::compact_tx_streamer_client::CompactTxStreamerClient::new(channel);
    let ts = client
        .get_tree_state(lwd::BlockId {
            height,
            hash: vec![],
        })
        .await?
        .into_inner();
    // Clone strings we plan to use multiple times
    let orchard_tree_str = ts.orchard_tree.clone();
    let sapling_tree_str = ts.sapling_tree.clone();
    let (encoding, bytes_len) = if orchard_tree_str.chars().all(|c| c.is_ascii_hexdigit())
        && orchard_tree_str.len() % 2 == 0
    {
        let bytes = hex::decode(&orchard_tree_str)?;
        ("hex", bytes.len())
    } else {
        let bytes = general_purpose::STANDARD
            .decode(orchard_tree_str.as_bytes())
            .unwrap_or_default();
        ("base64", bytes.len())
    };
    Ok(serde_json::json!({
        "height": ts.height,
        "network": ts.network,
        "orchard_tree": orchard_tree_str,
        "sapling_tree": sapling_tree_str,
        "encoding": encoding,
        "length": bytes_len
    }))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Base58 (Bitcoin/Zcash alphabet) big-endian encoder.
fn base58_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeros = input.iter().take_while(|&&b| b == 0).count();
    let mut bytes = input.to_vec();
    let mut out: Vec<u8> = Vec::new();
    let mut start = zeros;
    while start < bytes.len() {
        let mut remainder: u32 = 0;
        for byte in bytes.iter_mut().skip(start) {
            let acc = (remainder << 8) | (*byte as u32);
            *byte = (acc / 58) as u8;
            remainder = acc % 58;
        }
        out.push(ALPHABET[remainder as usize]);
        if bytes[start] == 0 {
            start += 1;
        }
    }
    let mut s: Vec<u8> = vec![b'1'; zeros];
    out.reverse();
    s.extend_from_slice(&out);
    String::from_utf8(s).unwrap()
}

/// Base58Check (version-prefixed payload + double-SHA256 4-byte checksum).
fn base58check(version: &[u8], payload: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut data = Vec::with_capacity(version.len() + payload.len() + 4);
    data.extend_from_slice(version);
    data.extend_from_slice(payload);
    let h1 = Sha256::digest(&data);
    let h2 = Sha256::digest(h1);
    data.extend_from_slice(&h2[..4]);
    base58_encode(&data)
}

/// Encode a 20-byte hash160 as a Zcash transparent address (`t1…`/`t3…`).
fn taddr_from_hash160(hash: &[u8], net: zcash_address::Network, is_p2sh: bool) -> String {
    // Two-byte version prefixes per the Zcash protocol spec (§5.6.1.1).
    let version: [u8; 2] = match (net, is_p2sh) {
        (zcash_address::Network::Main, false) => [0x1c, 0xb8], // t1…
        (zcash_address::Network::Main, true) => [0x1c, 0xbd],  // t3…
        // testnet & regtest share the Zcash testnet prefixes
        (_, false) => [0x1d, 0x25],
        (_, true) => [0x1c, 0xba],
    };
    base58check(&version, hash)
}

/// Decode a unified address into its receiver components. View-only and
/// fully offline (no network), so it is safe to run against any UA.
fn decode_unified_address(addr: &str) -> Result<serde_json::Value> {
    let (net, ua) = UnifiedAddress::decode(addr)
        .map_err(|e| anyhow!(format!("Unified address decode failed: {}", e)))?;
    let network = match net {
        zcash_address::Network::Main => "main",
        zcash_address::Network::Test => "test",
        zcash_address::Network::Regtest => "regtest",
    };
    let mut has_orchard = false;
    let mut has_sapling = false;
    let mut has_p2pkh = false;
    let mut has_p2sh = false;
    let mut receivers: Vec<serde_json::Value> = Vec::new();
    for item in ua.items() {
        match item {
            Receiver::Orchard(data) => {
                has_orchard = true;
                receivers
                    .push(serde_json::json!({ "type": "orchard", "hex": bytes_to_hex(&data) }));
            }
            Receiver::Sapling(data) => {
                has_sapling = true;
                receivers
                    .push(serde_json::json!({ "type": "sapling", "hex": bytes_to_hex(&data) }));
            }
            Receiver::P2pkh(data) => {
                has_p2pkh = true;
                receivers.push(serde_json::json!({
                    "type": "p2pkh",
                    "hash160_hex": bytes_to_hex(&data),
                    "address": taddr_from_hash160(&data, net, false),
                }));
            }
            Receiver::P2sh(data) => {
                has_p2sh = true;
                receivers.push(serde_json::json!({
                    "type": "p2sh",
                    "hash160_hex": bytes_to_hex(&data),
                    "address": taddr_from_hash160(&data, net, true),
                }));
            }
            Receiver::Unknown { typecode, data } => {
                receivers.push(serde_json::json!({
                    "type": "unknown",
                    "typecode": typecode,
                    "hex": bytes_to_hex(&data),
                }));
            }
        }
    }
    Ok(serde_json::json!({
        "network": network,
        "receiver_count": receivers.len(),
        "has_orchard": has_orchard,
        "has_sapling": has_sapling,
        "has_p2pkh": has_p2pkh,
        "has_p2sh": has_p2sh,
        "receivers": receivers,
    }))
}

/// Extract the raw Orchard receiver bytes from a unified address, if present.
fn orchard_receiver_of_ua(addr: &str) -> Result<[u8; 43]> {
    let (_net, ua) = UnifiedAddress::decode(addr)
        .map_err(|e| anyhow!(format!("Unified address decode failed: {}", e)))?;
    for item in ua.items() {
        if let Receiver::Orchard(bytes) = item {
            return Ok(bytes);
        }
    }
    Err(anyhow!("Unified address has no Orchard receiver"))
}

/// Derive a UFVK's Orchard receiver at a diversifier, and optionally search
/// diversifiers for one matching a target unified address's Orchard receiver.
/// Returns a JSON report. Pure/offline — no network, no spend authority.
fn ufvk_address_report(
    ufvk_str: &str,
    diversifier: u32,
    match_ua: &str,
) -> Result<serde_json::Value> {
    let vk = parse_ufvk_for_orchard(ufvk_str)?;
    if !match_ua.is_empty() {
        let target = orchard_receiver_of_ua(match_ua)?;
        // Diversifiers are valid for all indices in Orchard; a small bounded
        // scan covers any wallet's default-address selection.
        let mut matched: Option<u32> = None;
        for j in 0u32..=10_000 {
            let addr = vk
                .fvk
                .address_at(orchard::keys::DiversifierIndex::from(j), Scope::External);
            if addr.to_raw_address_bytes() == target {
                matched = Some(j);
                break;
            }
        }
        Ok(serde_json::json!({
            "matches": matched.is_some(),
            "matched_diversifier": matched,
            "target_orchard_receiver": bytes_to_hex(&target),
        }))
    } else {
        let addr = vk
            .fvk
            .address_at(orchard::keys::DiversifierIndex::from(diversifier), Scope::External);
        let bytes = addr.to_raw_address_bytes();
        let ua = UnifiedAddress::try_from_items(vec![Receiver::Orchard(bytes)])
            .ok()
            .map(|u| u.encode(&zcash_address::Network::Main));
        Ok(serde_json::json!({
            "diversifier": diversifier,
            "orchard_receiver_hex": bytes_to_hex(&bytes),
            "orchard_only_ua": ua,
        }))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::DeriveUfvk {
            mnemonic,
            mnemonic_stdin,
            network,
            account,
            coin_type,
            purpose,
            change,
            address_index,
        } => {
            // When `--mnemonic-stdin` is set we ignore the (typically empty)
            // `--mnemonic` argument and read a single line from stdin instead.
            // This keeps the seed phrase out of the process command-line and
            // `/proc/<pid>/cmdline`. A mnemonic is a SPEND secret — strictly
            // more sensitive than the view-only UFVK — so callers that handle
            // real funds should always prefer this path.
            let effective_mnemonic = if mnemonic_stdin {
                use std::io::BufRead;
                let stdin = std::io::stdin();
                let mut line = String::new();
                stdin.lock().read_line(&mut line)?;
                let trimmed = line.trim().to_string();
                if trimmed.is_empty() {
                    return Err(anyhow!("--mnemonic-stdin set but stdin was empty"));
                }
                trimmed
            } else {
                if mnemonic.is_empty() {
                    return Err(anyhow!(
                        "--mnemonic is required (or use --mnemonic-stdin to read from stdin)"
                    ));
                }
                mnemonic
            };
            let response = derive_ufvk_from_mnemonic(
                &effective_mnemonic,
                &network,
                &account,
                &coin_type,
                &purpose,
                &change,
                &address_index,
            )?;
            println!("{}", serde_json::to_string(&response).unwrap());
        }
        Commands::ScanUfvk {
            ufvk,
            ufvk_stdin,
            server,
            tls,
            tls_name,
            birthday,
            end,
            max_blocks,
        } => {
            // When `--ufvk-stdin` is set we ignore the (typically empty)
            // `--ufvk` argument and read a single line from stdin instead.
            // This keeps the UFVK out of the process command-line and
            // `/proc/<pid>/cmdline`, which is the practical reason long-
            // running scanners shouldn't pass it as an argv string.
            let effective_ufvk = if ufvk_stdin {
                use std::io::BufRead;
                let stdin = std::io::stdin();
                let mut line = String::new();
                stdin.lock().read_line(&mut line)?;
                let trimmed = line.trim().to_string();
                if trimmed.is_empty() {
                    return Err(anyhow!(
                        "--ufvk-stdin set but stdin was empty"
                    ));
                }
                trimmed
            } else {
                if ufvk.is_empty() {
                    return Err(anyhow!(
                        "--ufvk is required (or use --ufvk-stdin to read from stdin)"
                    ));
                }
                ufvk
            };
            let resp = scan_with_ufvk(
                &effective_ufvk,
                &server,
                tls,
                tls_name,
                birthday,
                end,
                max_blocks,
            )
            .await?;
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        Commands::GenerateMnemonic { words } => {
            let entropy_bytes = match words {
                12 => 16,
                15 => 20,
                18 => 24,
                21 => 28,
                24 => 32,
                other => {
                    return Err(anyhow!(
                        "Invalid word count {} — must be one of 12/15/18/21/24",
                        other
                    ));
                }
            };
            use rand::RngCore;
            let mut entropy = vec![0u8; entropy_bytes];
            // Use the OS RNG via `OsRng` so we don't depend on any
            // process-global seeded state.
            rand::rngs::OsRng.fill_bytes(&mut entropy);
            let mnemonic = Mnemonic::from_entropy(&entropy)
                .map_err(|e| anyhow!("Mnemonic generation failed: {:?}", e))?;
            let response = serde_json::json!({
                "mnemonic": mnemonic.to_string(),
                "word_count": words,
                "entropy_bits": entropy_bytes * 8,
            });
            println!("{}", serde_json::to_string(&response).unwrap());
        }
        Commands::DecodeAddress {
            address,
            address_stdin,
        } => {
            let effective_address = if address_stdin {
                use std::io::BufRead;
                let stdin = std::io::stdin();
                let mut line = String::new();
                stdin.lock().read_line(&mut line)?;
                let trimmed = line.trim().to_string();
                if trimmed.is_empty() {
                    return Err(anyhow!("--address-stdin set but stdin was empty"));
                }
                trimmed
            } else {
                if address.is_empty() {
                    return Err(anyhow!(
                        "--address is required (or use --address-stdin to read from stdin)"
                    ));
                }
                address
            };
            let resp = decode_unified_address(&effective_address)?;
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        Commands::UfvkAddress {
            ufvk,
            ufvk_stdin,
            diversifier,
            match_ua,
        } => {
            let effective_ufvk = if ufvk_stdin {
                use std::io::BufRead;
                let stdin = std::io::stdin();
                let mut line = String::new();
                stdin.lock().read_line(&mut line)?;
                let trimmed = line.trim().to_string();
                if trimmed.is_empty() {
                    return Err(anyhow!("--ufvk-stdin set but stdin was empty"));
                }
                trimmed
            } else {
                if ufvk.is_empty() {
                    return Err(anyhow!(
                        "--ufvk is required (or use --ufvk-stdin to read from stdin)"
                    ));
                }
                ufvk
            };
            let resp = ufvk_address_report(&effective_ufvk, diversifier, &match_ua)?;
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        Commands::Latest {
            server,
            tls,
            tls_name,
        } => {
            let server_str = server.to_string();
            let channel = if tls {
                let tls_n =
                    tls_name.unwrap_or_else(|| "lightwalletd.zcash.winbit32.com".to_string());
                let tls_cfg = tonic::transport::ClientTlsConfig::new().domain_name(tls_n);
                tonic::transport::Channel::from_shared(format!("https://{}", server_str))?
                    .tls_config(tls_cfg)?
                    .timeout(std::time::Duration::from_secs(30))
                    .connect()
                    .await?
            } else {
                tonic::transport::Channel::from_shared(format!("http://{}", server_str))?
                    .timeout(std::time::Duration::from_secs(30))
                    .connect()
                    .await?
            };
            mod lwd {
                tonic::include_proto!("cash.z.wallet.sdk.rpc");
            }
            let mut client = lwd::compact_tx_streamer_client::CompactTxStreamerClient::new(channel);
            let latest = client.get_latest_block(lwd::Empty {}).await?.into_inner();
            println!("{}", latest.height);
        }
        Commands::DumpTreeState {
            server,
            tls,
            tls_name,
            height,
        } => {
            let resp = dump_tree_state(&server, tls, tls_name, height).await?;
            println!("{}", serde_json::to_string(&resp).unwrap());
        }
        Commands::BuildPczt { request_json } => {
            // Parse JSON (either inline or from file)
            let json_str = if request_json.starts_with('@') {
                // Read from file
                let file_path = &request_json[1..];
                std::fs::read_to_string(file_path)
                    .map_err(|e| anyhow!("Failed to read request file: {}", e))?
            } else {
                request_json
            };

            let request: pczt_builder::PcztBuildRequest = serde_json::from_str(&json_str)
                .map_err(|e| anyhow!("Failed to parse request JSON: {}", e))?;

            let response = pczt_builder::build_pczt(request)?;
            println!("{}", serde_json::to_string(&response).unwrap());
        }
        Commands::ExtractTx { signed_pczt } => {
            let response = pczt_builder::extract_transaction(signed_pczt)?;
            println!("{}", serde_json::to_string(&response).unwrap());
        }
        Commands::InspectPczt { pczt } => {
            let response = pczt_builder::inspect_pczt(pczt)?;
            println!("{}", serde_json::to_string(&response).unwrap());
        }
        Commands::ApplyTransparentSignatures { request_json } => {
            let json_str = if request_json.starts_with('@') {
                let file_path = &request_json[1..];
                std::fs::read_to_string(file_path)
                    .map_err(|e| anyhow!("Failed to read request file: {}", e))?
            } else {
                request_json
            };

            let response = pczt_builder::apply_transparent_signatures(json_str)?;
            println!("{}", serde_json::to_string(&response).unwrap());
        }
        Commands::ExtractOrchardSighash { request_json } => {
            let json_str = if request_json.starts_with('@') {
                std::fs::read_to_string(&request_json[1..])
                    .map_err(|e| anyhow!("Failed to read request file: {}", e))?
            } else {
                request_json
            };

            let response = pczt_builder::extract_orchard_sighash(json_str)?;
            println!("{}", serde_json::to_string(&response).unwrap());
        }
        Commands::ApplyOrchardFrost { request_json } => {
            let json_str = if request_json.starts_with('@') {
                std::fs::read_to_string(&request_json[1..])
                    .map_err(|e| anyhow!("Failed to read request file: {}", e))?
            } else {
                request_json
            };

            let response = pczt_builder::apply_orchard_frost(json_str)?;
            println!("{}", serde_json::to_string(&response).unwrap());
        }
        Commands::ExtractSaplingSighash { request_json } => {
            let json_str = if request_json.starts_with('@') {
                std::fs::read_to_string(&request_json[1..])
                    .map_err(|e| anyhow!("Failed to read request file: {}", e))?
            } else {
                request_json
            };

            let response = pczt_builder::extract_sapling_sighash(json_str)?;
            println!("{}", serde_json::to_string(&response).unwrap());
        }
        Commands::ApplySaplingFrost { request_json } => {
            let json_str = if request_json.starts_with('@') {
                std::fs::read_to_string(&request_json[1..])
                    .map_err(|e| anyhow!("Failed to read request file: {}", e))?
            } else {
                request_json
            };

            let response = pczt_builder::apply_sapling_frost(json_str)?;
            println!("{}", serde_json::to_string(&response).unwrap());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_address::unified::{Address as UA, Encoding as _, Receiver};

    #[test]
    fn bytes_to_hex_is_lowercase_zero_padded() {
        assert_eq!(bytes_to_hex(&[0x00, 0x9a, 0xff]), "009aff");
        assert_eq!(bytes_to_hex(&[]), "");
    }

    #[test]
    fn decode_orchard_only_ua_reports_single_orchard() {
        // Use the production derivation path to mint a real, valid
        // Orchard-only UA (the listings/scanner shape) from the canonical
        // BIP-39 test vector, then decode it.
        let r = derive_ufvk_from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "mainnet", "0", "133", "32", "0", "0",
        )
        .expect("derive");
        let ua = r.unified_address.expect("ua present");
        let v = decode_unified_address(&ua).expect("decode");
        assert_eq!(v["network"], "main");
        assert_eq!(v["receiver_count"], 1);
        assert_eq!(v["has_orchard"], true);
        assert_eq!(v["has_sapling"], false);
        assert_eq!(v["has_p2pkh"], false);
    }

    #[test]
    fn decode_multi_receiver_ua_reports_all_types() {
        // Receivers in canonical ascending-typecode order
        // (P2PKH=0x00, Sapling=0x02, Orchard=0x03).
        let ua = UA::try_from_items(vec![
            Receiver::P2pkh([3u8; 20]),
            Receiver::Sapling([9u8; 43]),
            Receiver::Orchard([7u8; 43]),
        ])
        .expect("build UA");
        let encoded = ua.encode(&zcash_address::Network::Main);
        let v = decode_unified_address(&encoded).expect("decode");
        assert_eq!(v["receiver_count"], 3);
        assert_eq!(v["has_orchard"], true);
        assert_eq!(v["has_sapling"], true);
        assert_eq!(v["has_p2pkh"], true);
        assert_eq!(v["has_p2sh"], false);
        let recs = v["receivers"].as_array().unwrap();
        let p2pkh = recs.iter().find(|r| r["type"] == "p2pkh").unwrap();
        assert_eq!(p2pkh["hash160_hex"], "0303030303030303030303030303030303030303");
        assert!(p2pkh["address"].as_str().unwrap().starts_with("t1"));
    }

    #[test]
    fn taddr_encodes_known_registry_vector() {
        // hash160 of the live registry's transparent receiver → t1… ,
        // cross-checked against an independent base58check implementation.
        let h = hex::decode("9378b1daf15b7a1f434046a41be35890fa41f29b").unwrap();
        assert_eq!(
            taddr_from_hash160(&h, zcash_address::Network::Main, false),
            "t1XKMvZ1WSthL8tYJnG1Qa7MoSQZmqoX4Zt"
        );
    }

    #[test]
    fn decode_rejects_non_unified_address() {
        assert!(decode_unified_address("not-a-unified-address").is_err());
    }

    #[test]
    fn ufvk_address_matches_its_own_ua() {
        // Derive a real UFVK + UA from the canonical test vector, then prove
        // the UFVK's div-0 Orchard receiver equals the UA's Orchard receiver,
        // and that --match-ua locates it at diversifier 0.
        let r = derive_ufvk_from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "mainnet", "0", "133", "32", "0", "0",
        )
        .expect("derive");
        let ufvk = r.ufvk;
        let ua = r.unified_address.expect("ua present");

        let derived = ufvk_address_report(&ufvk, 0, "").expect("derive report");
        let ua_orchard = bytes_to_hex(&orchard_receiver_of_ua(&ua).expect("ua orchard"));
        assert_eq!(derived["orchard_receiver_hex"], ua_orchard);

        let matched = ufvk_address_report(&ufvk, 0, &ua).expect("match report");
        assert_eq!(matched["matches"], true);
        assert_eq!(matched["matched_diversifier"], 0);
    }

    #[test]
    fn ufvk_address_rejects_unrelated_ua() {
        // A UFVK should NOT match a UA whose Orchard receiver it does not own.
        let r = derive_ufvk_from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "mainnet", "0", "133", "32", "0", "0",
        )
        .expect("derive");
        let foreign_ua = UA::try_from_items(vec![Receiver::Orchard([7u8; 43])])
            .expect("build UA")
            .encode(&zcash_address::Network::Main);
        let report = ufvk_address_report(&r.ufvk, 0, &foreign_ua).expect("report");
        assert_eq!(report["matches"], false);
    }
}
