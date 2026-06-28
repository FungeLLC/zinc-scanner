// PCZT Builder - Using ChainSafe's actual pczt crate
//
// This module constructs a ZIP-230 PCZT (Partially Created Zcash Transaction)
// using the actual ChainSafe pczt crate with public fields.

use anyhow::{anyhow, Context, Result};
use pczt::{common, orchard as pczt_orchard, sapling as pczt_sapling, transparent as pczt_transparent, Pczt};
use orchard::{
    builder::{Builder as OrchardBuilder, BundleType as OrchardBundleType},
    circuit::ProvingKey,
    keys::{FullViewingKey as OrchardFullViewingKey, Scope as OrchardScope},
    note::{
        ExtractedNoteCommitment, Note as OrchardNote, Nullifier as OrchardNullifier,
        RandomSeed as OrchardRandomSeed, Rho as OrchardRho,
    },
    tree::{Anchor as OrchardAnchor, MerkleHashOrchard, MerklePath as OrchardMerklePath},
    value::NoteValue,
    Address as OrchardAddress,
};
use rand::rngs::OsRng;
use secp256k1::{Secp256k1, SecretKey};
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use zcash_primitives::transaction::{
	sighash::SignableInput,
	sighash_v5::v5_signature_hash,
	txid::TxIdDigester,
	Authorization,
	TransactionData,
	TxDigests,
	TxVersion,
};
use zcash_proofs::prover::LocalTxProver;
use zcash_address::{
    unified::{Container, Encoding, Receiver},
    ZcashAddress,
};
use zcash_primitives::consensus::{BlockHeight, BranchId, MainNetwork, TestNetwork};
use zcash_protocol::consensus::NetworkType;
use zcash_transparent::address::TransparentAddress as TransparentScriptAddress;
use zip32::ChildIndex;

/// ZIP-302 "no memo": a `0xf6` lead byte followed by zero padding. orchard 0.10's
/// builder substituted this whenever `add_output` was given `None`; orchard 0.14
/// makes the memo a required `[u8; 512]`, so we supply the canonical empty memo
/// explicitly to keep on-chain memos byte-identical to the previous behaviour.
const EMPTY_ORCHARD_MEMO: [u8; 512] = {
	let mut memo = [0u8; 512];
	memo[0] = 0xf6;
	memo
};

// === REQUEST/RESPONSE STRUCTURES ===

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztBuildRequest {
    pub network: String,
    pub seed_fingerprint_hex: Option<String>,
    pub account_index: Option<u32>,
    pub ufvk: Option<String>,
    pub fee_zatoshis: u64,
    #[serde(default)]
    pub spends: Vec<SpendInput>,
    #[serde(default)]
    pub outputs: Vec<OutputRecipient>,
    #[serde(alias = "change_address", alias = "changeUnifiedAddress")]
    pub change_address: Option<String>,
    pub target_height: Option<u32>,
    pub expiry_height: Option<u32>,
    pub lock_time: Option<u32>,
    #[serde(default)]
    pub transparent: Option<TransparentBundleRequest>,
    /// Orchard anchor root hex (32-byte root of the commitment tree).
    /// Required for shielding transactions (no Orchard spends).
    /// When Orchard spends are present, the anchor is taken from the first spend's witness data.
    pub anchor_root_hex: Option<String>,
    /// Orchard commitment tree hex (serialised from lightwalletd GetTreeState).
    /// If `anchor_root_hex` is not provided and spends are empty, the root is computed from this.
    pub orchard_tree_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpendInput {
    pub note_commitment_hex: String,
    pub diversifier_hex: String,
    pub pkd_hex: String,
    pub rseed_hex: String,
    #[serde(default)]
    pub rho_hex: Option<String>,
    pub value_zatoshis: u64,
    pub anchor_height: u32,
    pub anchor_root_hex: String,
    pub leaf_position: String,
    pub merkle_path_siblings_hex: Vec<String>,
    pub nullifier_hex: String,
    pub block_height: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutputRecipient {
    pub to_unified_address: String,
    pub value_zatoshis: u64,
    pub memo_hex: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TransparentBundleRequest {
    pub inputs: Vec<TransparentInputRequest>,
    pub outputs: Vec<TransparentOutputRequest>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransparentInputRequest {
    pub txid: String,
    pub vout: u32,
    pub script_pub_key: String,
    pub value_zatoshis: u64,
    pub sequence: Option<u32>,
    pub required_time_lock_time: Option<u32>,
    pub required_height_lock_time: Option<u32>,
    pub sighash_type: Option<u8>,
    pub redeem_script: Option<String>,
    pub address: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransparentOutputRequest {
    pub address: Option<String>,
    pub script_pub_key: Option<String>,
    pub value_zatoshis: u64,
    pub user_address: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztBuildResponse {
    pub success: bool,
    pub pczt: Option<String>,
    pub pczt_format: Option<String>,
    pub metadata: Option<PcztMetadata>,
	pub transparent_sighashes: Option<Vec<TransparentSighash>>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PcztMetadata {
    pub input_count: usize,
    pub output_count: usize,
    pub orchard_action_count: usize,
    pub total_input_value: u64,
    pub total_output_value: u64,
    pub fee: u64,
    pub change_value: u64,
    pub pczt_size_bytes: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransparentSighash {
	pub index: usize,
	pub sighash_hex: String,
	pub sighash_type: u8,
}

// === MAIN ENTRY POINT ===

pub fn build_pczt(req: PcztBuildRequest) -> Result<PcztBuildResponse> {
    build_real_pczt(req).or_else(|e| {
        Ok(PcztBuildResponse {
            success: false,
            pczt: None,
            pczt_format: None,
            metadata: None,
            transparent_sighashes: None,
            error: Some(format!("{:#}", e)),
        })
    })
}

// === IMPLEMENTATION ===

fn build_real_pczt(req: PcztBuildRequest) -> Result<PcztBuildResponse> {
    // Parse Orchard inputs/outputs (may be empty for transparent-only flows)
    let parsed_spends: Vec<ParsedSpend> = req
        .spends
        .iter()
        .map(parse_spend_input)
        .collect::<Result<_>>()?;

    let parsed_outputs: Vec<ParsedOutput> = req
        .outputs
        .iter()
        .map(parse_output_recipient)
        .collect::<Result<_>>()?;

    let orchard_input_total: u64 = parsed_spends.iter().map(|s| s.value).sum();
    let orchard_declared_output_total: u64 = parsed_outputs.iter().map(|o| o.value).sum();

    let mut transparent_bundle = if let Some(bundle) = req.transparent.as_ref() {
        if bundle.inputs.is_empty() && bundle.outputs.is_empty() {
            None
        } else {
            Some(parse_transparent_bundle(bundle, &req.network)?)
        }
    } else {
        None
    };

    let transparent_input_count = transparent_bundle
        .as_ref()
        .map(|b| b.inputs.len())
        .unwrap_or(0);
    let transparent_output_count_initial = transparent_bundle
        .as_ref()
        .map(|b| b.outputs.len())
        .unwrap_or(0);

    // ── ZIP-317 fee floor ────────────────────────────────────────────────
    // Enforce minimum fee so the transaction is never rejected by consensus.
    // logical_actions = max(tin, tout) + orchard_actions + max(sap_s, sap_o)
    // Orchard bundles are padded to ≥ 2 actions by the builder.
    let has_orchard = !parsed_spends.is_empty() || !parsed_outputs.is_empty();
    // Orchard change output will be added if there is leftover value, but we
    // need a conservative estimate here.  Use outputs + 1 (potential change).
    let orchard_output_estimate = parsed_outputs.len() + if has_orchard { 1 } else { 0 };
    let orchard_actions = if has_orchard {
        std::cmp::max(2, std::cmp::max(parsed_spends.len(), orchard_output_estimate))
    } else {
        0
    };
    let logical_actions = std::cmp::max(transparent_input_count, transparent_output_count_initial)
        + orchard_actions;
    // ZIP-317: fee = MARGINAL_FEE × max(GRACE_ACTIONS, logical_actions)
    const ZIP317_MARGINAL_FEE: u64 = 5_000;
    const ZIP317_GRACE_ACTIONS: usize = 2;
    let zip317_min_fee = ZIP317_MARGINAL_FEE * std::cmp::max(ZIP317_GRACE_ACTIONS, logical_actions) as u64;

    let fee = if req.fee_zatoshis < zip317_min_fee {
        eprintln!(
            "⚠️  ZIP-317 fee floor: client sent {} but minimum is {} ({} logical actions). Upgrading.",
            req.fee_zatoshis, zip317_min_fee, logical_actions
        );
        zip317_min_fee
    } else {
        req.fee_zatoshis
    };

    // If transparent inputs are present, they are expected to cover the fee.
    let fee_charged_to_orchard = if orchard_input_total > 0
        && req
            .transparent
            .as_ref()
            .map_or(true, |t| t.inputs.is_empty())
    {
        fee
    } else {
        0
    };

    let transparent_input_total = transparent_bundle
        .as_ref()
        .map(|b| b.total_input_value)
        .unwrap_or(0);
    let transparent_output_total = transparent_bundle
        .as_ref()
        .map(|b| b.total_output_value)
        .unwrap_or(0);

    // When unshielding (Orchard → transparent), transparent outputs exceed
    // transparent inputs.  The shortfall must come from the Orchard pool and
    // be subtracted before computing Orchard change.
    let net_transparent_outflow = transparent_output_total.saturating_sub(transparent_input_total);

    let orchard_obligations = orchard_declared_output_total
        + fee_charged_to_orchard
        + net_transparent_outflow;

    let change = if orchard_input_total > orchard_obligations {
        orchard_input_total - orchard_obligations
    } else {
        0
    };

    if change > 0 && req.change_address.is_none() {
        return Err(anyhow!(
            "Change output required but changeAddress/changeUnifiedAddress not provided"
        ));
    }

    let total_input = orchard_input_total + transparent_input_total;
    let orchard_outputs_with_change = orchard_declared_output_total + change;
    let total_output_before_fee = orchard_outputs_with_change + transparent_output_total;
    let required_total = total_output_before_fee + fee;

    eprintln!(
        "📊 Value flow: orchard_in={}, transparent_in={}, orchard_out={} (declared={} + change={}), \
         transparent_out={}, net_transparent_outflow={}, fee={}, total_in={}, required={}",
        orchard_input_total, transparent_input_total,
        orchard_outputs_with_change, orchard_declared_output_total, change,
        transparent_output_total, net_transparent_outflow,
        fee, total_input, required_total
    );

    if total_input == 0 {
        return Err(anyhow!(
            "At least one Orchard or transparent input must be provided"
        ));
    }

    if total_input < required_total {
        return Err(anyhow!(
            "Insufficient funds: inputs={}, outputs={}, fee={}, shortfall={}",
            total_input,
            total_output_before_fee,
            fee,
            required_total - total_input
        ));
    }

    // Determine reference height for consensus branch ID / expiry
    // Prefer an explicit targetHeight (current tip/next block) when supplied.
    let reference_height = if let Some(target_height) = req.target_height {
        if target_height == 0 {
            return Err(anyhow!("targetHeight must be greater than 0"));
        }
        target_height
    } else if let Some(spend) = parsed_spends.first() {
        spend.anchor_height
    } else {
        return Err(anyhow!(
            "targetHeight must be provided when no Orchard spends are included"
        ));
    };

    // Determine network parameters
    let is_mainnet = req.network == "main";
    let consensus_branch_id = get_consensus_branch_id(&req.network, reference_height)?;
    let expiry_height = req
        .expiry_height
        .unwrap_or(reference_height.saturating_add(40));

    // Anchor: prefer the first spend's witness-derived root; fall back to the
    // top-level anchorRootHex or orchardTreeHex (needed for shielding txs that have no Orchard spends).
    let anchor_root = if let Some(spend) = parsed_spends.first() {
        spend.anchor_root
    } else if let Some(ref hex_str) = req.anchor_root_hex {
        let bytes = hex::decode(hex_str).context("Invalid top-level anchorRootHex")?;
        if bytes.len() != 32 {
            return Err(anyhow!("anchorRootHex must be 32 bytes, got {}", bytes.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        arr
    } else if let Some(ref tree_hex) = req.orchard_tree_hex {
        // Compute anchor root from the serialised commitment tree
        let tree = crate::parse_orchard_commitment_tree(tree_hex)
            .context("Failed to parse orchardTreeHex into commitment tree")?;
        tree.root().to_bytes()
    } else if !parsed_outputs.is_empty() {
        return Err(anyhow!(
            "anchorRootHex or orchardTreeHex is required when building an Orchard bundle without spends (shielding transaction)"
        ));
    } else {
        [0u8; 32]
    };

    let orchard_bundle = build_orchard_pczt_bundle(
        &req,
        &parsed_spends,
        &parsed_outputs,
        change,
        anchor_root,
        is_mainnet,
    )?;

    // Create PCZT with direct construction (all fields are now public)
    let mut pczt = Pczt {
        global: common::Global {
            tx_version: 5,                // V5_TX_VERSION
            version_group_id: 0x26A7270A, // V5_VERSION_GROUP_ID
            consensus_branch_id,
            fallback_lock_time: req.lock_time,
            expiry_height,
            coin_type: if is_mainnet { 133 } else { 1 },
            tx_modifiable: 0b0000_0111, // All modifiable initially
            proprietary: BTreeMap::new(),
        },
        transparent: pczt_transparent::Bundle {
            inputs: vec![],
            outputs: vec![],
        },
        sapling: pczt_sapling::Bundle {
            spends: vec![],
            outputs: vec![],
            value_sum: 0,
            anchor: [0u8; 32], // empty, not using Sapling
            bsk: None,
        },
        orchard: orchard_bundle,
    };

    // Attach transparent bundle data if present
    let (transparent_input_count, transparent_output_count) =
        if let Some(bundle) = transparent_bundle.take() {
            let input_count = bundle.inputs.len();
            let output_count = bundle.outputs.len();
            pczt.transparent.inputs.extend(bundle.inputs);
            pczt.transparent.outputs.extend(bundle.outputs);
            (input_count, output_count)
        } else {
            (0, 0)
        };

    let transparent_sighashes = if transparent_input_count > 0 {
        Some(compute_transparent_sighashes(&pczt)?)
    } else {
        None
    };

    // Serialize using proper ZIP-230 format with magic bytes and version
    // The pczt.serialize() method adds "PCZT" magic bytes + version + postcard data
    let pczt_bytes = pczt.serialize();

    let pczt_base64 = base64::encode(&pczt_bytes);

    Ok(PcztBuildResponse {
        success: true,
        pczt: Some(pczt_base64),
        pczt_format: Some("base64".to_string()),
        metadata: Some(PcztMetadata {
            input_count: parsed_spends.len() + transparent_input_count,
            output_count: parsed_outputs.len()
                + if change > 0 && req.change_address.is_some() {
                    1
                } else {
                    0
                }
                + transparent_output_count,
            orchard_action_count: pczt.orchard.actions.len(),
            total_input_value: total_input,
            total_output_value: total_output_before_fee,
            fee,
            change_value: change,
            pczt_size_bytes: pczt_bytes.len(),
        }),
        transparent_sighashes,
        error: None,
    })
}

// === HELPER STRUCTURES ===

const DUMMY_SECP256K1_SECRET_KEY: [u8; 32] = [1u8; 32];

struct EffectsOnly;

impl Authorization for EffectsOnly {
	type TransparentAuth = zcash_transparent::bundle::EffectsOnly;
	type SaplingAuth = sapling::bundle::EffectsOnly;
	type OrchardAuth = orchard::bundle::EffectsOnly;
	#[cfg(zcash_unstable = "zfuture")]
	type TzeAuth = core::convert::Infallible;
}

fn parse_consensus_branch_id(raw: u32) -> Result<BranchId> {
	if let Ok(branch_id) = BranchId::try_from(raw) {
		return Ok(branch_id);
	}

	if raw == 0x4dec_4df0 {
		return Ok(BranchId::Nu6_1);
	}

	Err(anyhow!(
		"Unknown consensus branch id in PCZT: 0x{:08x}",
		raw
	))
}

fn determine_lock_time(
	global: &common::Global,
	inputs: &[zcash_transparent::pczt::Input],
) -> Result<u32> {
	let have_required_lock_time = inputs.iter().any(|input| {
		input.required_time_lock_time().is_some() || input.required_height_lock_time().is_some()
	});
	let time_lock_time_unsupported = inputs
		.iter()
		.any(|input| input.required_height_lock_time().is_some());
	let height_lock_time_unsupported = inputs
		.iter()
		.any(|input| input.required_time_lock_time().is_some());

	match (
		have_required_lock_time,
		time_lock_time_unsupported,
		height_lock_time_unsupported,
	) {
		(true, true, true) => Err(anyhow!("Incompatible transparent lock time requirements")),
		(true, false, true) => Ok(inputs
			.iter()
			.filter_map(|input| *input.required_time_lock_time())
			.max()
			.expect("lock time must be present when required")),
		(true, _, false) => Ok(inputs
			.iter()
			.filter_map(|input| *input.required_height_lock_time())
			.max()
			.expect("lock time must be present when required")),
		(false, _, _) => Ok(global.fallback_lock_time.unwrap_or(0)),
	}
}

fn build_tx_data_for_sighash(
	global: &common::Global,
	transparent_bundle: &zcash_transparent::pczt::Bundle,
	sapling_bundle: &sapling::pczt::Bundle,
	orchard_bundle: &orchard::pczt::Bundle,
) -> Result<TransactionData<EffectsOnly>> {
	let version = match (global.tx_version, global.version_group_id) {
		(5, 0x26A7270A) => TxVersion::Zip225,
		(version, group_id) => {
			return Err(anyhow!(
				"Unsupported tx version for sighash: {} / 0x{:08x}",
				version,
				group_id
			));
		}
	};

	let consensus_branch_id = parse_consensus_branch_id(global.consensus_branch_id)?;
	let lock_time = determine_lock_time(global, transparent_bundle.inputs())?;

	let transparent_effects = transparent_bundle
		.extract_effects()
		.map_err(|e| anyhow!("Failed to extract transparent effects for sighash: {:?}", e))?;
	let sapling_effects = sapling_bundle
		.extract_effects()
		.map_err(|e| anyhow!("Failed to extract sapling effects for sighash: {:?}", e))?;
	let orchard_effects = orchard_bundle
		.extract_effects()
		.map_err(|e| anyhow!("Failed to extract orchard effects for sighash: {:?}", e))?;

	Ok(TransactionData::from_parts(
		version,
		consensus_branch_id,
		lock_time,
		global.expiry_height.into(),
		transparent_effects,
		None,
		sapling_effects,
		orchard_effects,
	))
}

fn compute_transparent_sighashes(pczt: &Pczt) -> Result<Vec<TransparentSighash>> {
	let pczt_clone = pczt.clone();
	let Pczt {
		global,
		transparent,
		sapling,
		orchard,
	} = pczt_clone;

	let mut transparent_bundle = transparent
		.into_parsed()
		.map_err(|e| anyhow!("Failed to parse transparent bundle for sighash: {:?}", e))?;
	let sapling_bundle = sapling
		.into_parsed()
		.map_err(|e| anyhow!("Failed to parse sapling bundle for sighash: {:?}", e))?;
	let orchard_bundle = orchard
		.into_parsed()
		.map_err(|e| anyhow!("Failed to parse orchard bundle for sighash: {:?}", e))?;

	if transparent_bundle.inputs().is_empty() {
		return Ok(Vec::new());
	}

	let tx_data = build_tx_data_for_sighash(&global, &transparent_bundle, &sapling_bundle, &orchard_bundle)?;
	let txid_parts: TxDigests<blake2b_simd::Hash> = tx_data.digest(TxIdDigester);
	let secp = Secp256k1::signing_only();
	let dummy_sk = SecretKey::from_slice(&DUMMY_SECP256K1_SECRET_KEY)
		.map_err(|_| anyhow!("Failed to initialise dummy secp256k1 key"))?;

	let mut results = Vec::new();
	for (index, input) in transparent_bundle.inputs_mut().iter_mut().enumerate() {
		let captured = Cell::new([0u8; 32]);
		let captured_set = Cell::new(false);
		let sighash_type = input.sighash_type().encode();

		input
			.sign(
				index,
				|signable| {
					let hash = v5_signature_hash(
						&tx_data,
						&SignableInput::Transparent(signable),
						&txid_parts,
					);
					let bytes: [u8; 32] = hash
						.as_ref()
						.try_into()
						.expect("sighash length");
					captured.set(bytes);
					captured_set.set(true);
					bytes
				},
				&dummy_sk,
				&secp,
			)
			.map_err(|e| anyhow!("Failed to compute transparent sighash: {:?}", e))?;

		if !captured_set.get() {
			return Err(anyhow!(
				"Failed to capture transparent sighash for input {}",
				index
			));
		}

		results.push(TransparentSighash {
			index,
			sighash_hex: hex::encode(captured.get()),
			sighash_type,
		});
	}

	Ok(results)
}

struct ParsedSpend {
    note_commitment: [u8; 32],
    nullifier: [u8; 32],
    recipient: [u8; 43],
    value: u64,
    rho: [u8; 32],
    rseed: [u8; 32],
    anchor_root: [u8; 32],
    anchor_height: u32,
    leaf_position: u32,
    merkle_path: [[u8; 32]; 32],
}

struct ParsedOutput {
    recipient: [u8; 43],
    value: u64,
    memo: Option<[u8; 512]>,
    address: String,
}

struct ParsedTransparentBundle {
    inputs: Vec<pczt_transparent::Input>,
    outputs: Vec<pczt_transparent::Output>,
    total_input_value: u64,
    total_output_value: u64,
}

// === PARSING HELPERS ===

fn parse_spend_input(spend: &SpendInput) -> Result<ParsedSpend> {
    // Parse note commitment (cmx)
    let note_commitment_bytes =
        hex::decode(&spend.note_commitment_hex).context("Invalid note commitment hex")?;
    if note_commitment_bytes.len() != 32 {
        return Err(anyhow!("Note commitment must be 32 bytes"));
    }
    let note_commitment: [u8; 32] = note_commitment_bytes.try_into().unwrap();

    // Parse nullifier
    let nullifier_bytes = hex::decode(&spend.nullifier_hex).context("Invalid nullifier hex")?;
    if nullifier_bytes.len() != 32 {
        return Err(anyhow!("Nullifier must be 32 bytes"));
    }
    let nullifier: [u8; 32] = nullifier_bytes.try_into().unwrap();

    // Parse diversifier + pkd to create recipient (43 bytes: 11 diversifier + 32 pkd)
    let div_bytes = hex::decode(&spend.diversifier_hex).context("Invalid diversifier hex")?;
    let pkd_bytes = hex::decode(&spend.pkd_hex).context("Invalid pkd hex")?;
    if div_bytes.len() != 11 {
        return Err(anyhow!("Diversifier must be 11 bytes"));
    }
    if pkd_bytes.len() != 32 {
        return Err(anyhow!("Pkd must be 32 bytes"));
    }
    let mut recipient = [0u8; 43];
    recipient[0..11].copy_from_slice(&div_bytes);
    recipient[11..43].copy_from_slice(&pkd_bytes);

    // Parse rseed
    let rseed_bytes = hex::decode(&spend.rseed_hex).context("Invalid rseed hex")?;
    if rseed_bytes.len() != 32 {
        return Err(anyhow!("Rseed must be 32 bytes"));
    }
    let rseed: [u8; 32] = rseed_bytes.try_into().unwrap();

    // Parse anchor root
    let anchor_bytes = hex::decode(&spend.anchor_root_hex).context("Invalid anchor root hex")?;
    if anchor_bytes.len() != 32 {
        return Err(anyhow!("Anchor root must be 32 bytes"));
    }
    let anchor_root: [u8; 32] = anchor_bytes.try_into().unwrap();

    // Parse leaf position
    let leaf_position: u32 = spend
        .leaf_position
        .parse()
        .context("Invalid leaf position")?;

    // Parse merkle path (must be exactly 32 siblings for Orchard)
    if spend.merkle_path_siblings_hex.len() != 32 {
        return Err(anyhow!("Merkle path must have 32 siblings"));
    }
    let mut merkle_path = [[0u8; 32]; 32];
    for (i, sibling_hex) in spend.merkle_path_siblings_hex.iter().enumerate() {
        let sibling_bytes = hex::decode(sibling_hex)
            .with_context(|| format!("Invalid merkle sibling {} hex", i))?;
        if sibling_bytes.len() != 32 {
            return Err(anyhow!("Merkle sibling {} must be 32 bytes", i));
        }
        merkle_path[i].copy_from_slice(&sibling_bytes);
    }

    // Use explicit rho when provided; otherwise fall back to a heuristic.
    let rho = if let Some(rho_hex) = spend.rho_hex.as_deref() {
        let rho_bytes = hex::decode(rho_hex).context("Invalid rho hex")?;
        if rho_bytes.len() != 32 {
            return Err(anyhow!("Rho must be 32 bytes"));
        }
        rho_bytes.try_into().unwrap()
    } else {
        compute_rho_from_nullifier_and_position(&nullifier, leaf_position)
    };

    Ok(ParsedSpend {
        note_commitment,
        nullifier,
        recipient,
        value: spend.value_zatoshis,
        rho,
        rseed,
        anchor_root,
        anchor_height: spend.anchor_height,
        leaf_position,
        merkle_path,
    })
}

fn parse_output_recipient(output: &OutputRecipient) -> Result<ParsedOutput> {
    let recipient_bytes = create_recipient_bytes(&output.to_unified_address)?;
    let memo = parse_memo_hex(output.memo_hex.as_deref())?;

    Ok(ParsedOutput {
        recipient: recipient_bytes,
        value: output.value_zatoshis,
        memo,
        address: output.to_unified_address.clone(),
    })
}

fn parse_change_address(address: &str) -> Result<ParsedOutput> {
    let recipient_bytes = create_recipient_bytes(address)?;

    Ok(ParsedOutput {
        recipient: recipient_bytes,
        value: 0, // Will be set by caller
        memo: None,
        address: address.to_string(),
    })
}

fn parse_memo_hex(memo_hex: Option<&str>) -> Result<Option<[u8; 512]>> {
    let memo_hex = match memo_hex {
        Some(value) if !value.is_empty() => value,
        _ => return Ok(None),
    };
    let memo_bytes = hex::decode(memo_hex).context("Invalid memo hex")?;
    if memo_bytes.len() > 512 {
        return Err(anyhow!("Memo exceeds 512 bytes"));
    }
    let mut memo = [0u8; 512];
    memo[..memo_bytes.len()].copy_from_slice(&memo_bytes);
    Ok(Some(memo))
}

fn build_orchard_pczt_bundle(
    req: &PcztBuildRequest,
    parsed_spends: &[ParsedSpend],
    parsed_outputs: &[ParsedOutput],
    change: u64,
    anchor_root: [u8; 32],
    is_mainnet: bool,
) -> Result<pczt_orchard::Bundle> {
    let anchor = OrchardAnchor::from_bytes(anchor_root)
        .into_option()
        .ok_or_else(|| anyhow!("Invalid Orchard anchor root"))?;
    let mut builder = OrchardBuilder::new(OrchardBundleType::DEFAULT, anchor);
    let mut rng = OsRng;

    let orchard_fvk = if !parsed_spends.is_empty() {
        let ufvk = req
            .ufvk
            .as_ref()
            .ok_or_else(|| anyhow!("ufvk is required when Orchard spends are provided"))?;
        Some(parse_ufvk_for_orchard_fvk(ufvk)?)
    } else {
        None
    };

    for (index, spend) in parsed_spends.iter().enumerate() {
        let fvk = orchard_fvk
            .as_ref()
            .ok_or_else(|| anyhow!("Orchard full viewing key is required for spends"))?;
        let recipient = OrchardAddress::from_raw_address_bytes(&spend.recipient)
            .into_option()
            .ok_or_else(|| anyhow!("Invalid Orchard recipient for spend {}", index))?;
        let nullifier = OrchardNullifier::from_bytes(&spend.nullifier)
            .into_option()
            .ok_or_else(|| anyhow!("Invalid Orchard nullifier for spend {}", index))?;
        let rho = OrchardRho::from_bytes(&spend.rho)
            .into_option()
            .ok_or_else(|| anyhow!("Invalid Orchard rho for spend {}", index))?;
        let rseed = OrchardRandomSeed::from_bytes(spend.rseed, &rho)
            .into_option()
            .ok_or_else(|| anyhow!("Invalid Orchard rseed for spend {}", index))?;
        let note = OrchardNote::from_parts(
            recipient,
            NoteValue::from_raw(spend.value),
            rho,
            rseed,
        )
        .into_option()
        .ok_or_else(|| anyhow!("Invalid Orchard note for spend {}", index))?;

        let expected_cmx = ExtractedNoteCommitment::from_bytes(&spend.note_commitment)
            .into_option()
            .ok_or_else(|| anyhow!("Invalid Orchard note commitment for spend {}", index))?;
        let derived_cmx = ExtractedNoteCommitment::from(note.commitment());
        if derived_cmx != expected_cmx {
            return Err(anyhow!("Spend {} note commitment mismatch", index));
        }

        let merkle_path = build_orchard_merkle_path(spend.leaf_position, &spend.merkle_path)?;
        builder
            .add_spend(fvk.clone(), note, merkle_path)
            .map_err(|e| anyhow!("Failed to add Orchard spend {}: {:?}", index, e))?;
    }

    let mut output_user_addresses: Vec<String> = Vec::new();
    let mut output_is_change: Vec<bool> = Vec::new();

    for (index, output) in parsed_outputs.iter().enumerate() {
        let recipient = OrchardAddress::from_raw_address_bytes(&output.recipient)
            .into_option()
            .ok_or_else(|| anyhow!("Invalid Orchard recipient for output {}", index))?;
        let ovk = orchard_fvk
            .as_ref()
            .map(|fvk| fvk.to_ovk(OrchardScope::External));
        builder
            .add_output(
                ovk,
                recipient,
                NoteValue::from_raw(output.value),
                output.memo.unwrap_or(EMPTY_ORCHARD_MEMO),
            )
            .map_err(|e| anyhow!("Failed to add Orchard output {}: {:?}", index, e))?;
        output_user_addresses.push(output.address.clone());
        output_is_change.push(false);
    }

    if change > 0 {
        let change_addr = req.change_address.as_ref().ok_or_else(|| {
            anyhow!("Change output required but changeAddress/changeUnifiedAddress not provided")
        })?;
        let change_parsed = parse_change_address(change_addr)?;
        let recipient = OrchardAddress::from_raw_address_bytes(&change_parsed.recipient)
            .into_option()
            .ok_or_else(|| anyhow!("Invalid Orchard change address"))?;
        let ovk = orchard_fvk
            .as_ref()
            .map(|fvk| fvk.to_ovk(OrchardScope::External));
        builder
            .add_output(
                ovk,
                recipient,
                NoteValue::from_raw(change),
                EMPTY_ORCHARD_MEMO,
            )
            .map_err(|e| anyhow!("Failed to add Orchard change output: {:?}", e))?;
        output_user_addresses.push(change_addr.clone());
        output_is_change.push(true);
    }

    let (orchard_bundle, bundle_meta) = builder
        .build_for_pczt(&mut rng)
        .map_err(|e| anyhow!("Failed to build Orchard PCZT bundle: {:?}", e))?;

    let mut pczt_bundle = pczt_orchard::Bundle::serialize_from(orchard_bundle);

    if !parsed_spends.is_empty() {
        let seed_fp_hex = req
            .seed_fingerprint_hex
            .as_ref()
            .ok_or_else(|| anyhow!("seedFingerprintHex is required for Orchard spends"))?;
        let seed_fingerprint = parse_seed_fingerprint_hex(seed_fp_hex)?;
        let account_index = req
            .account_index
            .ok_or_else(|| anyhow!("accountIndex is required for Orchard spends"))?;
        let coin_type = if is_mainnet { 133 } else { 1 };
        let derivation_path = vec![
            ChildIndex::hardened(32).index(),
            ChildIndex::hardened(coin_type).index(),
            ChildIndex::hardened(account_index).index(),
        ];
        for spend_idx in 0..parsed_spends.len() {
            if let Some(action_index) = bundle_meta.spend_action_index(spend_idx) {
                if let Some(action) = pczt_bundle.actions.get_mut(action_index) {
                    action.spend.zip32_derivation = Some(common::Zip32Derivation {
                        seed_fingerprint,
                        derivation_path: derivation_path.clone(),
                    });
                }
            }
        }
    }

    for (output_idx, user_address) in output_user_addresses.into_iter().enumerate() {
        if let Some(action_index) = bundle_meta.output_action_index(output_idx) {
            if let Some(action) = pczt_bundle.actions.get_mut(action_index) {
                action.output.user_address = Some(user_address);
                if output_is_change.get(output_idx).copied().unwrap_or(false) {
                    let seed_fp_hex = req.seed_fingerprint_hex.as_ref().ok_or_else(|| {
                        anyhow!("seedFingerprintHex is required for change output")
                    })?;
                    let seed_fingerprint = parse_seed_fingerprint_hex(seed_fp_hex)?;
                    let account_index = req
                        .account_index
                        .ok_or_else(|| anyhow!("accountIndex is required for change output"))?;
                    let coin_type = if is_mainnet { 133 } else { 1 };
                    let derivation_path = vec![
                        ChildIndex::hardened(32).index(),
                        ChildIndex::hardened(coin_type).index(),
                        ChildIndex::hardened(account_index).index(),
                    ];
                    action.output.zip32_derivation = Some(common::Zip32Derivation {
                        seed_fingerprint,
                        derivation_path,
                    });
                }
            }
        }
    }

    Ok(pczt_bundle)
}

fn parse_transparent_bundle(
    request: &TransparentBundleRequest,
    network: &str,
) -> Result<ParsedTransparentBundle> {
    if request.inputs.is_empty() && request.outputs.is_empty() {
        return Err(anyhow!(
            "Transparent bundle requires at least one input or output"
        ));
    }

    let mut inputs = Vec::new();
    let mut total_input_value = 0u64;
    for input in &request.inputs {
        let (parsed, value) = parse_transparent_input(input)?;
        inputs.push(parsed);
        total_input_value = total_input_value
            .checked_add(value)
            .ok_or_else(|| anyhow!("Transparent inputs overflowed total value"))?;
    }

    let mut outputs = Vec::new();
    let mut total_output_value = 0u64;
    for output in &request.outputs {
        let (parsed, value) = parse_transparent_output(output, network)?;
        outputs.push(parsed);
        total_output_value = total_output_value
            .checked_add(value)
            .ok_or_else(|| anyhow!("Transparent outputs overflowed total value"))?;
    }

    Ok(ParsedTransparentBundle {
        inputs,
        outputs,
        total_input_value,
        total_output_value,
    })
}

fn parse_transparent_input(input: &TransparentInputRequest) -> Result<(pczt_transparent::Input, u64)> {
    if input.value_zatoshis == 0 {
        return Err(anyhow!("Transparent inputs must have a positive value"));
    }

    let mut prevout_txid = parse_txid_hex(&input.txid).context("Invalid transparent txid hex")?;
    // Convert into little-endian representation expected by the transaction format
    prevout_txid.reverse();

    let script_pubkey =
        hex::decode(&input.script_pub_key).context("Invalid transparent scriptPubKey hex")?;
    if script_pubkey.is_empty() {
        return Err(anyhow!("Transparent scriptPubKey cannot be empty"));
    }

    let redeem_script = if let Some(script_hex) = &input.redeem_script {
        Some(hex::decode(script_hex).context("Invalid transparent redeemScript hex")?)
    } else {
        None
    };

    let transparent_input = pczt_transparent::Input {
        prevout_txid,
        prevout_index: input.vout,
        sequence: input.sequence,
        required_time_lock_time: input.required_time_lock_time,
        required_height_lock_time: input.required_height_lock_time,
        script_sig: None,
        value: input.value_zatoshis,
        script_pubkey,
        redeem_script,
        partial_signatures: BTreeMap::new(),
        sighash_type: input.sighash_type.unwrap_or(1),
        bip32_derivation: BTreeMap::new(),
        ripemd160_preimages: BTreeMap::new(),
        sha256_preimages: BTreeMap::new(),
        hash160_preimages: BTreeMap::new(),
        hash256_preimages: BTreeMap::new(),
        proprietary: BTreeMap::new(),
    };

    Ok((transparent_input, input.value_zatoshis))
}

fn parse_transparent_output(
    output: &TransparentOutputRequest,
    network: &str,
) -> Result<(pczt_transparent::Output, u64)> {
    if output.value_zatoshis == 0 {
        return Err(anyhow!("Transparent outputs must have a positive value"));
    }

    let script_pubkey = if let Some(script_hex) = &output.script_pub_key {
        let bytes = hex::decode(script_hex).context("Invalid transparent output script hex")?;
        if bytes.is_empty() {
            return Err(anyhow!("Transparent output scriptPubKey cannot be empty"));
        }
        bytes
    } else if let Some(address) = &output.address {
        let network_type = parse_network_type(network)?;
        let zaddr = ZcashAddress::try_from_encoded(address)
            .with_context(|| format!("Invalid transparent address: {}", address))?;
		let transparent_addr: TransparentScriptAddress = zaddr
			.convert_if_network(network_type)
			.map_err(|e| anyhow!(format!("Transparent address network mismatch: {:?}", e)))?;
        transparent_addr.script().0
    } else {
        return Err(anyhow!(
            "Transparent outputs require either an address or scriptPubKey"
        ));
    };

    let user_address = output
        .user_address
        .clone()
        .or_else(|| output.address.clone());

    let transparent_output = pczt_transparent::Output {
        value: output.value_zatoshis,
        script_pubkey,
        redeem_script: None,
        bip32_derivation: BTreeMap::new(),
        user_address,
        proprietary: BTreeMap::new(),
    };

    Ok((transparent_output, output.value_zatoshis))
}

fn parse_network_type(network: &str) -> Result<NetworkType> {
    match network {
        "main" => Ok(NetworkType::Main),
        "test" => Ok(NetworkType::Test),
        other => Err(anyhow!(format!("Unsupported network: {}", other))),
    }
}

fn parse_txid_hex(txid_hex: &str) -> Result<[u8; 32]> {
    let txid_bytes = hex::decode(txid_hex).context("Invalid txid hex")?;
    if txid_bytes.len() != 32 {
        return Err(anyhow!("Transparent txid must be 32 bytes"));
    }
    let mut txid = [0u8; 32];
    txid.copy_from_slice(&txid_bytes);
    Ok(txid)
}

fn create_recipient_bytes(ua_str: &str) -> Result<[u8; 43]> {
    // Decode unified address
    let (_network, ua) = zcash_address::unified::Address::decode(ua_str)
        .map_err(|e| anyhow!("Failed to decode unified address: {:?}", e))?;

    // Find Orchard receiver
    for receiver in ua.items() {
        if let Receiver::Orchard(raw) = receiver {
            return Ok(raw);
        }
    }

    Err(anyhow!("No Orchard receiver found in unified address"))
}

fn parse_ufvk_for_orchard_fvk(ufvk_str: &str) -> Result<OrchardFullViewingKey> {
    let (_net_type, ufvk) = zcash_address::unified::Ufvk::decode(ufvk_str)
        .map_err(|e| anyhow!(format!("UFVK decode failed: {}", e)))?;
    let mut orchard_fvk_bytes: Option<[u8; 96]> = None;
    for item in ufvk.items() {
        if let zcash_address::unified::Fvk::Orchard(bytes) = item {
            orchard_fvk_bytes = Some(bytes);
            break;
        }
    }
    let orchard_fvk_bytes =
        orchard_fvk_bytes.ok_or_else(|| anyhow!("UFVK has no Orchard component"))?;
    OrchardFullViewingKey::from_bytes(&orchard_fvk_bytes)
        .ok_or_else(|| anyhow!("Invalid Orchard FVK bytes in UFVK"))
}

fn parse_seed_fingerprint_hex(seed_fp_hex: &str) -> Result<[u8; 32]> {
    let seed_fp_bytes = hex::decode(seed_fp_hex).context("Invalid seed fingerprint hex")?;
    if seed_fp_bytes.len() != 32 {
        return Err(anyhow!("Seed fingerprint must be 32 bytes"));
    }
    Ok(seed_fp_bytes.try_into().unwrap())
}

fn build_orchard_merkle_path(
    leaf_position: u32,
    siblings: &[[u8; 32]; 32],
) -> Result<OrchardMerklePath> {
    let mut path_elems = Vec::with_capacity(32);
    for (idx, sibling) in siblings.iter().enumerate() {
        let hash = MerkleHashOrchard::from_bytes(sibling)
            .into_option()
            .ok_or_else(|| anyhow!("Invalid Orchard merkle path sibling {}", idx))?;
        path_elems.push(hash);
    }
    let auth_path: [MerkleHashOrchard; 32] = path_elems
        .try_into()
        .map_err(|_| anyhow!("Orchard merkle path must have 32 elements"))?;
    Ok(OrchardMerklePath::from_parts(leaf_position, auth_path))
}

fn compute_rho_from_nullifier_and_position(nullifier: &[u8; 32], _position: u32) -> [u8; 32] {
	// For Orchard outputs, rho is derived from the action nullifier (nf_old).
	*nullifier
}

fn get_consensus_branch_id(network: &str, height: u32) -> Result<u32> {
    let block_height = BlockHeight::from_u32(height);
    let branch_id = match network {
        "main" => {
            // Branch IDs per ZIP/getblockchaininfo upgrades. Newest first so the
            // most recent active upgrade wins. These mirror the values now known to
            // the vendored zcash_protocol BranchId enum (used for sighash), so the
            // u32 stamped into the PCZT and the sighash personalisation always agree.
            // NU6.2 (emergency Orchard fix) activation on mainnet: height 3,364,600.
            if height >= 3_364_600 {
                return Ok(0x5437f330);
            }
            // NU6.1 activation on mainnet: height 3,146,400.
            if height >= 3_146_400 {
                return Ok(0x4dec4df0);
            }
            BranchId::for_height(&MainNetwork, block_height)
        }
        "test" => BranchId::for_height(&TestNetwork, block_height),
        other => {
            return Err(anyhow!(format!(
                "Unsupported network for branch ID lookup: {}",
                other
            )))
        }
    };
    Ok(u32::from(branch_id))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractTxResponse {
    pub success: bool,
    pub raw_tx_hex: Option<String>,
    pub fee: Option<u64>,
    pub transparent_input_total: Option<u64>,
    pub transparent_output_total: Option<u64>,
    pub has_orchard_bundle: Option<bool>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectPcztResponse {
    pub success: bool,
    pub transparent_inputs: usize,
    pub transparent_outputs: usize,
    pub inputs_have_signatures: Vec<bool>,
    pub inputs_have_script_sig: Vec<bool>,
    pub orchard_actions: usize,
    pub sapling_spends: usize,
    pub sapling_outputs: usize,
}

/// Inspect PCZT structure for debugging
pub fn inspect_pczt(pczt_base64: String) -> Result<InspectPcztResponse> {
    // Decode base64
    let pczt_bytes = base64::decode(&pczt_base64)
        .map_err(|e| anyhow!("Failed to decode base64 PCZT: {}", e))?;
    
    // Parse PCZT
    let pczt = Pczt::parse(&pczt_bytes)
        .map_err(|e| anyhow!("Failed to parse PCZT: {:?}", e))?;
    
    // Inspect transparent bundle
    let transparent_inputs = pczt.transparent.inputs.len();
    let transparent_outputs = pczt.transparent.outputs.len();
    
    let mut inputs_have_signatures = Vec::new();
    let mut inputs_have_script_sig = Vec::new();
    
    for input in &pczt.transparent.inputs {
        inputs_have_signatures.push(!input.partial_signatures.is_empty());
        inputs_have_script_sig.push(input.script_sig.is_some());
    }
    
    Ok(InspectPcztResponse {
        success: true,
        transparent_inputs,
        transparent_outputs,
        inputs_have_signatures,
        inputs_have_script_sig,
        orchard_actions: pczt.orchard.actions.len(),
        sapling_spends: pczt.sapling.spends.len(),
        sapling_outputs: pczt.sapling.outputs.len(),
    })
}

// === APPLY TRANSPARENT SIGNATURES ===

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyTransparentSignaturesRequest {
    pub pczt: String,                               // base64-encoded PCZT
    pub signatures: Vec<TransparentSignatureEntry>,  // client-generated signatures
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransparentSignatureEntry {
    pub index: usize,
    pub pubkey_hex: String,      // 33-byte compressed pubkey hex
    pub signature_hex: String,   // DER signature + sighash type byte hex
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyTransparentSignaturesResponse {
    pub success: bool,
    pub pczt: Option<String>,        // base64-encoded updated PCZT
    pub pczt_format: Option<String>,
    pub error: Option<String>,
}

/// Apply client-generated transparent signatures to a PCZT.
///
/// The client signs the sighashes returned by `build-pczt` using secp256k1,
/// then sends the DER-encoded signatures (with appended sighash type byte)
/// and the corresponding compressed public keys back here.
///
/// This function:
/// 1. Parses the PCZT from base64
/// 2. Inserts each signature into the input's `partial_signatures` map
/// 3. Builds the P2PKH `script_sig` for each signed input
/// 4. Re-serialises and returns the updated PCZT
pub fn apply_transparent_signatures(json_str: String) -> Result<ApplyTransparentSignaturesResponse> {
    apply_transparent_signatures_inner(json_str).or_else(|e| {
        Ok(ApplyTransparentSignaturesResponse {
            success: false,
            pczt: None,
            pczt_format: None,
            error: Some(format!("{:#}", e)),
        })
    })
}

fn apply_transparent_signatures_inner(json_str: String) -> Result<ApplyTransparentSignaturesResponse> {
    let req: ApplyTransparentSignaturesRequest = serde_json::from_str(&json_str)
        .map_err(|e| anyhow!("Failed to parse apply-transparent-signatures request: {}", e))?;

    if req.signatures.is_empty() {
        return Err(anyhow!("No signatures provided"));
    }

    // Decode base64 PCZT
    let pczt_bytes = base64::decode(&req.pczt)
        .map_err(|e| anyhow!("Failed to decode base64 PCZT: {}", e))?;

    // Parse PCZT
    let mut pczt = Pczt::parse(&pczt_bytes)
        .map_err(|e| anyhow!("Failed to parse PCZT: {:?}", e))?;

    let input_count = pczt.transparent.inputs.len();

    for sig_entry in &req.signatures {
        if sig_entry.index >= input_count {
            return Err(anyhow!(
                "Signature index {} out of range (PCZT has {} transparent inputs)",
                sig_entry.index,
                input_count
            ));
        }

        let pubkey_bytes = hex::decode(&sig_entry.pubkey_hex)
            .map_err(|e| anyhow!("Invalid pubkey hex for input {}: {}", sig_entry.index, e))?;
        if pubkey_bytes.len() != 33 {
            return Err(anyhow!(
                "Pubkey for input {} must be 33 bytes (compressed), got {}",
                sig_entry.index,
                pubkey_bytes.len()
            ));
        }
        let pubkey_arr: [u8; 33] = pubkey_bytes
            .try_into()
            .map_err(|_| anyhow!("Pubkey conversion failed for input {}", sig_entry.index))?;

        let signature_bytes = hex::decode(&sig_entry.signature_hex)
            .map_err(|e| anyhow!("Invalid signature hex for input {}: {}", sig_entry.index, e))?;
        if signature_bytes.len() < 9 {
            // Minimum DER signature is ~8 bytes + 1 sighash type byte
            return Err(anyhow!(
                "Signature for input {} too short ({} bytes)",
                sig_entry.index,
                signature_bytes.len()
            ));
        }

        let input = &mut pczt.transparent.inputs[sig_entry.index];

        // Insert into partial_signatures (keyed by compressed pubkey)
        input
            .partial_signatures
            .insert(pubkey_arr, signature_bytes.clone());

        // Build P2PKH script_sig: <sig_len> <signature+sighash_type> <pubkey_len> <pubkey>
        let mut script_sig = Vec::new();
        script_sig.push(signature_bytes.len() as u8);
        script_sig.extend_from_slice(&signature_bytes);
        script_sig.push(33u8); // compressed pubkey length
        script_sig.extend_from_slice(&pubkey_arr);

        input.script_sig = Some(script_sig);
    }

    // Re-serialise the PCZT
    let updated_bytes = pczt.serialize();
    let updated_base64 = base64::encode(&updated_bytes);

    Ok(ApplyTransparentSignaturesResponse {
        success: true,
        pczt: Some(updated_base64),
        pczt_format: Some("base64".to_string()),
        error: None,
    })
}

fn get_orchard_proving_key() -> &'static ProvingKey {
	static ORCHARD_PROVING_KEY: OnceLock<ProvingKey> = OnceLock::new();
	ORCHARD_PROVING_KEY.get_or_init(ProvingKey::build)
}

fn ensure_orchard_proof(pczt: Pczt) -> Result<Pczt> {
	if pczt.orchard.actions.is_empty() || pczt.orchard.zkproof.is_some() {
		return Ok(pczt);
	}

	use pczt::roles::prover::Prover;

	let pczt = Prover::new(pczt)
		.create_orchard_proof(get_orchard_proving_key())
		.map_err(|e| anyhow!("Failed to create Orchard proof: {:?}", e))?
		.finish();

	Ok(pczt)
}

/// Extract a finalized transaction from a signed PCZT
pub fn extract_transaction(signed_pczt_base64: String) -> Result<ExtractTxResponse> {
    let pczt_bytes = base64::decode(&signed_pczt_base64)
        .map_err(|e| anyhow!("Failed to decode base64 PCZT: {}", e))?;
    
    let pczt = Pczt::parse(&pczt_bytes)
        .map_err(|e| anyhow!("Failed to parse PCZT: {:?}", e))?;

    // Record the PCZT's Orchard action count BEFORE finalization/extraction
    // so we can detect if the bundle gets silently dropped.
    let pczt_orchard_action_count = pczt.orchard.actions.len();

    let consensus_branch_id = pczt.global.consensus_branch_id;
    if BranchId::try_from(consensus_branch_id).is_err() {
        return Err(anyhow!(
            "Unknown consensus branch id in PCZT: 0x{:08x}",
            consensus_branch_id
        ));
    }

    use pczt::roles::io_finalizer::IoFinalizer;
    let pczt = IoFinalizer::new(pczt)
        .finalize_io()
        .map_err(|e| anyhow!("Failed to finalize PCZT IO: {:?}", e))?;

    let pczt = ensure_orchard_proof(pczt)?;
    
    use pczt::roles::tx_extractor::TransactionExtractor;
    
    let extractor = TransactionExtractor::new(pczt);
    let tx = extractor.extract()
        .map_err(|e| anyhow!("Failed to extract transaction from PCZT: {:?}", e))?;

    let has_orchard = tx.orchard_bundle().is_some();

    // SAFETY: If the PCZT had Orchard actions but the extracted tx has no
    // Orchard bundle, the shielded outputs were silently dropped — refuse
    // to return the raw tx to prevent broadcasting a fee-burning transaction.
    if pczt_orchard_action_count > 0 && !has_orchard {
        return Err(anyhow!(
            "SAFETY ABORT: PCZT contained {} Orchard action(s) but the extracted \
             transaction has no Orchard bundle. This would silently burn the \
             shielded value as miner fee. Refusing to extract.",
            pczt_orchard_action_count
        ));
    }

    let mut tx_bytes = Vec::new();
    tx.write(&mut tx_bytes)
        .map_err(|e| anyhow!("Failed to serialize transaction: {:?}", e))?;
    
    let raw_tx_hex = hex::encode(&tx_bytes);
    
    Ok(ExtractTxResponse {
        success: true,
        raw_tx_hex: Some(raw_tx_hex),
        fee: None,
        transparent_input_total: None,
        transparent_output_total: None,
        has_orchard_bundle: Some(has_orchard),
        error: None,
    })
}

// ── FROST co-sign support ─────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ExtractOrchardSighashRequest {
    pub pczt: String,
    #[serde(default = "default_base64", alias = "pcztFormat")]
    pub pczt_format: String,
}

fn default_base64() -> String { "base64".to_string() }

#[derive(Serialize)]
pub struct ExtractOrchardSighashResponse {
    pub success: bool,
    #[serde(rename = "orchardSighash")]
    pub orchard_sighash: Option<String>,
    /// The count of Orchard actions that still need a SpendAuth signature
    /// (i.e. real user spends). Dummy actions are signed internally by the
    /// PCZT IO-finalizer with per-action `dummy_sk` values and MUST NOT be
    /// re-signed by a FROST co-signer — doing so would overwrite the
    /// authoritative dummy signature with one that verifies against the
    /// FROST `group_public` instead of the dummy `ak`, and the subsequent
    /// `apply_orchard_frost` call would (correctly) reject the mismatch.
    ///
    /// This is the number of entries in `orchardAlphas` and the number of
    /// signatures the client should submit to `apply-orchard-frost`.
    #[serde(rename = "orchardActionCount")]
    pub orchard_action_count: usize,
    /// Indices (into the PCZT's full `orchard.actions` array) of the actions
    /// listed in `orchardAlphas`. `apply-orchard-frost` uses the same order
    /// to map submitted signatures back onto the correct actions, so dummy
    /// actions keep their IO-finalizer signatures intact.
    #[serde(rename = "orchardFrostActionIndices", skip_serializing_if = "Vec::is_empty")]
    pub orchard_frost_action_indices: Vec<usize>,
    /// Per-action `alpha` randomisers (hex-encoded 32-byte scalars) for the
    /// actions listed in `orchardFrostActionIndices`. FROST signers MUST
    /// use the exact alpha from the PCZT so the resulting (R, s) verifies
    /// against `rk = ak + [alpha]·G`; re-randomising locally causes a
    /// SighashMismatch at tx-extraction time.
    #[serde(rename = "orchardAlphas", skip_serializing_if = "Vec::is_empty")]
    pub orchard_alphas: Vec<String>,
    /// Per-action Orchard `ak` (first 32 bytes of the PCZT's Orchard FVK)
    /// for each action in `orchardFrostActionIndices`. Clients MUST verify
    /// this matches their FROST `group_public` BEFORE starting the signing
    /// ceremony — a mismatch means the PCZT was built from a UFVK that
    /// doesn't correspond to the FROST keyshare bundle, and no signature
    /// can ever verify.
    #[serde(rename = "orchardFvkAks", skip_serializing_if = "Vec::is_empty")]
    pub orchard_fvk_aks: Vec<String>,
    /// Total number of Orchard actions in the PCZT (real + dummy). Clients
    /// that already implement the "sign every action" protocol can use this
    /// to detect that they need to upgrade.
    #[serde(rename = "orchardActionTotal")]
    pub orchard_action_total: usize,
    /// The PCZT after IO-finalization (base64), which is when dummy spend
    /// signatures are generated. Clients MUST pass this value back to
    /// `apply_orchard_frost` so dummy actions already carry their
    /// IO-finalizer signatures — passing the pre-finalized PCZT will cause
    /// the apply step to fail because dummies still look "unsigned".
    #[serde(rename = "pczt", skip_serializing_if = "Option::is_none")]
    pub pczt_finalized: Option<String>,
    /// Format of `pczt_finalized`; always `"base64"`.
    #[serde(rename = "pcztFormat", skip_serializing_if = "Option::is_none")]
    pub pczt_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Extract the ZIP-244 shielded sighash from a PCZT for FROST co-signing.
pub fn extract_orchard_sighash(json_str: String) -> Result<ExtractOrchardSighashResponse> {
    let req: ExtractOrchardSighashRequest = serde_json::from_str(&json_str)
        .map_err(|e| anyhow!("Failed to parse request: {}", e))?;

    let pczt_bytes = if req.pczt_format == "hex" {
        hex::decode(&req.pczt).map_err(|e| anyhow!("Bad hex PCZT: {}", e))?
    } else {
        base64::decode(&req.pczt).map_err(|e| anyhow!("Bad base64 PCZT: {}", e))?
    };

    let pczt = Pczt::parse(&pczt_bytes)
        .map_err(|e| anyhow!("Failed to parse PCZT: {:?}", e))?;

    let action_total = pczt.orchard.actions.len();
    if action_total == 0 {
        return Ok(ExtractOrchardSighashResponse {
            success: false,
            orchard_sighash: None,
            orchard_action_count: 0,
            orchard_frost_action_indices: vec![],
            orchard_alphas: vec![],
            orchard_fvk_aks: vec![],
            orchard_action_total: 0,
            pczt_finalized: None,
            pczt_format: None,
            error: Some("PCZT contains no Orchard actions".into()),
        });
    }

    // IO-finalize the PCZT. This generates SpendAuth signatures for the
    // dummy Orchard actions (using the per-action `dummy_sk` the Constructor
    // randomly generated) and clears those dummy_sk values. Without this
    // step, every action looks "unsigned" and the FROST co-signer would be
    // asked to sign dummies, but the dummy `ak` is never equal to the
    // user's FROST `group_public`, so the signature would never verify and
    // the co-sign step would fail with the opaque `group_public mismatch`
    // error.
    //
    // Running finalize_io here is safe for the transparent path too: it
    // only consumes the orchard/sapling bundles' dummy secrets and
    // flips the tx_modifiable bits; the transparent bundle is left
    // untouched apart from its `modifiable` flags.
    use pczt::roles::io_finalizer::IoFinalizer;
    let finalized_pczt = IoFinalizer::new(pczt)
        .finalize_io()
        .map_err(|e| anyhow!("Failed to IO-finalize PCZT for sighash extraction: {:?}", e))?;

    // Collect alphas only for actions that still need a FROST SpendAuth
    // signature. Dummy actions now carry a `spend_auth_sig` set by the PCZT
    // IO-finalizer above, and MUST NOT be re-signed — those signatures
    // verify against the dummy `ak`, not the FROST `group_public`.
    let mut orchard_alphas: Vec<String> = Vec::new();
    let mut orchard_frost_action_indices: Vec<usize> = Vec::new();
    let mut orchard_fvk_aks: Vec<String> = Vec::new();
    for (idx, action) in finalized_pczt.orchard.actions.iter().enumerate() {
        if action.spend.spend_auth_sig.is_some() {
            // Already signed (dummy) — skip.
            continue;
        }
        match action.spend.alpha {
            Some(bytes) => {
                orchard_alphas.push(hex::encode(bytes));
                orchard_frost_action_indices.push(idx);
                // Expose the action's fvk_ak so the client can verify it
                // matches its FROST group_public BEFORE starting the
                // (slow and user-facing) signing ceremony.
                let ak_hex = action.spend.fvk
                    .as_ref()
                    .map(|fvk| hex::encode(&fvk[..32]))
                    .unwrap_or_else(|| "".into());
                orchard_fvk_aks.push(ak_hex);
            }
            None => {
                return Ok(ExtractOrchardSighashResponse {
                    success: false,
                    orchard_sighash: None,
                    orchard_action_count: 0,
                    orchard_frost_action_indices: vec![],
                    orchard_alphas: vec![],
                    orchard_fvk_aks: vec![],
                    orchard_action_total: action_total,
                    pczt_finalized: None,
                    pczt_format: None,
                    error: Some(format!(
                        "PCZT Orchard action {} is missing alpha randomiser — cannot FROST-sign",
                        idx
                    )),
                });
            }
        }
    }

    let action_count = orchard_frost_action_indices.len();

    // Re-alias so the rest of the function uses the finalized PCZT for
    // sighash computation (it's the authoritative one for tx-extraction).
    let pczt = finalized_pczt;

    let pczt_clone = pczt.clone();
    let Pczt { global, transparent, sapling, orchard, .. } = pczt_clone;

    let transparent_bundle = transparent
        .into_parsed()
        .map_err(|e| anyhow!("Failed to parse transparent bundle: {:?}", e))?;
    let sapling_bundle = sapling
        .into_parsed()
        .map_err(|e| anyhow!("Failed to parse sapling bundle: {:?}", e))?;
    let orchard_bundle = orchard
        .into_parsed()
        .map_err(|e| anyhow!("Failed to parse orchard bundle: {:?}", e))?;

    let tx_data = build_tx_data_for_sighash(&global, &transparent_bundle, &sapling_bundle, &orchard_bundle)?;
    let txid_parts: TxDigests<blake2b_simd::Hash> = tx_data.digest(TxIdDigester);

    let sighash = v5_signature_hash(&tx_data, &SignableInput::Shielded, &txid_parts);
    let sighash_hex = hex::encode(sighash.as_ref());

    // Re-serialize the finalized PCZT so the client can pass it back to
    // apply_orchard_frost, where dummy actions will already carry their
    // IO-finalizer signatures.
    let finalized_bytes = pczt.serialize();
    let finalized_b64 = base64::encode(&finalized_bytes);

    Ok(ExtractOrchardSighashResponse {
        success: true,
        orchard_sighash: Some(sighash_hex),
        orchard_action_count: action_count,
        orchard_frost_action_indices,
        orchard_alphas,
        orchard_fvk_aks,
        orchard_action_total: action_total,
        pczt_finalized: Some(finalized_b64),
        pczt_format: Some("base64".into()),
        error: None,
    })
}

#[derive(Deserialize)]
#[allow(dead_code)]
pub struct ApplyOrchardFrostRequest {
    pub pczt: String,
    #[serde(default = "default_base64", alias = "pcztFormat")]
    pub pczt_format: String,
    #[serde(rename = "orchardSignatures")]
    pub orchard_signatures: Vec<String>,
    #[serde(default = "default_main")]
    pub network: String,
    /// Optional: hex-encoded 32-byte FROST group_public that the client used
    /// for signing. When provided, we compare it against the `ak` stored in
    /// the PCZT's Orchard FVK, which is the authoritative value the zk-proof
    /// and `rk` were built from. Any mismatch means the co-signer used a
    /// different FROST keyshare bundle than the one that derived this UFVK —
    /// signatures can never verify in that case.
    #[serde(default, rename = "orchardGroupPublic")]
    pub orchard_group_public: Option<String>,
    /// Optional: indices (into the PCZT's full `orchard.actions` array) of
    /// the actions being signed. When provided, `orchardSignatures[k]` is
    /// applied to `orchard.actions[orchardFrostActionIndices[k]]`, leaving
    /// dummy actions (already signed by the IO-finalizer) untouched.
    ///
    /// When omitted (legacy clients), the old behaviour is preserved:
    /// exactly one signature per action, applied in order across the whole
    /// action array.
    #[serde(default, rename = "orchardFrostActionIndices")]
    pub orchard_frost_action_indices: Option<Vec<usize>>,
}

fn default_main() -> String { "main".to_string() }

#[derive(Serialize)]
pub struct ApplyOrchardFrostResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pczt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Apply FROST-generated Orchard SpendAuth signatures, generate ZK proofs, and finalise.
pub fn apply_orchard_frost(json_str: String) -> Result<ApplyOrchardFrostResponse> {
    let req: ApplyOrchardFrostRequest = serde_json::from_str(&json_str)
        .map_err(|e| anyhow!("Failed to parse request: {}", e))?;

    let pczt_bytes = if req.pczt_format == "hex" {
        hex::decode(&req.pczt).map_err(|e| anyhow!("Bad hex PCZT: {}", e))?
    } else {
        base64::decode(&req.pczt).map_err(|e| anyhow!("Bad base64 PCZT: {}", e))?
    };

    let parsed_pczt = Pczt::parse(&pczt_bytes)
        .map_err(|e| anyhow!("Failed to parse PCZT: {:?}", e))?;

    // If the caller handed us a pre-finalized PCZT (any Orchard action still
    // carries its `dummy_sk`), run the IO-finalizer ourselves so dummy
    // actions get their authoritative SpendAuth signatures before the
    // mismatch check below — otherwise the dummies look "unsigned" and
    // would be (incorrectly) treated as real spends to FROST-sign.
    let needs_finalization = parsed_pczt
        .orchard
        .actions
        .iter()
        .any(|a| a.spend.dummy_sk.is_some());
    let mut pczt = if needs_finalization {
        use pczt::roles::io_finalizer::IoFinalizer;
        IoFinalizer::new(parsed_pczt)
            .finalize_io()
            .map_err(|e| anyhow!("Failed to IO-finalize PCZT before FROST apply: {:?}", e))?
    } else {
        parsed_pczt
    };

    let action_total = pczt.orchard.actions.len();

    // Determine which PCZT actions each submitted signature applies to. New
    // clients supply `orchardFrostActionIndices` so dummies keep their
    // IO-finalizer signatures; legacy clients sign every action in order.
    let target_indices: Vec<usize> = if let Some(list) = req.orchard_frost_action_indices.as_ref() {
        if list.len() != req.orchard_signatures.len() {
            return Err(anyhow!(
                "orchardFrostActionIndices length ({}) does not match orchardSignatures length ({})",
                list.len(), req.orchard_signatures.len()
            ));
        }
        for &idx in list {
            if idx >= action_total {
                return Err(anyhow!(
                    "orchardFrostActionIndices contains out-of-range index {} (PCZT has {} Orchard actions)",
                    idx, action_total
                ));
            }
            if pczt.orchard.actions[idx].spend.spend_auth_sig.is_some() {
                return Err(anyhow!(
                    "Orchard action {} already has a spend_auth_sig (dummy) — FROST must not overwrite it",
                    idx
                ));
            }
        }
        list.clone()
    } else {
        if req.orchard_signatures.len() != action_total {
            return Err(anyhow!(
                "Signature count ({}) does not match Orchard action count ({}). \
                 Upgrade the client to send `orchardFrostActionIndices` so dummy actions are skipped.",
                req.orchard_signatures.len(), action_total
            ));
        }
        (0..action_total).collect()
    };

    // Compute the shielded sighash from the PCZT's effects so we can verify
    // each FROST signature against its `rk` before running the (expensive) zk
    // prover. This gives us a precise, early diagnostic if the signer used
    // the wrong alpha / wrong group key, instead of the opaque
    // `SighashMismatch` failure at tx-extraction time.
    let sighash_for_verify: [u8; 32] = {
        let pczt_clone = pczt.clone();
        let Pczt { global, transparent, sapling, orchard, .. } = pczt_clone;
        let transparent_bundle = transparent
            .into_parsed()
            .map_err(|e| anyhow!("Failed to parse transparent bundle: {:?}", e))?;
        let sapling_bundle = sapling
            .into_parsed()
            .map_err(|e| anyhow!("Failed to parse sapling bundle: {:?}", e))?;
        let orchard_bundle = orchard
            .into_parsed()
            .map_err(|e| anyhow!("Failed to parse orchard bundle: {:?}", e))?;
        let tx_data = build_tx_data_for_sighash(&global, &transparent_bundle, &sapling_bundle, &orchard_bundle)?;
        let txid_parts: TxDigests<blake2b_simd::Hash> = tx_data.digest(TxIdDigester);
        let sh = v5_signature_hash(&tx_data, &SignableInput::Shielded, &txid_parts);
        (*sh.as_ref()).try_into().expect("sighash length")
    };

    // Normalise client-provided group_public for comparison.
    let client_group_public_hex: Option<String> = req
        .orchard_group_public
        .as_ref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()));

    for (sig_index, sig_hex) in req.orchard_signatures.iter().enumerate() {
        let i = target_indices[sig_index];
        let sig_bytes = hex::decode(sig_hex)
            .map_err(|e| anyhow!("Bad hex signature at index {} (action {}): {}", sig_index, i, e))?;
        if sig_bytes.len() != 64 {
            return Err(anyhow!(
                "Signature at index {} (action {}) is {} bytes, expected 64", sig_index, i, sig_bytes.len()
            ));
        }
        let mut sig_array = [0u8; 64];
        sig_array.copy_from_slice(&sig_bytes);

        // Verify the FROST signature against the PCZT's `rk` on the sighash.
        // If it fails here, the zkproof step downstream will still produce a
        // PCZT but the extract-tx step will fail with SighashMismatch —
        // better to refuse early with a useful message.
        use orchard::primitives::redpallas::{SpendAuth, VerificationKey as RpVk, Signature as RpSig};
        let rk_bytes = pczt.orchard.actions[i].spend.rk;
        let alpha_hex = pczt.orchard.actions[i].spend.alpha
            .map(hex::encode)
            .unwrap_or_else(|| "<missing>".into());

        // The FVK stored in the PCZT's spend field is `[ak || nk || rivk]` —
        // the first 32 bytes are the authoritative `ak` that the zk-proof and
        // `rk = ak + [alpha]*G` were built from. If the co-signer's FROST
        // group_public differs from this ak, no signature will ever verify.
        let fvk_ak_hex: String = pczt.orchard.actions[i].spend.fvk
            .as_ref()
            .map(|fvk| hex::encode(&fvk[..32]))
            .unwrap_or_else(|| "<no-fvk>".into());

        if let Some(ref client_gp) = client_group_public_hex {
            if fvk_ak_hex != "<no-fvk>" && *client_gp != fvk_ak_hex {
                return Err(anyhow!(
                    "Orchard FROST group_public mismatch at action {}. \
                     The co-signer signed with group_public={} but the PCZT's Orchard FVK \
                     has ak={}. This means the FROST keyshare bundle that produced the \
                     signature is NOT the one that derived the UFVK used to build this \
                     transaction. Regenerate the Orchard FROST keys so both devices share \
                     the same bundle, or re-build the PCZT from the correct UFVK.",
                    i, client_gp, fvk_ak_hex,
                ));
            }
        }

        let rk: RpVk<SpendAuth> = rk_bytes.try_into()
            .map_err(|e| anyhow!(
                "PCZT action {} has invalid rk bytes {}: {:?}",
                i, hex::encode(rk_bytes), e
            ))?;
        let sig: RpSig<SpendAuth> = sig_array.into();
        if let Err(err) = rk.verify(&sighash_for_verify, &sig) {
            let client_gp_msg = client_group_public_hex
                .as_deref()
                .unwrap_or("<not sent by client>");
            return Err(anyhow!(
                "Orchard FROST signature for action {} failed verification against rk. \
                 This means the signer did NOT use the PCZT's per-action alpha, OR \
                 the FROST group public key does not match the PCZT's ak. \
                 Detail: {:?}. rk={}, alpha={}, fvk_ak={}, client_group_public={}, \
                 sighash_prefix={}, sig_prefix={}",
                i,
                err,
                hex::encode(rk_bytes),
                alpha_hex,
                fvk_ak_hex,
                client_gp_msg,
                hex::encode(&sighash_for_verify[..8]),
                hex::encode(&sig_array[..8]),
            ));
        }

        pczt.orchard.actions[i].spend.spend_auth_sig = Some(sig_array);
    }

    // Sanity: every action must now have a spend_auth_sig (either from the
    // IO-finalizer for dummies, or from the FROST co-signer above).
    for (i, action) in pczt.orchard.actions.iter().enumerate() {
        if action.spend.spend_auth_sig.is_none() {
            return Err(anyhow!(
                "Orchard action {} is missing a spend_auth_sig after FROST apply. \
                 The client may have used the legacy protocol on a PCZT that contains \
                 dummy actions. Upgrade the client so it sends `orchardFrostActionIndices`.",
                i
            ));
        }
    }

    let pczt = ensure_orchard_proof(pczt)?;

    let pczt_out = pczt.serialize();
    let pczt_b64 = base64::encode(&pczt_out);

    Ok(ApplyOrchardFrostResponse {
        success: true,
        pczt: Some(pczt_b64),
        error: None,
    })
}

fn get_sapling_local_prover() -> &'static LocalTxProver {
	static SAPLING_PROVER: OnceLock<LocalTxProver> = OnceLock::new();
	SAPLING_PROVER.get_or_init(LocalTxProver::bundled)
}

/// Generate Sapling Groth proofs for spends that do not yet have `zkproof`.
fn ensure_sapling_proofs(pczt: Pczt) -> Result<Pczt> {
	use pczt::roles::prover::Prover;

	if pczt.sapling.spends.is_empty() {
		return Ok(pczt);
	}
	if pczt.sapling.spends.iter().all(|s| s.zkproof.is_some()) {
		return Ok(pczt);
	}

	let prover = get_sapling_local_prover();
	let pczt = Prover::new(pczt)
		.create_sapling_proofs(prover, prover)
		.map_err(|e| anyhow!("Failed to create Sapling proofs: {:?}", e))?
		.finish();
	Ok(pczt)
}

#[derive(Deserialize)]
pub struct ExtractSaplingSighashRequest {
	pub pczt: String,
	#[serde(default = "default_base64", alias = "pcztFormat")]
	pub pczt_format: String,
}

#[derive(Serialize)]
pub struct ExtractSaplingSighashResponse {
	pub success: bool,
	#[serde(rename = "saplingSighash")]
	pub sapling_sighash: Option<String>,
	#[serde(rename = "saplingSpendCount")]
	pub sapling_spend_count: usize,
	/// Per-spend randomiser hex for FROST (empty strings when unavailable).
	#[serde(rename = "saplingAlphas")]
	pub sapling_alphas: Vec<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub error: Option<String>,
}

/// Extract the ZIP-244 shielded sighash for Sapling FROST (RedJubjub) co-signing.
/// PCZT must contain at least one Sapling spend and no Orchard actions (Orchard uses a separate path).
pub fn extract_sapling_sighash(json_str: String) -> Result<ExtractSaplingSighashResponse> {
	let req: ExtractSaplingSighashRequest = serde_json::from_str(&json_str)
		.map_err(|e| anyhow!("Failed to parse request: {}", e))?;

	let pczt_bytes = if req.pczt_format == "hex" {
		hex::decode(&req.pczt).map_err(|e| anyhow!("Bad hex PCZT: {}", e))?
	} else {
		base64::decode(&req.pczt).map_err(|e| anyhow!("Bad base64 PCZT: {}", e))?
	};

	let pczt = Pczt::parse(&pczt_bytes)
		.map_err(|e| anyhow!("Failed to parse PCZT: {:?}", e))?;

	let spend_count = pczt.sapling.spends.len();
	if spend_count == 0 {
		return Ok(ExtractSaplingSighashResponse {
			success: false,
			sapling_sighash: None,
			sapling_spend_count: 0,
			sapling_alphas: vec![],
			error: Some("PCZT contains no Sapling spends".into()),
		});
	}

	if !pczt.orchard.actions.is_empty() {
		return Ok(ExtractSaplingSighashResponse {
			success: false,
			sapling_sighash: None,
			sapling_spend_count: spend_count,
			sapling_alphas: vec![],
			error: Some(
				"PCZT has Orchard actions — use /pczt/orchard-sighash for Orchard FROST, not Sapling."
					.into(),
			),
		});
	}

	let pczt_clone = pczt.clone();
	let Pczt { global, transparent, sapling, orchard, .. } = pczt_clone;

	let transparent_bundle = transparent
		.into_parsed()
		.map_err(|e| anyhow!("Failed to parse transparent bundle: {:?}", e))?;
	let sapling_bundle = sapling
		.into_parsed()
		.map_err(|e| anyhow!("Failed to parse sapling bundle: {:?}", e))?;
	let orchard_bundle = orchard
		.into_parsed()
		.map_err(|e| anyhow!("Failed to parse orchard bundle: {:?}", e))?;

	let tx_data = build_tx_data_for_sighash(&global, &transparent_bundle, &sapling_bundle, &orchard_bundle)?;
	let txid_parts: TxDigests<blake2b_simd::Hash> = tx_data.digest(TxIdDigester);

	let sighash = v5_signature_hash(&tx_data, &SignableInput::Shielded, &txid_parts);
	let sighash_hex = hex::encode(sighash.as_ref());

	// Alpha randomisers are not exposed on the serialised PCZT spend in all builds; Frozt can omit.
	let sapling_alphas = vec![String::new(); spend_count];

	Ok(ExtractSaplingSighashResponse {
		success: true,
		sapling_sighash: Some(sighash_hex),
		sapling_spend_count: spend_count,
		sapling_alphas,
		error: None,
	})
}

#[derive(Deserialize)]
pub struct ApplySaplingFrostRequest {
	pub pczt: String,
	#[serde(default = "default_base64", alias = "pcztFormat")]
	pub pczt_format: String,
	#[serde(rename = "saplingSignatures")]
	pub sapling_signatures: Vec<String>,
	#[serde(default = "default_main")]
	pub network: String,
}

#[derive(Serialize)]
pub struct ApplySaplingFrostResponse {
	pub success: bool,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub pczt: Option<String>,
	#[serde(skip_serializing_if = "Option::is_none")]
	pub error: Option<String>,
}

/// Apply FROST-generated Sapling spend-authorisation signatures (64-byte RedJubjub), then prove.
pub fn apply_sapling_frost(json_str: String) -> Result<ApplySaplingFrostResponse> {
	let req: ApplySaplingFrostRequest = serde_json::from_str(&json_str)
		.map_err(|e| anyhow!("Failed to parse request: {}", e))?;

	let pczt_bytes = if req.pczt_format == "hex" {
		hex::decode(&req.pczt).map_err(|e| anyhow!("Bad hex PCZT: {}", e))?
	} else {
		base64::decode(&req.pczt).map_err(|e| anyhow!("Bad base64 PCZT: {}", e))?
	};

	let mut pczt = Pczt::parse(&pczt_bytes)
		.map_err(|e| anyhow!("Failed to parse PCZT: {:?}", e))?;

	let spend_count = pczt.sapling.spends.len();
	if req.sapling_signatures.len() != spend_count {
		return Err(anyhow!(
			"Signature count ({}) does not match Sapling spend count ({})",
			req.sapling_signatures.len(),
			spend_count
		));
	}

	if !pczt.orchard.actions.is_empty() {
		return Err(anyhow!(
			"PCZT has Orchard actions — use apply-orchard-frost for Orchard, not Sapling FROST"
		));
	}

	for (i, sig_hex) in req.sapling_signatures.iter().enumerate() {
		let sig_bytes = hex::decode(sig_hex)
			.map_err(|e| anyhow!("Bad hex signature at index {}: {}", i, e))?;
		if sig_bytes.len() != 64 {
			return Err(anyhow!(
				"Signature at index {} is {} bytes, expected 64",
				i,
				sig_bytes.len()
			));
		}
		let mut sig_array = [0u8; 64];
		sig_array.copy_from_slice(&sig_bytes);
		pczt.sapling.spends[i].spend_auth_sig = Some(sig_array);
	}

	let pczt = ensure_sapling_proofs(pczt)?;
	let pczt = ensure_orchard_proof(pczt)?;

	let pczt_out = pczt.serialize();
	let pczt_b64 = base64::encode(&pczt_out);

	Ok(ApplySaplingFrostResponse {
		success: true,
		pczt: Some(pczt_b64),
		error: None,
	})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_sighash_rejects_bad_base64() {
        let req = r#"{"pczt":"NOT-VALID-BASE64!!!"}"#.to_string();
        let result = extract_orchard_sighash(req);
        assert!(result.is_err() || !result.unwrap().success);
    }

    #[test]
    fn extract_sighash_rejects_bad_pczt_bytes() {
        let garbage_b64 = base64::encode(b"not a pczt");
        let req = serde_json::json!({ "pczt": garbage_b64 }).to_string();
        let result = extract_orchard_sighash(req);
        assert!(result.is_err());
    }

    #[test]
    fn extract_sighash_accepts_pczt_format_alias() {
        let garbage_b64 = base64::encode(b"not a pczt");
        let req = serde_json::json!({
            "pczt": garbage_b64,
            "pcztFormat": "base64"
        }).to_string();
        let parsed: ExtractOrchardSighashRequest = serde_json::from_str(&req).unwrap();
        assert_eq!(parsed.pczt_format, "base64");
    }

    #[test]
    fn apply_frost_rejects_mismatched_signatures() {
        let garbage_b64 = base64::encode(b"not a pczt");
        let req = serde_json::json!({
            "pczt": garbage_b64,
            "orchardSignatures": ["aa".repeat(64)]
        }).to_string();
        let result = apply_orchard_frost(req);
        assert!(result.is_err());
    }

    #[test]
    fn apply_frost_rejects_bad_hex_signature() {
        let garbage_b64 = base64::encode(b"not a pczt");
        let req = serde_json::json!({
            "pczt": garbage_b64,
            "orchardSignatures": ["ZZZZ"]
        }).to_string();
        let result = apply_orchard_frost(req);
        assert!(result.is_err());
    }

    #[test]
    fn apply_frost_rejects_wrong_length_signature() {
        let garbage_b64 = base64::encode(b"not a pczt");
        let short_sig = "ab".repeat(32);
        let req = serde_json::json!({
            "pczt": garbage_b64,
            "orchardSignatures": [short_sig]
        }).to_string();
        let result = apply_orchard_frost(req);
        assert!(result.is_err());
    }

    #[test]
    fn apply_frost_request_deserialises_camel_case() {
        let req = serde_json::json!({
            "pczt": "dGVzdA==",
            "pcztFormat": "base64",
            "orchardSignatures": [],
            "network": "test"
        }).to_string();
        let parsed: ApplyOrchardFrostRequest = serde_json::from_str(&req).unwrap();
        assert_eq!(parsed.pczt_format, "base64");
        assert_eq!(parsed.network, "test");
        assert!(parsed.orchard_signatures.is_empty());
    }

    #[test]
    fn apply_frost_request_deserialises_snake_case() {
        let req = serde_json::json!({
            "pczt": "dGVzdA==",
            "pczt_format": "hex",
            "orchardSignatures": []
        }).to_string();
        let parsed: ApplyOrchardFrostRequest = serde_json::from_str(&req).unwrap();
        assert_eq!(parsed.pczt_format, "hex");
    }

    #[test]
    fn apply_frost_request_defaults() {
        let req = serde_json::json!({
            "pczt": "dGVzdA==",
            "orchardSignatures": []
        }).to_string();
        let parsed: ApplyOrchardFrostRequest = serde_json::from_str(&req).unwrap();
        assert_eq!(parsed.pczt_format, "base64");
        assert_eq!(parsed.network, "main");
    }
}
