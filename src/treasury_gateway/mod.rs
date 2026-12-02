//! Dual-Rail Treasury Gateway Service (`treasury_gateway.proto`)
//!
//! Security & Accounting Invariants:
//!   - Serves `TreasuryGatewayService` over loopback gRPC (`127.0.0.1:50053` by default),
//!     guarded by constant-time `BB_L1_API_KEY` bearer / `x-api-key` verification
//!     (fails closed with `Status::unavailable` when `BB_L1_API_KEY` is unset).
//!   - Exact 1:1 integer identity (`$0.10 / BB`, `1 USD = 10 BB`):
//!       `1,000,000 micro-USD == 10 * 100,000 BB lamports == 1,000,000 BB lamports`
//!       => `minted_bb_lamports == amount_micro_usd`, `payout_micro_usd == burned_bb_lamports`.
//!   - `MintFromDeposit` and `AckBurnSettled` commit inside single ACID ReDB
//!     `WriteTransaction`s (never held across `.await`) and guarantee strict idempotency.
//!   - Burn Proofs match `bb-treasury-gateway` byte-for-byte:
//!       * Solana (`CHAIN_SOLANA = 1`): 128-byte `BB_BURN_PROOF_V1` signed with Ed25519
//!       * EVM (`CHAIN_ETHEREUM/BASE/HYPEREVM/BSC`): 256-byte ABI struct + EIP-191 digest
//!         signed with secp256k1 recoverable ECDSA (`65` bytes `r || s || v`, `v in {27, 28}`).

use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use k256::ecdsa::SigningKey as SecpSigningKey;
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;
use tokio::sync::broadcast;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};
use tracing::{info, warn};

use crate::poh_blockchain::BlockProducer;
use crate::protocol::blockchain::{Transaction as ProtoTx, TxData};
use crate::settlement::BalanceUpdateEvent;
use crate::storage::{ConcurrentBlockchain, TreasuryBurnRecord, TreasuryMintRecord};
use crate::svm::pda::is_reserved_pda;
use crate::svm::LAMPORTS_PER_BB;

pub mod proto {
    tonic::include_proto!("treasury_gateway");
}

use proto::treasury_gateway_service_server::{
    TreasuryGatewayService, TreasuryGatewayServiceServer,
};
use proto::{
    AckBurnSettledRequest, AckBurnSettledResponse, BurnProof, Chain, GetPendingBurnsRequest,
    GetPendingBurnsResponse, GetTotalSupplyRequest, GetTotalSupplyResponse,
    MintFromDepositRequest, MintFromDepositResponse, PendingBurn, ProofScheme,
    SubscribeBurnsRequest,
};

pub const BURN_PROOF_DOMAIN_SVM: &[u8; 16] = b"BB_BURN_PROOF_V1";
pub const BURN_PROOF_SVM_LEN: usize = 128;
pub const EVM_BURN_PROOF_TYPE_STR: &[u8] =
    b"BB_BURN_PROOF_EVM_V1(uint256 chainId,address vault,bytes32 burnId,address token,address recipient,uint256 amount,uint64 l1BurnSlot)";

// Default Mainnet allowlisted token addresses (matching `bb-treasury-gateway/config/tokens.json`)
pub const DEFAULT_SOLANA_USDC_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
pub const DEFAULT_SOLANA_USDT_MINT: &str = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
pub const DEFAULT_HYPEREVM_USDH: &str = "0x111111a1a0667d36bD57c0A9f569b98057111111";
pub const DEFAULT_HYPEREVM_USDC: &str = "0xb88339CB7199b77E23DB6E890353E22632Ba630f";
pub const DEFAULT_BASE_USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
pub const DEFAULT_ETHEREUM_USDC: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
pub const DEFAULT_BSC_USDC: &str = "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d";
pub const DEFAULT_BSC_USDT: &str = "0x55d398326f99059fF775485246999027B3197955";

/// Constant-time byte comparison for API-key verification.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Format raw `$BB` lamports (`5` decimals) as an exact decimal string (`"500.00000"`).
pub fn format_bb_lamports_exact(lamports: u64) -> String {
    let whole = lamports / LAMPORTS_PER_BB;
    let frac = lamports % LAMPORTS_PER_BB;
    format!("{whole}.{frac:05}")
}

/// Parse chain string (`"solana"`, `"base"`, `"hyperevm"`, `"ethereum"`, `"bsc"`) into proto `Chain`.
pub fn parse_destination_chain(raw: &str) -> Option<Chain> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "solana" | "svm" | "chain_solana" => Some(Chain::Solana),
        "ethereum" | "eth" | "chain_ethereum" => Some(Chain::Ethereum),
        "base" | "chain_base" => Some(Chain::Base),
        "hyperevm" | "chain_hyperevm" => Some(Chain::Hyperevm),
        "bsc" | "bnb" | "chain_bsc" => Some(Chain::Bsc),
        _ => None,
    }
}

pub fn chain_canonical_label(chain: Chain) -> &'static str {
    match chain {
        Chain::Solana => "solana",
        Chain::Ethereum => "ethereum",
        Chain::Base => "base",
        Chain::Hyperevm => "hyperevm",
        Chain::Bsc => "bsc",
        Chain::Unspecified => "unspecified",
    }
}

pub fn evm_chain_id(chain: Chain) -> Option<u64> {
    match chain {
        Chain::Ethereum => Some(1),
        Chain::Base => Some(8453),
        Chain::Hyperevm => Some(999),
        Chain::Bsc => Some(56),
        _ => None,
    }
}

fn decode_evm_address(addr: &str) -> Result<[u8; 20], String> {
    let clean = addr.trim().strip_prefix("0x").unwrap_or(addr.trim());
    if clean.len() != 40 {
        return Err(format!("Expected 20-byte 0x EVM address, got '{addr}'"));
    }
    let bytes = hex::decode(clean).map_err(|e| format!("Invalid EVM hex '{addr}': {e}"))?;
    let arr: [u8; 20] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "EVM address length mismatch".to_string())?;
    if arr == [0u8; 20] {
        return Err("Zero EVM address rejected".to_string());
    }
    Ok(arr)
}

fn decode_solana_pubkey_32(addr: &str) -> Result<[u8; 32], String> {
    let bytes = bs58::decode(addr.trim())
        .into_vec()
        .map_err(|e| format!("Invalid base58 address '{addr}': {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "Expected 32-byte Solana/L1 pubkey for '{addr}', got {} bytes",
            bytes.len()
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    if arr == [0u8; 32] {
        return Err("All-zero pubkey rejected".to_string());
    }
    Ok(arr)
}

/// Builds the exact 128-byte canonical Solana Burn Proof message verified by
/// `programs/reserve-vault/src/ed25519.rs::build_burn_proof_message`.
pub fn build_svm_burn_proof_message(
    burn_id: &[u8; 32],
    mint: &[u8; 32],
    recipient: &[u8; 32],
    amount_micro_usd: u64,
    l1_burn_slot: u64,
) -> [u8; BURN_PROOF_SVM_LEN] {
    let mut msg = [0u8; BURN_PROOF_SVM_LEN];
    msg[0..16].copy_from_slice(BURN_PROOF_DOMAIN_SVM);
    msg[16..48].copy_from_slice(burn_id);
    msg[48..80].copy_from_slice(mint);
    msg[80..112].copy_from_slice(recipient);
    msg[112..120].copy_from_slice(&amount_micro_usd.to_le_bytes());
    msg[120..128].copy_from_slice(&l1_burn_slot.to_le_bytes());
    msg
}

/// Builds the exact 256-byte ABI payload + 32-byte EIP-191 digest verified by
/// `contracts/ReserveVault.sol::burnProofDigest`.
pub fn build_evm_burn_proof_payload_and_digest(
    chain_id: u64,
    vault_address: &[u8; 20],
    burn_id: &[u8; 32],
    token_address: &[u8; 20],
    recipient_address: &[u8; 20],
    amount_micro_usd: u64,
    l1_burn_slot: u64,
) -> ([u8; 256], [u8; 32]) {
    let typehash: [u8; 32] = Keccak256::digest(EVM_BURN_PROOF_TYPE_STR).into();

    let mut abi_buf = [0u8; 256];
    // Slot 0: bytes32 BURN_PROOF_TYPEHASH
    abi_buf[0..32].copy_from_slice(&typehash);
    // Slot 1: uint256 chainId (big-endian in last 8 bytes)
    abi_buf[56..64].copy_from_slice(&chain_id.to_be_bytes());
    // Slot 2: address vault (right-aligned 20 bytes)
    abi_buf[76..96].copy_from_slice(vault_address);
    // Slot 3: bytes32 burnId
    abi_buf[96..128].copy_from_slice(burn_id);
    // Slot 4: address token
    abi_buf[140..160].copy_from_slice(token_address);
    // Slot 5: address recipient
    abi_buf[172..192].copy_from_slice(recipient_address);
    // Slot 6: uint256 amount
    abi_buf[216..224].copy_from_slice(&amount_micro_usd.to_be_bytes());
    // Slot 7: uint64 l1BurnSlot
    abi_buf[248..256].copy_from_slice(&l1_burn_slot.to_be_bytes());

    let struct_hash: [u8; 32] = Keccak256::digest(abi_buf).into();

    let mut eth_msg = [0u8; 28 + 32];
    eth_msg[0..28].copy_from_slice(b"\x19Ethereum Signed Message:\n32");
    eth_msg[28..60].copy_from_slice(&struct_hash);
    let digest: [u8; 32] = Keccak256::digest(eth_msg).into();

    (abi_buf, digest)
}

/// Derive the 20-byte Ethereum address from a secp256k1 `SigningKey`.
pub fn evm_address_from_signing_key(sk: &SecpSigningKey) -> [u8; 20] {
    let vk = sk.verifying_key();
    let uncompressed = vk.to_encoded_point(false);
    let pub_bytes = uncompressed.as_bytes();
    // Skip the 0x04 uncompressed tag byte; hash the 64-byte X||Y coordinates
    let hash: [u8; 32] = Keccak256::digest(&pub_bytes[1..65]).into();
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    addr
}

// ============================================================================
// TREASURY SIGNERS & TOKEN REGISTRY
// ============================================================================

pub struct TreasurySigners {
    pub svm_key: Option<Ed25519SigningKey>,
    pub evm_key: Option<SecpSigningKey>,
    pub solana_usdc_mint: String,
    pub solana_usdt_mint: String,
    pub hyperevm_vault: Option<[u8; 20]>,
    pub base_vault: Option<[u8; 20]>,
    pub ethereum_vault: Option<[u8; 20]>,
    pub bsc_vault: Option<[u8; 20]>,
}

impl TreasurySigners {
    pub fn from_env() -> Self {
        let svm_key = std::env::var("TREASURY_SVM_SIGNER_KEY")
            .or_else(|_| std::env::var("VAULT_SIGNER_PRIVATE_KEY"))
            .ok()
            .and_then(|raw| {
                let clean = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
                if clean.is_empty() {
                    return None;
                }
                let bytes = match hex::decode(clean) {
                    Ok(b) if b.len() == 32 => b,
                    _ => {
                        warn!("⚠️  TREASURY_SVM_SIGNER_KEY invalid (expected 64 hex chars)");
                        return None;
                    }
                };
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                let sk = Ed25519SigningKey::from_bytes(&arr);
                info!(
                    "🔐 Treasury SVM Burn-Proof signer pubkey: {}",
                    hex::encode(sk.verifying_key().to_bytes())
                );
                Some(sk)
            });

        let evm_key = std::env::var("TREASURY_EVM_SIGNER_KEY")
            .ok()
            .and_then(|raw| {
                let clean = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
                if clean.is_empty() {
                    return None;
                }
                let bytes = match hex::decode(clean) {
                    Ok(b) if b.len() == 32 => b,
                    _ => {
                        warn!("⚠️  TREASURY_EVM_SIGNER_KEY invalid (expected 64 hex chars)");
                        return None;
                    }
                };
                match SecpSigningKey::from_slice(&bytes) {
                    Ok(sk) => {
                        let addr = evm_address_from_signing_key(&sk);
                        info!(
                            "🔐 Treasury EVM Burn-Proof signer address: 0x{}",
                            hex::encode(addr)
                        );
                        Some(sk)
                    }
                    Err(e) => {
                        warn!("⚠️  TREASURY_EVM_SIGNER_KEY rejected: {e}");
                        None
                    }
                }
            });

        let parse_opt_vault = |var: &str| -> Option<[u8; 20]> {
            std::env::var(var)
                .ok()
                .and_then(|v| decode_evm_address(&v).ok())
        };

        Self {
            svm_key,
            evm_key,
            solana_usdc_mint: std::env::var("TREASURY_SOLANA_USDC_MINT")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_SOLANA_USDC_MINT.to_string()),
            solana_usdt_mint: std::env::var("TREASURY_SOLANA_USDT_MINT")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_SOLANA_USDT_MINT.to_string()),
            hyperevm_vault: parse_opt_vault("HYPEREVM_VAULT_ADDRESS"),
            base_vault: parse_opt_vault("BASE_VAULT_ADDRESS"),
            ethereum_vault: parse_opt_vault("ETHEREUM_VAULT_ADDRESS"),
            bsc_vault: parse_opt_vault("BSC_VAULT_ADDRESS"),
        }
    }

    pub fn svm_pubkey_hex(&self) -> Option<String> {
        self.svm_key
            .as_ref()
            .map(|sk| hex::encode(sk.verifying_key().to_bytes()))
    }

    pub fn evm_address_hex(&self) -> Option<String> {
        self.evm_key
            .as_ref()
            .map(|sk| format!("0x{}", hex::encode(evm_address_from_signing_key(sk))))
    }

    pub fn resolve_solana_mint(&self, symbol: &str, override_mint: Option<&str>) -> Result<[u8; 32], String> {
        if let Some(m) = override_mint.map(str::trim).filter(|s| !s.is_empty()) {
            return decode_solana_pubkey_32(m);
        }
        match symbol.trim().to_ascii_uppercase().as_str() {
            "USDC" => decode_solana_pubkey_32(&self.solana_usdc_mint),
            "USDT" => decode_solana_pubkey_32(&self.solana_usdt_mint),
            other => Err(format!("Unsupported Solana payout asset '{other}' (expected USDC or USDT)")),
        }
    }

    pub fn resolve_evm_vault_and_token(
        &self,
        chain: Chain,
        symbol: &str,
        override_token: Option<&str>,
    ) -> Result<(u64, [u8; 20], [u8; 20]), String> {
        let chain_id = evm_chain_id(chain)
            .ok_or_else(|| format!("Chain {:?} is not an EVM chain", chain))?;
        let vault = match chain {
            Chain::Hyperevm => self.hyperevm_vault,
            Chain::Base => self.base_vault,
            Chain::Ethereum => self.ethereum_vault,
            Chain::Bsc => self.bsc_vault,
            _ => None,
        }
        .ok_or_else(|| format!("EVM ReserveVault address not configured on L1 for {:?}", chain))?;

        if let Some(tok) = override_token.map(str::trim).filter(|s| !s.is_empty()) {
            let tok_arr = decode_evm_address(tok)?;
            return Ok((chain_id, vault, tok_arr));
        }

        let sym = symbol.trim().to_ascii_uppercase();
        let default_addr = match (chain, sym.as_str()) {
            (Chain::Hyperevm, "USDH") => std::env::var("TREASURY_HYPEREVM_USDH_ADDRESS")
                .unwrap_or_else(|_| DEFAULT_HYPEREVM_USDH.to_string()),
            (Chain::Hyperevm, "USDC") => std::env::var("TREASURY_HYPEREVM_USDC_ADDRESS")
                .unwrap_or_else(|_| DEFAULT_HYPEREVM_USDC.to_string()),
            (Chain::Base, "USDC") => std::env::var("TREASURY_BASE_USDC_ADDRESS")
                .unwrap_or_else(|_| DEFAULT_BASE_USDC.to_string()),
            (Chain::Ethereum, "USDC") => std::env::var("TREASURY_ETHEREUM_USDC_ADDRESS")
                .unwrap_or_else(|_| DEFAULT_ETHEREUM_USDC.to_string()),
            (Chain::Bsc, "USDC") => std::env::var("TREASURY_BSC_USDC_ADDRESS")
                .unwrap_or_else(|_| DEFAULT_BSC_USDC.to_string()),
            (Chain::Bsc, "USDT") => std::env::var("TREASURY_BSC_USDT_ADDRESS")
                .unwrap_or_else(|_| DEFAULT_BSC_USDT.to_string()),
            _ => {
                return Err(format!(
                    "Unsupported EVM asset '{}' on {:?}",
                    sym, chain
                ))
            }
        };
        let tok_arr = decode_evm_address(&default_addr)?;
        Ok((chain_id, vault, tok_arr))
    }

    /// Construct & sign a `TreasuryBurnRecord` (before committing to ReDB).
    pub fn sign_burn_record(
        &self,
        burner_l1_address: &str,
        bb_lamports: u64,
        chain: Chain,
        destination_asset: &str,
        destination_address: &str,
        destination_token_override: Option<&str>,
        l1_slot: u64,
        burned_at_unix: u64,
        nonce: &str,
    ) -> Result<TreasuryBurnRecord, String> {
        if bb_lamports == 0 {
            return Err("bb_lamports must be > 0".to_string());
        }
        let asset_upper = destination_asset.trim().to_ascii_uppercase();
        let dest_trimmed = destination_address.trim();

        // Deterministic 32-byte burn_id (64-char lowercase hex)
        let burn_id_preimage = format!(
            "BB_TREASURY_BURN_V1:{}:{}:{}:{}:{}:{}:{}",
            burner_l1_address,
            chain_canonical_label(chain),
            asset_upper,
            dest_trimmed,
            bb_lamports,
            l1_slot,
            nonce
        );
        let burn_id_bytes: [u8; 32] = Sha256::digest(burn_id_preimage.as_bytes()).into();
        let burn_id_hex = hex::encode(burn_id_bytes);
        let l1_tx_id = format!("tburn_{}", &burn_id_hex[..24]);

        // Exact 1:1 integer peg: 100,000 BB lamports (1 BB) == 100,000 micro-USD ($0.10)
        let payout_micro_usd = bb_lamports;

        match chain {
            Chain::Solana => {
                let sk = self.svm_key.as_ref().ok_or_else(|| {
                    "TREASURY_SVM_SIGNER_KEY not configured on L1 — Solana burns disabled".to_string()
                })?;
                let mint_32 = self.resolve_solana_mint(&asset_upper, destination_token_override)?;
                let recipient_32 = decode_solana_pubkey_32(dest_trimmed)?;

                let msg = build_svm_burn_proof_message(
                    &burn_id_bytes,
                    &mint_32,
                    &recipient_32,
                    payout_micro_usd,
                    l1_slot,
                );
                let payload_hash: [u8; 32] = Sha256::digest(msg).into();
                let sig = sk.sign(&msg);
                let pubkey_bytes = sk.verifying_key().to_bytes();

                Ok(TreasuryBurnRecord {
                    burn_id: burn_id_hex,
                    l1_tx_id,
                    l1_slot,
                    burned_at_unix,
                    burner_l1_address: burner_l1_address.to_string(),
                    destination_chain: Chain::Solana as i32,
                    destination_address: dest_trimmed.to_string(),
                    destination_asset: asset_upper,
                    burned_bb_lamports: bb_lamports,
                    payout_micro_usd,
                    proof_scheme: ProofScheme::Ed25519 as i32,
                    payload_hash_hex: hex::encode(payload_hash),
                    canonical_payload_hex: hex::encode(msg),
                    signer_pubkey_hex: hex::encode(pubkey_bytes),
                    signature_hex: hex::encode(sig.to_bytes()),
                    settled: false,
                    settlement_tx_hash: None,
                    settled_micro_usd: None,
                    settled_at_unix: None,
                })
            }
            Chain::Ethereum | Chain::Base | Chain::Hyperevm | Chain::Bsc => {
                let sk = self.evm_key.as_ref().ok_or_else(|| {
                    "TREASURY_EVM_SIGNER_KEY not configured on L1 — EVM burns disabled".to_string()
                })?;
                let (chain_id, vault_20, token_20) = self.resolve_evm_vault_and_token(
                    chain,
                    &asset_upper,
                    destination_token_override,
                )?;
                let recipient_20 = decode_evm_address(dest_trimmed)?;

                let (abi_payload, digest) = build_evm_burn_proof_payload_and_digest(
                    chain_id,
                    &vault_20,
                    &burn_id_bytes,
                    &token_20,
                    &recipient_20,
                    payout_micro_usd,
                    l1_slot,
                );

                let (sig, recid) = sk
                    .sign_prehash_recoverable(&digest)
                    .map_err(|e| format!("secp256k1 signing failed: {e}"))?;
                let mut sig65 = [0u8; 65];
                sig65[0..64].copy_from_slice(&sig.to_bytes());
                sig65[64] = recid.to_byte() + 27;

                // 20-byte EVM address (so `l1-grpc.ts` maps `0x${pubkeyBuf.toString("hex")}`)
                let evm_addr_20 = evm_address_from_signing_key(sk);

                Ok(TreasuryBurnRecord {
                    burn_id: burn_id_hex,
                    l1_tx_id,
                    l1_slot,
                    burned_at_unix,
                    burner_l1_address: burner_l1_address.to_string(),
                    destination_chain: chain as i32,
                    destination_address: dest_trimmed.to_string(),
                    destination_asset: asset_upper,
                    burned_bb_lamports: bb_lamports,
                    payout_micro_usd,
                    proof_scheme: ProofScheme::Secp256k1Evm as i32,
                    payload_hash_hex: hex::encode(digest),
                    canonical_payload_hex: hex::encode(abi_payload),
                    signer_pubkey_hex: hex::encode(evm_addr_20),
                    signature_hex: hex::encode(sig65),
                    settled: false,
                    settlement_tx_hash: None,
                    settled_micro_usd: None,
                    settled_at_unix: None,
                })
            }
            Chain::Unspecified => Err("destination_chain cannot be Unspecified".to_string()),
        }
    }
}

pub fn burn_record_to_proto(rec: &TreasuryBurnRecord) -> PendingBurn {
    PendingBurn {
        burn_id: rec.burn_id.clone(),
        l1_tx_id: rec.l1_tx_id.clone(),
        l1_slot: rec.l1_slot,
        burned_at_unix: rec.burned_at_unix,
        burner_l1_address: rec.burner_l1_address.clone(),
        destination_chain: rec.destination_chain,
        destination_address: rec.destination_address.clone(),
        destination_asset: rec.destination_asset.clone(),
        burned_bb_lamports: rec.burned_bb_lamports,
        payout_micro_usd: rec.payout_micro_usd,
        proof: Some(BurnProof {
            scheme: rec.proof_scheme,
            payload_hash: hex::decode(&rec.payload_hash_hex).unwrap_or_default(),
            canonical_payload: hex::decode(&rec.canonical_payload_hex).unwrap_or_default(),
            signer_pubkey: hex::decode(&rec.signer_pubkey_hex).unwrap_or_default(),
            signature: hex::decode(&rec.signature_hex).unwrap_or_default(),
        }),
    }
}

/// Core synchronous helper executing an authenticated user burn on L1, emitting
/// PoH ledger + L2 balance stream + `SubscribeBurns` notifications.
pub fn execute_treasury_burn(
    blockchain: &ConcurrentBlockchain,
    signers: &TreasurySigners,
    current_slot: &AtomicU64,
    block_producer: Option<&BlockProducer>,
    balance_event_tx: Option<&broadcast::Sender<BalanceUpdateEvent>>,
    burn_event_tx: Option<&broadcast::Sender<PendingBurn>>,
    wallet_address: &str,
    bb_lamports: u64,
    chain: Chain,
    destination_asset: &str,
    destination_address: &str,
    destination_token_override: Option<&str>,
    nonce: &str,
) -> Result<(TreasuryBurnRecord, u64), String> {
    let wallet_pk_bytes = decode_solana_pubkey_32(wallet_address)?;
    let wallet_pk = solana_sdk::pubkey::Pubkey::new_from_array(wallet_pk_bytes);
    if is_reserved_pda(&wallet_pk) {
        return Err("Reserved protocol PDA cannot initiate treasury burns".to_string());
    }

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let slot = current_slot.load(Ordering::Relaxed);

    let signed_record = signers.sign_burn_record(
        wallet_address,
        bb_lamports,
        chain,
        destination_asset,
        destination_address,
        destination_token_override,
        slot,
        now_unix,
        nonce,
    )?;

    let (committed, new_balance_lamports) =
        blockchain.atomic_treasury_gateway_burn(&signed_record)?;

    if let Some(bp) = block_producer {
        let proto_tx = ProtoTx {
            hash: committed.l1_tx_id.clone(),
            from: wallet_address.to_string(),
            timestamp: now_unix,
            data: TxData::VaultBurn {
                bb_burned: bb_lamports,
                wusdt_credited: committed.payout_micro_usd,
                poh_slot: slot,
            },
            signature: committed.signature_hex.clone(),
            signer_pubkey: committed.signer_pubkey_hex.clone(),
        };
        bp.record_executed_transaction(proto_tx);
    }

    if let Some(bal_tx) = balance_event_tx {
        let _ = bal_tx.send(BalanceUpdateEvent {
            address: wallet_address.to_string(),
            new_balance_lamports,
            delta_lamports: 0,
            slot,
            timestamp: now_unix,
            block_hash: String::new(),
        });
    }

    if let Some(btx) = burn_event_tx {
        let _ = btx.send(burn_record_to_proto(&committed));
    }

    Ok((committed, new_balance_lamports))
}

// ============================================================================
// gRPC SERVER IMPLEMENTATION (`TreasuryGatewayService`)
// ============================================================================

pub struct BlackBookTreasuryGatewayService {
    pub blockchain: ConcurrentBlockchain,
    pub current_slot: Arc<AtomicU64>,
    pub block_producer: Arc<BlockProducer>,
    pub balance_event_tx: broadcast::Sender<BalanceUpdateEvent>,
    pub burn_event_tx: broadcast::Sender<PendingBurn>,
    pub api_key: String,
}

impl BlackBookTreasuryGatewayService {
    pub fn new(
        blockchain: ConcurrentBlockchain,
        current_slot: Arc<AtomicU64>,
        block_producer: Arc<BlockProducer>,
        balance_event_tx: broadcast::Sender<BalanceUpdateEvent>,
        burn_event_tx: broadcast::Sender<PendingBurn>,
        api_key: String,
    ) -> Self {
        Self {
            blockchain,
            current_slot,
            block_producer,
            balance_event_tx,
            burn_event_tx,
            api_key,
        }
    }

    pub fn into_server(self) -> TreasuryGatewayServiceServer<Self> {
        TreasuryGatewayServiceServer::new(self)
    }

    fn verify_auth<T>(&self, req: &Request<T>) -> Result<(), Status> {
        let expected = self.api_key.trim().as_bytes();
        if expected.is_empty() {
            return Err(Status::unavailable(
                "TreasuryGatewayService disabled: BB_L1_API_KEY is not configured on L1",
            ));
        }

        let meta = req.metadata();
        if let Some(val) = meta.get("x-api-key").and_then(|v| v.to_str().ok()) {
            if ct_eq(val.trim().as_bytes(), expected) {
                return Ok(());
            }
        }
        if let Some(val) = meta.get("authorization").and_then(|v| v.to_str().ok()) {
            let token = val
                .trim()
                .strip_prefix("Bearer ")
                .or_else(|| val.trim().strip_prefix("bearer "))
                .unwrap_or(val.trim());
            if ct_eq(token.trim().as_bytes(), expected) {
                return Ok(());
            }
        }

        Err(Status::unauthenticated(
            "Invalid or missing BB_L1_API_KEY credentials",
        ))
    }
}

type BurnStream = Pin<Box<dyn Stream<Item = Result<PendingBurn, Status>> + Send>>;

#[tonic::async_trait]
impl TreasuryGatewayService for BlackBookTreasuryGatewayService {
    type SubscribeBurnsStream = BurnStream;

    async fn mint_from_deposit(
        &self,
        request: Request<MintFromDepositRequest>,
    ) -> Result<Response<MintFromDepositResponse>, Status> {
        self.verify_auth(&request)?;
        let req = request.into_inner();

        let idem = req.idempotency_key.trim().to_string();
        if idem.is_empty() {
            return Ok(Response::new(MintFromDepositResponse {
                ok: false,
                error: "idempotency_key is required".to_string(),
                ..Default::default()
            }));
        }
        if req.source_chain == Chain::Unspecified as i32 {
            return Ok(Response::new(MintFromDepositResponse {
                ok: false,
                error: "source_chain cannot be CHAIN_UNSPECIFIED".to_string(),
                ..Default::default()
            }));
        }
        if req.source_tx_hash.trim().is_empty() {
            return Ok(Response::new(MintFromDepositResponse {
                ok: false,
                error: "source_tx_hash is required".to_string(),
                ..Default::default()
            }));
        }
        if req.amount_micro_usd == 0 {
            return Ok(Response::new(MintFromDepositResponse {
                ok: false,
                error: "amount_micro_usd must be > 0".to_string(),
                ..Default::default()
            }));
        }

        let recipient = req.recipient_l1_address.trim().to_string();
        let recipient_pk_bytes = match decode_solana_pubkey_32(&recipient) {
            Ok(b) => b,
            Err(e) => {
                return Ok(Response::new(MintFromDepositResponse {
                    ok: false,
                    error: format!("Invalid recipient_l1_address: {e}"),
                    ..Default::default()
                }));
            }
        };
        let recipient_pk = solana_sdk::pubkey::Pubkey::new_from_array(recipient_pk_bytes);
        if is_reserved_pda(&recipient_pk) {
            return Ok(Response::new(MintFromDepositResponse {
                ok: false,
                error: "Cannot mint directly to a reserved protocol PDA".to_string(),
                ..Default::default()
            }));
        }

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let slot = self.current_slot.load(Ordering::Relaxed);

        let tx_hash_digest: [u8; 32] =
            Sha256::digest(format!("BB_TREASURY_MINT_V1:{idem}").as_bytes()).into();
        let l1_tx_id = format!("tmint_{}", &hex::encode(tx_hash_digest)[..24]);

        // Exact 1:1 integer peg: 1,000,000 micro-USD == 1,000,000 BB lamports (10 BB)
        let minted_bb_lamports = req.amount_micro_usd;

        let template = TreasuryMintRecord {
            idempotency_key: idem.clone(),
            source_chain: req.source_chain,
            source_tx_hash: req.source_tx_hash.trim().to_string(),
            log_index: req.log_index,
            source_asset: req.source_asset.trim().to_ascii_uppercase(),
            sender_address: req.sender_address.trim().to_string(),
            recipient_l1_address: recipient.clone(),
            amount_micro_usd: req.amount_micro_usd,
            minted_bb_lamports,
            l1_tx_id,
            l1_slot: slot,
            new_recipient_balance_lamports: 0,
            new_total_supply_lamports: 0,
            observed_at_unix: if req.observed_at_unix > 0 {
                req.observed_at_unix
            } else {
                now_unix
            },
            minted_at_unix: now_unix,
        };

        let bc = self.blockchain.clone();
        let commit_res =
            tokio::task::spawn_blocking(move || bc.atomic_treasury_gateway_mint(&template))
                .await
                .map_err(|e| Status::internal(format!("Mint task join error: {e}")))?;

        match commit_res {
            Ok((committed, already_minted)) => {
                if !already_minted {
                    let proto_tx = ProtoTx {
                        hash: committed.l1_tx_id.clone(),
                        from: recipient.clone(),
                        timestamp: now_unix,
                        data: TxData::DepositUsdt {
                            usdt_amount: committed.amount_micro_usd,
                            external_tx_hash: Some(committed.idempotency_key.clone()),
                        },
                        signature: "treasury_gateway_mint".to_string(),
                        signer_pubkey: "TREASURY_GATEWAY".to_string(),
                    };
                    self.block_producer.record_executed_transaction(proto_tx);

                    let _ = self.balance_event_tx.send(BalanceUpdateEvent {
                        address: recipient,
                        new_balance_lamports: committed.new_recipient_balance_lamports,
                        delta_lamports: 0,
                        slot: committed.l1_slot,
                        timestamp: now_unix,
                        block_hash: String::new(),
                    });
                }

                Ok(Response::new(MintFromDepositResponse {
                    ok: true,
                    already_minted,
                    minted_bb_lamports: committed.minted_bb_lamports,
                    l1_tx_id: committed.l1_tx_id,
                    l1_slot: committed.l1_slot,
                    new_recipient_balance_lamports: committed.new_recipient_balance_lamports,
                    new_total_supply_lamports: self.blockchain.svm_accounts.total_lamports(),
                    error: String::new(),
                }))
            }
            Err(e) => Ok(Response::new(MintFromDepositResponse {
                ok: false,
                error: e,
                ..Default::default()
            })),
        }
    }

    async fn get_total_supply(
        &self,
        request: Request<GetTotalSupplyRequest>,
    ) -> Result<Response<GetTotalSupplyResponse>, Status> {
        self.verify_auth(&request)?;

        let total_supply_lamports = self.blockchain.svm_accounts.total_lamports();
        let total_supply_bb = format_bb_lamports_exact(total_supply_lamports);
        let slot = self.current_slot.load(Ordering::Relaxed);
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let bc = self.blockchain.clone();
        let ((pending_burn_lamports, pending_burn_count), tip_hash) =
            tokio::task::spawn_blocking(move || {
                let totals = bc.pending_treasury_burn_totals().unwrap_or((0, 0));
                let hash_bytes = bc
                    .recover_chain_tip()
                    .ok()
                    .flatten()
                    .and_then(|(_, h)| hex::decode(h).ok())
                    .unwrap_or_default();
                (totals, hash_bytes)
            })
            .await
            .map_err(|e| Status::internal(format!("Supply query join error: {e}")))?;

        Ok(Response::new(GetTotalSupplyResponse {
            total_supply_lamports,
            total_supply_bb,
            pending_burn_lamports,
            pending_burn_count,
            l1_slot: slot,
            l1_block_hash: tip_hash,
            timestamp_unix: now_unix,
        }))
    }

    async fn get_pending_burns(
        &self,
        request: Request<GetPendingBurnsRequest>,
    ) -> Result<Response<GetPendingBurnsResponse>, Status> {
        self.verify_auth(&request)?;
        let req = request.into_inner();
        let slot = self.current_slot.load(Ordering::Relaxed);

        let bc = self.blockchain.clone();
        let records = tokio::task::spawn_blocking(move || {
            bc.list_pending_treasury_burns(req.destination_chain, req.from_slot, req.limit as usize)
        })
        .await
        .map_err(|e| Status::internal(format!("Pending burns join error: {e}")))?
        .map_err(Status::internal)?;

        let burns = records.iter().map(burn_record_to_proto).collect();
        Ok(Response::new(GetPendingBurnsResponse {
            burns,
            l1_slot: slot,
        }))
    }

    async fn subscribe_burns(
        &self,
        request: Request<SubscribeBurnsRequest>,
    ) -> Result<Response<Self::SubscribeBurnsStream>, Status> {
        self.verify_auth(&request)?;
        let req = request.into_inner();
        let dest_filter = req.destination_chain;
        let from_slot = req.from_slot;

        // Subscribe BEFORE taking the initial snapshot so zero burns are missed in between.
        let mut rx = self.burn_event_tx.subscribe();
        let bc = self.blockchain.clone();
        let backlog = if from_slot > 0 {
            tokio::task::spawn_blocking(move || {
                bc.list_pending_treasury_burns(dest_filter, from_slot, 500)
            })
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default()
        } else {
            Vec::new()
        };

        let out_stream = async_stream::try_stream! {
            let mut seen = std::collections::HashSet::new();
            for rec in backlog {
                seen.insert(rec.burn_id.clone());
                yield burn_record_to_proto(&rec);
            }

            loop {
                match rx.recv().await {
                    Ok(pb) => {
                        if dest_filter != 0 && pb.destination_chain != dest_filter {
                            continue;
                        }
                        if pb.l1_slot < from_slot {
                            continue;
                        }
                        if seen.insert(pb.burn_id.clone()) {
                            yield pb;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!("SubscribeBurns consumer lagged by {} event(s); client should poll GetPendingBurns", skipped);
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        };

        Ok(Response::new(Box::pin(out_stream)))
    }

    async fn ack_burn_settled(
        &self,
        request: Request<AckBurnSettledRequest>,
    ) -> Result<Response<AckBurnSettledResponse>, Status> {
        self.verify_auth(&request)?;
        let req = request.into_inner();
        let burn_id = req.burn_id.trim().to_string();
        let tx_hash = req.settlement_tx_hash.trim().to_string();
        let slot = self.current_slot.load(Ordering::Relaxed);
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let settled_at = if req.settled_at_unix > 0 {
            req.settled_at_unix
        } else {
            now_unix
        };

        if burn_id.is_empty() || tx_hash.is_empty() {
            return Ok(Response::new(AckBurnSettledResponse {
                ok: false,
                already_acked: false,
                l1_slot: slot,
                error: "burn_id and settlement_tx_hash are required".to_string(),
            }));
        }

        let bc = self.blockchain.clone();
        let dest_chain = req.destination_chain;
        let settled_micro = req.settled_micro_usd;
        let res = tokio::task::spawn_blocking(move || {
            bc.atomic_treasury_ack_burn_settled(
                &burn_id,
                dest_chain,
                &tx_hash,
                settled_micro,
                settled_at,
            )
        })
        .await
        .map_err(|e| Status::internal(format!("AckBurnSettled join error: {e}")))?;

        match res {
            Ok((_rec, already_acked)) => Ok(Response::new(AckBurnSettledResponse {
                ok: true,
                already_acked,
                l1_slot: slot,
                error: String::new(),
            })),
            Err(e) => Ok(Response::new(AckBurnSettledResponse {
                ok: false,
                already_acked: false,
                l1_slot: slot,
                error: e,
            })),
        }
    }
}

// ============================================================================
// UNIT TESTS — Solvency, Idempotency, Solana Ed25519 & EVM secp256k1 Proofs
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _};
    use k256::ecdsa::{RecoveryId, Signature as SecpSignature, VerifyingKey as SecpVerifyingKey};
    use crate::runtime::{create_poh_service_with_slot, LeaderSchedule, PoHConfig};
    use parking_lot::RwLock;

    fn make_test_service(api_key: &str) -> (BlackBookTreasuryGatewayService, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("treasury_test.redb");
        let bc = ConcurrentBlockchain::new(db_path.to_str().unwrap()).expect("init redb");
        let slot = Arc::new(AtomicU64::new(42_000));
        let poh = create_poh_service_with_slot(PoHConfig::default(), slot.clone());
        let sched = Arc::new(RwLock::new(LeaderSchedule::new()));
        let bp = Arc::new(BlockProducer::new(
            bc.clone(),
            poh,
            sched,
            slot.clone(),
            "test-validator".to_string(),
        ));
        let (bal_tx, _) = broadcast::channel(64);
        let (burn_tx, _) = broadcast::channel(64);
        let svc = BlackBookTreasuryGatewayService::new(
            bc,
            slot,
            bp,
            bal_tx,
            burn_tx,
            api_key.to_string(),
        );
        (svc, dir)
    }

    fn authed_req<T>(inner: T, key: &str) -> Request<T> {
        let mut req = Request::new(inner);
        req.metadata_mut()
            .insert("authorization", format!("Bearer {key}").parse().unwrap());
        req
    }

    #[test]
    fn svm_burn_proof_matches_anchor_128_byte_layout_and_verifies() {
        let svm_sk = Ed25519SigningKey::from_bytes(&[7u8; 32]);
        let signers = TreasurySigners {
            svm_key: Some(svm_sk.clone()),
            evm_key: None,
            solana_usdc_mint: DEFAULT_SOLANA_USDC_MINT.to_string(),
            solana_usdt_mint: DEFAULT_SOLANA_USDT_MINT.to_string(),
            hyperevm_vault: None,
            base_vault: None,
            ethereum_vault: None,
            bsc_vault: None,
        };

        let user_sk = Ed25519SigningKey::from_bytes(&[11u8; 32]);
        let user_addr = bs58::encode(user_sk.verifying_key().to_bytes()).into_string();
        let onekey_dest = bs58::encode([22u8; 32]).into_string();

        let rec = signers
            .sign_burn_record(
                &user_addr,
                49_500_000, // 495.00000 BB == $49.50 USDC
                Chain::Solana,
                "USDC",
                &onekey_dest,
                None,
                8_650_000,
                1_796_200_000,
                "nonce-1",
            )
            .expect("sign_burn_record");

        assert_eq!(rec.burn_id.len(), 64);
        assert_eq!(rec.payout_micro_usd, 49_500_000);
        let payload = hex::decode(&rec.canonical_payload_hex).unwrap();
        assert_eq!(payload.len(), 128);
        assert_eq!(&payload[0..16], b"BB_BURN_PROOF_V1");
        assert_eq!(&payload[16..48], hex::decode(&rec.burn_id).unwrap().as_slice());
        assert_eq!(
            &payload[48..80],
            bs58::decode(DEFAULT_SOLANA_USDC_MINT).into_vec().unwrap().as_slice()
        );
        assert_eq!(&payload[80..112], &[22u8; 32]);
        assert_eq!(u64::from_le_bytes(payload[112..120].try_into().unwrap()), 49_500_000);
        assert_eq!(u64::from_le_bytes(payload[120..128].try_into().unwrap()), 8_650_000);

        let sig_bytes: [u8; 64] = hex::decode(&rec.signature_hex).unwrap().try_into().unwrap();
        let sig = Ed25519Signature::from_bytes(&sig_bytes);
        assert!(svm_sk.verifying_key().verify(&payload, &sig).is_ok());
    }

    #[test]
    fn evm_burn_proof_recovers_exact_signer_address_with_eip191() {
        let evm_sk = SecpSigningKey::from_slice(&[9u8; 32]).expect("secp key");
        let expected_addr = evm_address_from_signing_key(&evm_sk);
        let base_vault = decode_evm_address("0x2222222222222222222222222222222222222222").unwrap();

        let signers = TreasurySigners {
            svm_key: None,
            evm_key: Some(evm_sk),
            solana_usdc_mint: DEFAULT_SOLANA_USDC_MINT.to_string(),
            solana_usdt_mint: DEFAULT_SOLANA_USDT_MINT.to_string(),
            hyperevm_vault: None,
            base_vault: Some(base_vault),
            ethereum_vault: None,
            bsc_vault: None,
        };

        let user_addr = bs58::encode([33u8; 32]).into_string();
        let rec = signers
            .sign_burn_record(
                &user_addr,
                25_000_000, // 250.00000 BB == $25.00 USDC
                Chain::Base,
                "USDC",
                "0x3333333333333333333333333333333333333333",
                None,
                777,
                1_796_200_000,
                "evm-nonce-1",
            )
            .expect("evm sign");

        assert_eq!(hex::decode(&rec.signer_pubkey_hex).unwrap(), expected_addr);
        let sig65 = hex::decode(&rec.signature_hex).unwrap();
        assert_eq!(sig65.len(), 65);
        assert!(sig65[64] == 27 || sig65[64] == 28);

        let digest = hex::decode(&rec.payload_hash_hex).unwrap();
        let rec_id = RecoveryId::from_byte(sig65[64] - 27).unwrap();
        let secp_sig = SecpSignature::from_slice(&sig65[0..64]).unwrap();
        let recovered_vk =
            SecpVerifyingKey::recover_from_prehash(&digest, &secp_sig, rec_id).unwrap();
        let uncompressed = recovered_vk.to_encoded_point(false);
        let hash: [u8; 32] = Keccak256::digest(&uncompressed.as_bytes()[1..65]).into();
        assert_eq!(&hash[12..32], expected_addr.as_slice());
    }

    #[tokio::test]
    async fn full_cycle_mint_idempotency_supply_burn_and_ack() {
        let api_key = "super-secret-treasury-key";
        let (svc, _dir) = make_test_service(api_key);
        let svm_sk = Ed25519SigningKey::from_bytes(&[5u8; 32]);
        let signers = TreasurySigners {
            svm_key: Some(svm_sk),
            evm_key: None,
            solana_usdc_mint: DEFAULT_SOLANA_USDC_MINT.to_string(),
            solana_usdt_mint: DEFAULT_SOLANA_USDT_MINT.to_string(),
            hyperevm_vault: None,
            base_vault: None,
            ethereum_vault: None,
            bsc_vault: None,
        };

        // 1. Reject unauthenticated gRPC request
        let bad_res = svc
            .get_total_supply(Request::new(GetTotalSupplyRequest {}))
            .await;
        assert!(bad_res.is_err());

        // 2. Mint $50.00 USDC -> 500.00000 BB (50,000,000 lamports)
        let user_addr = bs58::encode([44u8; 32]).into_string();
        let mint_req = MintFromDepositRequest {
            idempotency_key: "solana:tx_50usdc:0".to_string(),
            source_chain: Chain::Solana as i32,
            source_tx_hash: "tx_50usdc".to_string(),
            log_index: 0,
            source_asset: "USDC".to_string(),
            sender_address: bs58::encode([45u8; 32]).into_string(),
            recipient_l1_address: user_addr.clone(),
            amount_micro_usd: 50_000_000,
            confirmations: 32,
            observed_at_unix: 1_796_200_000,
        };

        let m1 = svc
            .mint_from_deposit(authed_req(mint_req.clone(), api_key))
            .await
            .unwrap()
            .into_inner();
        assert!(m1.ok);
        assert!(!m1.already_minted);
        assert_eq!(m1.minted_bb_lamports, 50_000_000);
        assert_eq!(m1.new_recipient_balance_lamports, 50_000_000);

        // 3. Replay exact same idempotency_key -> 0 additional lamports minted
        let m2 = svc
            .mint_from_deposit(authed_req(mint_req, api_key))
            .await
            .unwrap()
            .into_inner();
        assert!(m2.ok);
        assert!(m2.already_minted);
        assert_eq!(svc.blockchain.get_balance_lamports(&user_addr), 50_000_000);
        assert_eq!(svc.blockchain.svm_accounts.total_lamports(), 50_000_000);

        // 4. Burn 495.00000 BB (49,500,000 lamports) -> $49.50 USDC pending burn
        let onekey_dest = bs58::encode([99u8; 32]).into_string();
        let (burn_rec, rem_bal) = execute_treasury_burn(
            &svc.blockchain,
            &signers,
            &svc.current_slot,
            Some(&svc.block_producer),
            Some(&svc.balance_event_tx),
            Some(&svc.burn_event_tx),
            &user_addr,
            49_500_000,
            Chain::Solana,
            "USDC",
            &onekey_dest,
            None,
            "burn-nonce-1",
        )
        .expect("burn");
        assert_eq!(rem_bal, 500_000); // 5.00000 BB remaining

        // 5. Check GetTotalSupply & GetPendingBurns
        let sup = svc
            .get_total_supply(authed_req(GetTotalSupplyRequest {}, api_key))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(sup.total_supply_lamports, 500_000);
        assert_eq!(sup.total_supply_bb, "5.00000");
        assert_eq!(sup.pending_burn_lamports, 49_500_000);
        assert_eq!(sup.pending_burn_count, 1);

        let pending = svc
            .get_pending_burns(authed_req(
                GetPendingBurnsRequest {
                    destination_chain: Chain::Unspecified as i32,
                    limit: 10,
                    from_slot: 0,
                },
                api_key,
            ))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(pending.burns.len(), 1);
        assert_eq!(pending.burns[0].burn_id, burn_rec.burn_id);

        // 6. AckBurnSettled -> removes from pending, idempotent on replay
        let ack1 = svc
            .ack_burn_settled(authed_req(
                AckBurnSettledRequest {
                    burn_id: burn_rec.burn_id.clone(),
                    destination_chain: Chain::Solana as i32,
                    settlement_tx_hash: "sol_redeem_tx_1".to_string(),
                    settled_micro_usd: 49_500_000,
                    settled_at_unix: 1_796_200_050,
                },
                api_key,
            ))
            .await
            .unwrap()
            .into_inner();
        assert!(ack1.ok);
        assert!(!ack1.already_acked);

        let ack2 = svc
            .ack_burn_settled(authed_req(
                AckBurnSettledRequest {
                    burn_id: burn_rec.burn_id,
                    destination_chain: Chain::Solana as i32,
                    settlement_tx_hash: "sol_redeem_tx_1".to_string(),
                    settled_micro_usd: 49_500_000,
                    settled_at_unix: 1_796_200_050,
                },
                api_key,
            ))
            .await
            .unwrap()
            .into_inner();
        assert!(ack2.ok);
        assert!(ack2.already_acked);

        let pending_after = svc
            .get_pending_burns(authed_req(
                GetPendingBurnsRequest {
                    destination_chain: Chain::Unspecified as i32,
                    limit: 10,
                    from_slot: 0,
                },
                api_key,
            ))
            .await
            .unwrap()
            .into_inner();
        assert!(pending_after.burns.is_empty());
    }
}
