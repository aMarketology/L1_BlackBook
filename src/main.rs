mod contracts;
mod auth;
#[path = "watcher/webhook.rs"]
mod watcher_webhook;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::net::SocketAddr;

use tokio::signal;
use parking_lot::RwLock;

use tracing::{info, warn, error};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use axum::{
    routing::{get, post},
    Router,
    Json,
    extract::{State, Path, Query},
    response::IntoResponse,
    http::StatusCode,
};

use solana_sdk::account::ReadableAccount;
use tower_http::cors::{CorsLayer, Any, AllowOrigin};
use axum::http::HeaderValue;
use tower_http::trace::TraceLayer;
use axum::extract::DefaultBodyLimit;
use serde::Deserialize;
use clap::Parser;

// ============================================================================
// CLI ARGUMENTS
// ============================================================================

/// Node operating mode: Writer produces blocks, Reader consumes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum NodeMode {
    /// Single writer node: runs PoH clock, produces blocks, serves relay to readers
    Writer,
    /// Reader node: subscribes to writer relay, verifies + stores blocks, serves RPC
    Reader,
}

impl std::fmt::Display for NodeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodeMode::Writer => write!(f, "writer"),
            NodeMode::Reader => write!(f, "reader"),
        }
    }
}

/// BlackBook L1 — Consortium / Permissioned Settlement Layer
#[derive(Parser, Debug)]
#[command(name = "blackbook-l1", version = VERSION, about = "PoH blockchain node")]
pub struct NodeConfig {
    /// Node mode: writer (block producer) or reader (block consumer)
    #[arg(long, default_value = "writer", value_enum)]
    pub mode: NodeMode,

    /// Validator identity name (used in leader schedule + logs)
    #[arg(long, default_value = "genesis_validator")]
    pub identity: String,

    /// Address of the writer node's gRPC relay (reader mode only)
    #[arg(long, default_value = "http://127.0.0.1:50051")]
    pub writer_addr: String,

    /// Port for the gRPC relay service (writer) or gRPC client target (reader)
    #[arg(long, default_value_t = 50051)]
    pub grpc_port: u16,

    /// HTTP port (wallet UI, REST endpoints; internal/sequencer/admin routes guarded by loopback-only ConnectInfo + proxy-header 404)
    #[arg(long, default_value_t = 8080)]
    pub http_port: u16,

    /// Solana JSON-RPC port
    #[arg(long, default_value_t = 8899)]
    pub rpc_port: u16,

    /// Override the ReDB database path (defaults to REDB_PATH env var)
    /// Useful for running a Reader node alongside a local Writer without
    /// sharing the same database file.
    #[arg(long)]
    pub redb_path: Option<String>,

    /// Offline maintenance: strip historical 0-tx block/slot bloat, verify 1:1
    /// account/lock/root/tx invariants, back up `<db>.pre-compact.bak`, and
    /// atomically replace `<db>` with a freshly compacted ReDB file.
    /// BlackBookL1 MUST be stopped before running this command.
    #[arg(long, visible_alias = "prune-empty-blocks", default_value_t = false)]
    pub compact_db: bool,

    /// Offline read-only audit: print exact per-table row counts, key/value
    /// byte totals, B-tree page stats, and 0-tx vs >0-tx block breakdown.
    /// BlackBookL1 MUST be stopped on Windows due to mandatory ReDB file lock.
    #[arg(long, default_value_t = false)]
    pub audit_db: bool,
}

// ============================================================================
// MODULES
// ============================================================================

use layer1::storage;
use layer1::poh_blockchain;
use layer1::svm;
use layer1::solana_rpc;
use layer1::relay;
use layer1::settlement;
use layer1::treasury_gateway;
use layer1::reader;
use layer1::watcher;
use layer1::protocol;
use layer1::runtime;

// ============================================================================
// MODULE IMPORTS
// ============================================================================

use storage::ConcurrentBlockchain;

// Solana-style consensus infrastructure
use runtime::{
    PoHConfig, SharedPoHService, create_poh_service_with_slot, run_poh_clock,
    TransactionPipeline, LeaderSchedule, GulfStreamService,
    ParallelScheduler,
    TowerBFT,
};
use runtime::core::{
    NetworkThrottler, CircuitBreaker, LocalizedFeeMarket, AccountMetadata,
};

use poh_blockchain::{
    BlockProducer, FinalizedBlock, FinalityTracker,
    TurbineShredder, TurbinePropagator,
};

/// Resolve the HTTP / UDP bind host (defaults to loopback `127.0.0.1`, override via `L1_BIND_HOST`).
fn resolve_bind_host_with(explicit: Option<&str>, fallback: Option<&str>) -> String {
    for candidate in [explicit, fallback] {
        if let Some(val) = candidate {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

fn resolve_http_bind_host() -> String {
    let base = std::env::var("L1_BIND_HOST").ok();
    resolve_bind_host_with(base.as_deref(), None)
}

/// True when any reverse-proxy / tunnel forwarding header is present.
fn has_proxy_headers(headers: &axum::http::HeaderMap) -> bool {
    headers.contains_key("cf-connecting-ip")
        || headers.contains_key("x-forwarded-for")
        || headers.contains_key("x-real-ip")
        || headers.contains_key("forwarded")
        || headers.contains_key("true-client-ip")
}

/// Strict single-port internal peer check:
/// - Requires real TCP peer `ip.is_loopback()` (`127.0.0.1` / `::1`)
/// - Rejects any request carrying proxy/tunnel headers with `404 Not Found`.
fn is_allowed_internal_peer(ip: std::net::IpAddr, headers: &axum::http::HeaderMap) -> bool {
    ip.is_loopback() && !has_proxy_headers(headers)
}

/// Supervising background task runner: catches panics via Tokio's JoinHandle,
/// logs the panic with task name, applies bounded exponential backoff (1s..15s,
/// resetting after 60s of healthy runtime), and restarts the loop cleanly.
pub fn spawn_supervised<F, Fut>(name: &'static str, mut make_task: F)
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let mut backoff_secs = 1u64;
        loop {
            let started = std::time::Instant::now();
            match tokio::spawn(make_task()).await {
                Ok(()) => break,
                Err(join_err) => {
                    if started.elapsed().as_secs() >= 60 {
                        backoff_secs = 1;
                    }
                    tracing::error!(
                        "[SUPERVISOR] Task '{}' terminated unexpectedly (panic={}): {} — restarting in {}s",
                        name,
                        join_err.is_panic(),
                        join_err,
                        backoff_secs
                    );
                    tokio::time::sleep(std::time::Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(15);
                }
            }
        }
    });
}

/// Convert any uncaught HTTP handler panic into a clean `503 Service Unavailable`
/// JSON response (`Retry-After: 1`) instead of dropping the connection or crashing.
fn l1_panic_response(_err: Box<dyn std::any::Any + Send + 'static>) -> axum::response::Response {
    tracing::error!("[HTTP-PANIC] Caught handler panic on L1 — returning 503 Service Unavailable");
    let body = serde_json::json!({
        "error": "Service temporarily unavailable",
        "retry_after_secs": 1,
    })
    .to_string();
    axum::response::Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .header(axum::http::header::RETRY_AFTER, "1")
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| axum::response::Response::new(axum::body::Body::empty()))
}

/// Middleware protecting sequencer-only and admin routes on `:8080`.
/// Returns `404 Not Found` immediately if the TCP peer is not loopback or any
/// reverse-proxy header (`CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`,
/// `Forwarded`, `True-Client-IP`) is present.
async fn require_internal_peer(
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, StatusCode> {
    if !is_allowed_internal_peer(peer.ip(), req.headers()) {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(next.run(req).await)
}

fn resolve_grpc_bind_host() -> String {
    let grpc = std::env::var("L1_GRPC_BIND_HOST").ok();
    let base = std::env::var("L1_BIND_HOST").ok();
    resolve_bind_host_with(grpc.as_deref(), base.as_deref())
}

fn resolve_rpc_bind_host() -> String {
    let rpc = std::env::var("L1_RPC_BIND_HOST").ok();
    let base = std::env::var("L1_BIND_HOST").ok();
    resolve_bind_host_with(rpc.as_deref(), base.as_deref())
}

/// Legacy JSON request body for the retired HTTP `/sealevel/submit` endpoint.
#[allow(dead_code)]
#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct GulfStreamSubmitRequest {
    pub from: String,
    pub to: String,
    pub amount: f64,
    pub public_key: String,
    pub signature: String,
    pub timestamp: u64,
    pub nonce: String,
    pub chain_id: u8,
    #[serde(default)]
    pub priority: Option<u64>,
    #[serde(default)]
    pub tx_type: Option<String>,
}

// ============================================================================
// CONSTANTS
// ============================================================================

const VERSION: &str = "5.0.0";
const NETWORK: &str = "mainnet-beta";
const REDB_DATA_PATH_DEFAULT: &str = "./blockchain_data";

/// PoH Configuration (400ms slots — matching Solana for max TPS)
const POH_SLOT_DURATION_MS: u64 = 400;
const POH_HASHES_PER_TICK: u64 = 12500;
const POH_TICKS_PER_SLOT: u64 = 64;
const POH_SLOTS_PER_EPOCH: u64 = 432000; // ~3 days

// No hardcoded test accounts — this is a zero-sum stablecoin.
// All accounts are created at runtime via wallet creation endpoints.

// ============================================================================
// SVM LIVE-SYNC HELPER
// ============================================================================

// ============================================================================
// APPLICATION STATE
// ============================================================================

use tokio::sync::mpsc;

#[derive(serde::Deserialize)]
struct RpcRequest {
    method: String,
    params: Option<Vec<serde_json::Value>>,
    id: Option<u64>,
}

#[derive(serde::Serialize)]
struct RpcResponse {
    jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<u64>, // Subscription ID
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<String>, // "accountNotification"
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<RpcParams>,
}

#[derive(serde::Serialize)]
struct RpcParams {
    subscription: u64,
    result: RpcAccountResult,
}

#[derive(serde::Serialize)]
struct RpcAccountResult {
    context: RpcContext,
    value: RpcAccountValue,
}

#[derive(serde::Serialize)]
struct RpcContext {
    slot: u64,
}

#[derive(serde::Serialize)]
struct RpcAccountValue {
    lamports: u64,
    data: Vec<String>,
    owner: String,
    executable: bool,
    #[serde(rename = "rentEpoch")]
    rent_epoch: u64,
}

pub type WsSender = mpsc::UnboundedSender<axum::extract::ws::Message>;
pub struct WsSubscriptions {
    pub clients: dashmap::DashMap<std::net::SocketAddr, WsSender>,
    pub account_subs: dashmap::DashMap<String, dashmap::DashSet<std::net::SocketAddr>>,
    /// Clients subscribed to PoH slot notifications (`slotSubscribe`).
    pub slot_subs: dashmap::DashSet<std::net::SocketAddr>,
}

impl WsSubscriptions {
    pub fn new() -> Self {
        Self {
            clients: dashmap::DashMap::new(),
            account_subs: dashmap::DashMap::new(),
            slot_subs: dashmap::DashSet::new(),
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    // Core blockchain (ReDB + DashMap cache)
    pub blockchain: ConcurrentBlockchain,

    // Solana-style consensus
    pub poh: SharedPoHService,
    pub current_slot: Arc<AtomicU64>,
    pub leader_schedule: Arc<RwLock<LeaderSchedule>>,
    pub pipeline: Arc<TransactionPipeline>,
    pub parallel_scheduler: Arc<ParallelScheduler>,
    pub gulf_stream: Arc<GulfStreamService>,
    pub block_producer: Arc<BlockProducer>,
    pub finality_tracker: Arc<FinalityTracker>,
    pub tower_bft: Arc<TowerBFT>,

    // Node identity
    pub node_mode: NodeMode,
    pub validator_id: String,

    // Security infrastructure
    pub throttler: Arc<NetworkThrottler>,
    pub ws_subscriptions: Arc<WsSubscriptions>,
    pub block_tx: tokio::sync::broadcast::Sender<FinalizedBlock>,
    /// Broadcast channel for per-block BB balance update events pushed to L2 subscribers.
    pub balance_event_tx: tokio::sync::broadcast::Sender<settlement::BalanceUpdateEvent>,
    pub circuit_breaker: Arc<CircuitBreaker>,
    pub fee_market: Arc<LocalizedFeeMarket>,
    pub account_metadata: Arc<dashmap::DashMap<String, AccountMetadata>>,
    pub used_nonces: Arc<dashmap::DashMap<String, u64>>,

    // Faucet rate-limiter: address → (epoch_at_claim, total_minted_this_epoch)
    pub faucet_claims: Arc<dashmap::DashMap<String, (u64, u64)>>,

    // ===== L2 Sequencer Auth (gRPC SubscribeBalances) =====
    /// Ed25519 public key of the authorized L2 sequencer (hex)
    pub l2_sequencer_pubkey: String,
    /// Allowlist of L2 sequencer hex pubkeys (superset of l2_sequencer_pubkey).
    /// Loaded from L2_SEQUENCER_ALLOWLIST env var (comma-separated) at startup.
    pub l2_sequencer_allowlist: std::collections::HashSet<String>,

    // ===== Universal Rollup Hub Auth =====
    /// Maps rollup_id ("L2", "L3", "L5") → authorized sequencer pubkey (64-char hex).
    /// Loaded from {L2,L3,L5}_SEQUENCER_PUBKEY env vars at startup.
    /// Only the registered key for a given rollup_id may submit roots or consume locks.
    pub authorized_sequencers: Arc<dashmap::DashMap<String, String>>,

    // ===== Deposit Gateway =====
    /// Custody wallet address users send wUSDT/wUSDT to (from CUSTODY_WALLET_ADDRESS env)
    pub custody_wallet_address: String,
    /// All deposit requests: external_tx_hash → DepositRecord (hot cache, ReDB-backed)
    pub deposit_requests: Arc<dashmap::DashMap<String, storage::DepositRecord>>,
    /// Background watcher that polls Solana RPC for custody wallet USDC/USDT balances.
    /// None when CUSTODY_WALLET_ADDRESS is not set.
    pub custody_watcher: Option<Arc<watcher::CustodyWatcher>>,
    /// Background watcher that polls BSC (BNB Chain) for BEP-20 USDC/USDT transfers.
    /// None when BSC_CUSTODY_WALLET is not set.
    pub bsc_watcher: Option<Arc<watcher::BscWatcher>>,
    /// Ed25519 public key (hex, 64 chars) of the off-chain Bridge Watcher authority.
    /// Only this key may drive `POST /bridge/deposit` (Model A onramp).
    /// Empty string disables the bridge-authority endpoint (returns 503).
    pub bridge_authority_pubkey: String,

    // ===== Withdrawal Gateway =====
    /// Dealer address (base58) derived from DEALER_PRIVATE_KEY at startup.
    /// Empty string when DEALER_PRIVATE_KEY is not set.
    pub dealer_address: String,
    /// All withdrawal requests: withdrawal_id (UUID) → WithdrawalRecord (hot cache, ReDB-backed)
    pub withdrawal_requests: Arc<dashmap::DashMap<String, storage::WithdrawalRecord>>,
    /// Monotonic sequence counter for withdrawal records.
    /// Loaded from ReDB at startup; incremented atomically inside every
    /// `atomic_withdrawal_flush_and_record` call.  The bridge watcher uses
    /// `GET /withdraw/since/:seq` to resume polling after a crash without
    /// needing a full table scan.
    pub withdrawal_seq_counter: Arc<std::sync::atomic::AtomicU64>,
    /// Rolling 24h withdrawal cap enforcement.
    /// window_start: Unix timestamp (seconds) of when the current window opened.
    pub withdrawal_window_start: Arc<std::sync::atomic::AtomicU64>,
    /// Rolling 24h withdrawal cap enforcement.
    /// window_total: cumulative wUSDT micro-units withdrawn in the current window.
    pub withdrawal_window_total: Arc<std::sync::atomic::AtomicU64>,
    /// Per-24h cap in wUSDT micro-units. Loaded from WITHDRAWAL_DAILY_CAP_WUSDT env var.
    /// Default: 10_000 wUSDT = 10_000_000_000 micro. 0 means unlimited.
    pub withdrawal_daily_cap_micro: u64,

    // ===== Layer 5: Rollup Liquidity Bridge =====
    /// Hot cache of all $BB lock records — lock_id → RollupLockRecord.
    /// Durable copy is in ReDB (ROLLUP_LIQUIDITY_LOCKS table, keyed by `(rollup_id, lock_id)`).
    pub rollup_lock_records: Arc<dashmap::DashMap<(String, String), storage::RollupLockRecord>>,

    // ===== Backup State =====
    pub backup_last_at: Arc<AtomicU64>,
    pub backup_last_size: Arc<AtomicU64>,

    // ===== Turbine Tick Streaming (Phase 7A — static permissioned registry) =====
    /// Approved validator / reader nodes for Turbine shred delivery.
    /// Loaded from config.toml or APPROVED_VALIDATORS env var at startup.
    pub approved_validators: Arc<runtime::validator_registry::ValidatorRegistry>,

    // ===== Reader Mode: Writer Proxy =====
    /// When running as a Reader node, this holds the Writer's HTTP base URL
    /// (e.g. "http://1.2.3.4:8080"). All state-changing POST requests are
    /// forwarded to the Writer so local and Hetzner state stay identical.
    /// `None` when running as a Writer node.
    pub writer_http_url: Option<String>,

    // ===== Dual-Rail Treasury Gateway (`bb-treasury-gateway`) =====
    /// Ed25519 (Solana) & secp256k1 (EVM) Burn-Proof signers + token allowlist.
    pub treasury_signers: Arc<treasury_gateway::TreasurySigners>,
    /// Live broadcast feed of newly committed `PendingBurn`s for `SubscribeBurns`.
    pub burn_event_tx: tokio::sync::broadcast::Sender<treasury_gateway::proto::PendingBurn>,
}

// ============================================================================
// HEALTH & STATUS
// ============================================================================

/// GET /health
async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    let stats = state.blockchain.stats();
    let total_supply = state.blockchain.total_supply();
    let current_slot = state.current_slot.load(Ordering::Relaxed);
    let poh_status = { state.poh.read().get_status() };
    let pipeline_stats = state.pipeline.get_stats();
    let tower_stats = state.tower_bft.get_stats();
    let svm_account_count = state.blockchain.svm_accounts.account_count();

    // Block production staleness check — get_latest_block() is correct even when
    // produced slots are non-contiguous (e.g. right after startup or a gap).
    let latest_block = state.block_producer.get_latest_block();
    let block_age_s = latest_block.as_ref().map(|b| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        now.saturating_sub(b.timestamp)
    });
    let is_healthy = block_age_s.map(|age| age < 10).unwrap_or(current_slot < 5);

    Json(serde_json::json!({
        "status": if is_healthy { "healthy" } else { "degraded" },
        "version": VERSION,
        "network": NETWORK,
        "blockchain": {
            "total_supply": total_supply,
            "account_count": stats.total_accounts,
            "block_count": stats.block_count,
            "svm_accounts": svm_account_count,
        },
        "volume": {
            "total_volume_bb": stats.total_volume_lamports as f64 / svm::LAMPORTS_PER_BB as f64,
            "total_tx_count": stats.total_tx_count,
            "avg_tps": format!("{:.2}", stats.avg_tps),
            "uptime_secs": stats.uptime_secs,
        },
        "poh_clock": {
            "current_slot": poh_status["current_slot"],
            "current_epoch": poh_status["current_epoch"],
            "slot_duration_ms": POH_SLOT_DURATION_MS,
        },
        "poh_status": poh_status,
        "consensus": {
            "tower_root": tower_stats.global_root,
            "confirmed_slots": tower_stats.confirmed_slots,
            "validator_count": tower_stats.validator_count,
        },
        "block_production": {
            "latest_block_age_s": block_age_s,
            "is_producing": is_healthy,
        },
        "infrastructure": {
            "gulf_stream": true,
            "sealevel": true,
            "pipeline": pipeline_stats.is_running,
        },
        "node_mode": state.node_mode.to_string(),
    }))
}

/// GET /live — Liveness probe. Always returns 200 while the process is running.
async fn live_handler() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "alive" })))
}

/// GET /ready — Readiness probe. Returns 503 if the node is stale (not producing blocks).
async fn ready_handler(State(state): State<AppState>) -> impl IntoResponse {
    let current_slot = state.current_slot.load(Ordering::Relaxed);
    let latest_block = state.block_producer.get_latest_block();
    let block_age_s = latest_block.as_ref().map(|b| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now.saturating_sub(b.timestamp)
    });
    // Ready if block was produced in the last 30 s, or slot is still bootstrapping (< 10)
    let is_ready = block_age_s.map(|age| age < 30).unwrap_or(current_slot < 10);
    if is_ready {
        (StatusCode::OK, Json(serde_json::json!({ "status": "ready", "slot": current_slot })))
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({
            "status": "not_ready",
            "reason": "block_production_stale",
            "block_age_s": block_age_s,
            "slot": current_slot,
        })))
    }
}

/// GET /metrics — Prometheus text exposition (no external crate).
async fn metrics_handler(State(state): State<AppState>) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes};
    use svm::pda::rollup_vault_address;

    let stats = state.blockchain.stats();
    let current_slot = state.current_slot.load(Ordering::Relaxed);

    // BB native supply
    let bb_supply_lamports = state.blockchain.svm_accounts.total_lamports();
    let bb_account_count   = stats.total_accounts as u64;

    // wUSDT supply (raw micro-units)
    let usdt_mint = usdc_mint_bytes();
    let wusdt_supply_micro = SplTokenEngine::get_mint_supply(&state.blockchain.svm_accounts, &usdt_mint)
        .unwrap_or(0);

    // POL Swap pool balances
    let pool_address = svm::swap_pool_address();
    let pool_pubkey  = svm::swap_pool_pda();
    let pool_bb_lamports  = state.blockchain.get_balance_lamports(&pool_address);
    let pool_wusdt_micro  = SplTokenEngine::get_token_balance(
        &state.blockchain.svm_accounts, &usdt_mint, &pool_pubkey,
    );

    // L2 Rollup vault BB balance (1:1 locked collateral)
    let l2_vault_addr = rollup_vault_address("L2");
    let rollup_l2_vault_lamports = state.blockchain.get_balance_lamports(&l2_vault_addr);

    // Circuit breaker
    let cb_tripped: u64 = if state.circuit_breaker.is_open() { 1 } else { 0 };

    // Withdrawal window
    let withdrawal_window_total = state.withdrawal_window_total.load(Ordering::Relaxed);

    let mut out = String::with_capacity(2048);
    macro_rules! gauge {
        ($name:expr, $help:expr, $val:expr) => {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {val}\n",
                name = $name, help = $help, val = $val
            ));
        };
    }

    gauge!("bb_total_supply_lamports",      "Total BB supply in lamports",                         bb_supply_lamports);
    gauge!("bb_account_count",              "Number of BB accounts",                               bb_account_count);
    gauge!("bb_block_height",               "Current PoH slot (block height)",                     current_slot);
    gauge!("bb_total_tx_count",             "Total transactions processed",                        stats.total_tx_count);
    gauge!("wusdt_supply_micro",            "Total wUSDT supply in micro-units (6 dec)",           wusdt_supply_micro);
    gauge!("rollup_l2_vault_lamports",      "L2 rollup vault BB balance in lamports",              rollup_l2_vault_lamports);
    gauge!("pool_bb_lamports",              "POL swap pool BB balance in lamports",                pool_bb_lamports);
    gauge!("pool_wusdt_micro",              "POL swap pool wUSDT balance in micro-units",          pool_wusdt_micro);
    gauge!("circuit_breaker_tripped",       "1 if circuit breaker is open (halted), else 0",       cb_tripped);
    gauge!("withdrawal_window_total_micro", "wUSDT withdrawn in current 24h window (micro-units)", withdrawal_window_total);

    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        out,
    )
}

/// GET /stats
async fn stats_handler(State(state): State<AppState>) -> impl IntoResponse {
    let stats = state.blockchain.stats();
    let pipeline_stats = state.pipeline.get_stats();
    let gulf_stream_stats = state.gulf_stream.get_stats();
    let parallel_stats = state.parallel_scheduler.get_stats();

    Json(serde_json::json!({
        "blockchain": {
            "total_accounts": stats.total_accounts,
            "block_count": stats.block_count,
            "total_supply": stats.total_supply,
            "cache_hit_rate": stats.cache_hit_rate,
        },
        "volume": {
            "total_volume_lamports": stats.total_volume_lamports,
            "total_volume_bb": stats.total_volume_lamports as f64 / svm::LAMPORTS_PER_BB as f64,
            "total_tx_count": stats.total_tx_count,
            "avg_tps": format!("{:.4}", stats.avg_tps),
            "uptime_secs": stats.uptime_secs,
        },
        "pipeline": pipeline_stats,
        "gulf_stream": gulf_stream_stats,
        "parallel_execution": parallel_stats,
    }))
}

/// GET /chain/volume — Comprehensive on-chain volume metrics.
///
/// All volume numbers are reported in both raw lamports (u64, 1 BB = 100_000)
/// and human-readable BB (f64). Categories: deposits, withdrawals, swaps,
/// transfers, mints, and escrow lock/unlock operations.
async fn chain_volume_handler(State(state): State<AppState>) -> impl IntoResponse {
    let stats = state.blockchain.stats();
    let lpb = svm::LAMPORTS_PER_BB as f64;

    Json(serde_json::json!({
        "total": {
            "volume_lamports": stats.total_volume_lamports,
            "volume_bb": stats.total_volume_lamports as f64 / lpb,
            "tx_count": stats.total_tx_count,
            "avg_tps": format!("{:.4}", stats.avg_tps),
        },
        "deposits": {
            "volume_lamports": stats.deposit_volume_lamports,
            "volume_bb": stats.deposit_volume_lamports as f64 / lpb,
            "tx_count": stats.deposit_count,
        },
        "withdrawals": {
            "volume_lamports": stats.withdrawal_volume_lamports,
            "volume_bb": stats.withdrawal_volume_lamports as f64 / lpb,
            "tx_count": stats.withdrawal_count,
        },
        "swaps": {
            "volume_lamports": stats.swap_volume_lamports,
            "volume_bb": stats.swap_volume_lamports as f64 / lpb,
            "tx_count": stats.swap_count,
        },
        "transfers": {
            "volume_lamports": stats.transfer_volume_lamports,
            "volume_bb": stats.transfer_volume_lamports as f64 / lpb,
            "tx_count": stats.transfer_count,
        },
        "mints": {
            "volume_lamports": stats.mint_volume_lamports,
            "volume_bb": stats.mint_volume_lamports as f64 / lpb,
            "tx_count": stats.mint_count,
        },
        "escrow": {
            "volume_lamports": stats.escrow_volume_lamports,
            "volume_bb": stats.escrow_volume_lamports as f64 / lpb,
            "tx_count": stats.escrow_count,
        },
        "uptime_secs": stats.uptime_secs,
    }))
}

// ============================================================================
// ADDRESS VALIDATION
// ============================================================================

/// Validates a BlackBook / Solana-style base58 wallet address.
/// Rules:
///  - Must NOT start with "0x" (EVM addresses are invalid here)
///  - Must decode as valid base58 to exactly 32 bytes (Ed25519 pubkey)
fn is_valid_bb_address(addr: &str) -> bool {
    if addr.starts_with("0x") || addr.starts_with("0X") {
        return false;
    }
    match bs58::decode(addr).into_vec() {
        Ok(bytes) => bytes.len() == 32,
        Err(_) => false,
    }
}

// ============================================================================
// BALANCE
// ============================================================================

/// GET /balance/:address
async fn balance_handler(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> impl IntoResponse {
    if !is_valid_bb_address(&address) {
        return Json(serde_json::json!({
            "error": "Invalid address format. Expected base58 Solana-style address (32 bytes), not an 0x EVM address."
        }));
    }
    let balance = state.blockchain.get_balance(&address);
    Json(serde_json::json!({
        "address": address,
        "name": serde_json::Value::Null,
        "balance": balance,
        "unit": "BB"
    }))
}


// ============================================================================
// TRANSFER — Ed25519 Signature Verified (Frontend SDK)
// ============================================================================

#[derive(Deserialize)]
struct SignedTransferRequest {
    public_key: String,
    wallet_address: String,
    payload: String,
    timestamp: u64,
    nonce: String,
    chain_id: u8,
    signature: String,
}

#[derive(Deserialize)]
struct TransferPayload {
    to: String,
    amount: f64,
}

/// POST /transfer/simple — Ed25519 signed transfer
async fn signed_transfer_handler(
    State(state): State<AppState>,
    Json(req): Json<SignedTransferRequest>,
) -> impl IntoResponse {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let payload: TransferPayload = match serde_json::from_str(&req.payload) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": format!("Invalid payload: {}", e)
        }))),
    };

    if req.wallet_address.is_empty() || payload.to.is_empty() || payload.amount <= 0.0 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid parameters" })));
    }
    if !is_valid_bb_address(&req.wallet_address) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid sender address. Expected base58 Solana-style address, not an 0x EVM address."
        })));
    }
    if !is_valid_bb_address(&payload.to) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid recipient address. Expected base58 Solana-style address, not an 0x EVM address."
        })));
    }

    // Verify Ed25519 signature
    let mut message = vec![req.chain_id];
    message.extend_from_slice(req.payload.as_bytes());
    message.extend_from_slice(b"\n");
    message.extend_from_slice(req.timestamp.to_string().as_bytes());
    message.extend_from_slice(b"\n");
    message.extend_from_slice(req.nonce.as_bytes());

    let pubkey_bytes = match hex::decode(&req.public_key) {
        Ok(b) if b.len() == 32 => b,
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid public key" }))),
    };
    let sig_bytes = match hex::decode(&req.signature) {
        Ok(b) if b.len() == 64 => b,
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid signature" }))),
    };

    let pubkey_arr = match pubkey_bytes.as_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid pubkey length" }))),
    };
    let verifying_key = match VerifyingKey::from_bytes(pubkey_arr) {
        Ok(k) => k,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Bad public key" }))),
    };
    let sig_arr = match sig_bytes.as_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid signature length" }))),
    };
    let signature = Signature::from_bytes(sig_arr);

    if verifying_key.verify(&message, &signature).is_err() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": "Signature verification failed" })));
    }

    // ── PUBKEY → ADDRESS BINDING ───────────────────────────────────────────
    // The derived address from the public key MUST equal wallet_address.
    // Without this check, an attacker could sign with their own key but claim
    // wallet_address is a PDA or another account, draining arbitrary balances.
    let derived_address = bs58::encode(verifying_key.to_bytes()).into_string();
    if derived_address != req.wallet_address {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({
            "error": "public_key does not match wallet_address",
            "derived": derived_address,
        })));
    }
    if crate::svm::pda::is_reserved_pda(&solana_sdk::pubkey::Pubkey::new_from_array(*pubkey_arr)) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({
            "error": "Reserved protocol PDA cannot initiate user transfers"
        })));
    }

    // ── REPLAY PROTECTION ──────────────────────────────────────────────────
    let nonce_key = format!("transfer:{}:{}", req.wallet_address, req.nonce);

    // Check timestamp freshness (reject transactions outside ±60s window)
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now.abs_diff(req.timestamp) > 60 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Transaction timestamp outside ±60s window",
            "server_time": now,
            "tx_time": req.timestamp
        })));
    }

    // Atomic nonce check+insert via DashMap entry() + ReDB persistence across restarts
    match state.used_nonces.entry(nonce_key.clone()) {
        dashmap::mapref::entry::Entry::Occupied(_) => {
            return (StatusCode::CONFLICT, Json(serde_json::json!({
                "error": "Nonce already used — possible replay attack",
                "nonce": req.nonce
            })));
        }
        dashmap::mapref::entry::Entry::Vacant(v) => {
            v.insert(now);
            let _ = state.blockchain.record_used_nonce(&nonce_key, now);
        }
    }

    // Prune old nonces periodically
    if state.used_nonces.len() > 100_000 {
        let cutoff = now.saturating_sub(120);
        state.used_nonces.retain(|_, &mut ts| ts > cutoff);
    }

    // ── Per-wallet rate limiting ───────────────────────────────────────────
    if let Err(msg) = state.throttler.check_transaction(&req.wallet_address, 0.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({ "error": msg })));
    }

    // ── SYNCHRONOUS ACID REDB TRANSFER + POH RECEIPT ANCHORING ───────────
    let from = req.wallet_address.clone();
    if !payload.amount.is_finite() || payload.amount <= 0.0 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Transfer amount must be positive and finite"
        })));
    }
    let amount_lamports = (payload.amount * crate::svm::LAMPORTS_PER_BB as f64).round() as u64;
    if amount_lamports == 0 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Transfer amount rounds to 0 lamports"
        })));
    }

    let tx_id = uuid::Uuid::new_v4().to_string();
    let (new_from_lamports, new_to_lamports) = match state.blockchain.atomic_transfer_bb(
        &from,
        &payload.to,
        amount_lamports,
        &tx_id,
    ) {
        Ok(balances) => balances,
        Err(e) => {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e })));
        }
    };

    // Anchor pre-committed transfer receipt in PoH block + SubscribeBalances stream
    let proto_tx = protocol::Transaction {
        hash: tx_id.clone(),
        from: from.clone(),
        timestamp: now,
        data: protocol::TxData::TransferBb {
            to: payload.to.clone(),
            amount: amount_lamports,
        },
        signature: req.signature.clone(),
        signer_pubkey: req.public_key.clone(),
    };
    state.block_producer.record_executed_transaction(proto_tx);
    state.finality_tracker.record_inclusion(&tx_id, state.current_slot.load(Ordering::Relaxed));

    info!(
        "💸 Atomic transfer committed: {} → {} : {:.5} BB (tx: {})",
        from,
        payload.to,
        amount_lamports as f64 / crate::svm::LAMPORTS_PER_BB as f64,
        &tx_id[..8.min(tx_id.len())]
    );

    (StatusCode::OK, Json(serde_json::json!({
        "success": true,
        "tx_id": tx_id,
        "status": "confirmed",
        "from": from,
        "to": payload.to,
        "amount": amount_lamports as f64 / crate::svm::LAMPORTS_PER_BB as f64,
        "from_balance": new_from_lamports as f64 / crate::svm::LAMPORTS_PER_BB as f64,
        "to_balance": new_to_lamports as f64 / crate::svm::LAMPORTS_PER_BB as f64,
    })))
}

// ============================================================================
// POH & CONSENSUS HANDLERS
// ============================================================================

/// GET /poh/status
async fn poh_status_handler(State(state): State<AppState>) -> impl IntoResponse {
    let poh = state.poh.read();
    let slot = poh.current_slot.load(Ordering::Relaxed);
    Json(serde_json::json!({
        "current_slot": slot,
        "num_hashes": poh.num_hashes,
        "current_hash": poh.current_hash,
        "is_running": true
    }))
}

/// GET /poh/block/latest
async fn poh_latest_block_handler(State(state): State<AppState>) -> impl IntoResponse {
    match state.block_producer.get_latest_block() {
        Some(block) => Json(serde_json::json!({
            "success": true,
            "block": {
                "slot": block.slot,
                "timestamp": block.timestamp,
                "hash": block.hash,
                "previous_hash": block.previous_hash,
                "tx_count": block.tx_count,
                "leader": block.leader,
                "epoch": block.epoch,
            }
        })),
        None => Json(serde_json::json!({ "success": false, "error": "No blocks yet" }))
    }
}

/// GET /poh/block/:slot
async fn poh_block_by_slot_handler(
    State(state): State<AppState>,
    Path(slot): Path<u64>,
) -> impl IntoResponse {
    match state.block_producer.get_block(slot) {
        Some(block) => {
            let txs: Vec<serde_json::Value> = block.transactions.iter().map(|otx| {
                serde_json::json!({
                    "hash": otx.tx.hash,
                    "from": otx.tx.from,
                    "data": otx.tx.data,
                    "timestamp": otx.tx.timestamp,
                    "slot": otx.slot,
                    "position": otx.position,
                    "poh_hash": otx.poh_hash,
                })
            }).collect();
            Json(serde_json::json!({
                "success": true,
                "block": {
                    "slot": block.slot,
                    "timestamp": block.timestamp,
                    "hash": block.hash,
                    "previous_hash": block.previous_hash,
                    "poh_hash": block.poh_hash,
                    "poh_sequence": block.poh_sequence,
                    "state_root": block.state_root,
                    "tx_count": block.tx_count,
                    "transactions": txs,
                    "leader": block.leader,
                    "epoch": block.epoch,
                    "confirmations": block.confirmations,
                }
            }))
        }
        None => Json(serde_json::json!({ "error": format!("Block {} not found", slot) }))
    }
}

/// GET /poh/transactions/recent?limit=N&before_ts=T
///
/// Returns the most recent N transactions across all blocks, newest first.
/// `limit`     — max results (default 50, max 200)
/// `before_ts` — optional Unix-seconds cursor for pagination (exclusive upper bound)
///
/// This is the primary endpoint for the transparent blockchain feed.
/// Transactions are retained for 90 days then pruned nightly.
async fn poh_recent_transactions_handler(
    State(state): State<AppState>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let limit: usize = params
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(50)
        .min(200)
        .max(1);
    let before_ts: Option<u64> = params.get("before_ts").and_then(|v| v.parse().ok());

    match state.blockchain.get_recent_transactions(limit, before_ts) {
        Ok(txs) => Json(serde_json::json!({
            "success": true,
            "count": txs.len(),
            "transactions": txs,
        })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Failed to load recent transactions: {}", e) })),
        ).into_response(),
    }
}

/// GET /poh/tx/:tx_id/status
async fn poh_tx_status_handler(
    State(state): State<AppState>,
    Path(tx_id): Path<String>,
) -> impl IntoResponse {
    let status = state.finality_tracker.get_status(&tx_id);
    let is_finalized = state.finality_tracker.is_finalized(&tx_id);
    Json(serde_json::json!({
        "tx_id": tx_id,
        "status": format!("{:?}", status),
        "is_finalized": is_finalized,
    }))
}

/// GET /consensus/tower — Tower BFT vote tower state
async fn tower_bft_handler(
    State(state): State<AppState>,
) -> impl IntoResponse {
    let stats = state.tower_bft.get_stats();
    let root = state.tower_bft.global_root();
    let current_slot = state.current_slot.load(Ordering::Relaxed);
    let best_fork = state.tower_bft.select_fork();
    Json(serde_json::json!({
        "validator_count": stats.validator_count,
        "total_stake": stats.total_stake,
        "global_root": root,
        "confirmed_slots": stats.confirmed_slots,
        "active_forks": stats.active_forks,
        "supermajority_threshold": stats.supermajority_threshold,
        "max_tower_depth": stats.max_tower_depth,
        "current_slot": current_slot,
        "best_fork": best_fork.map(|(s, h)| serde_json::json!({"slot": s, "hash": h})),
    }))
}

// ── Turbine Tick Streaming HTTP handlers ─────────────────────────────────────

// turbine_register_handler and turbine_heartbeat_handler removed (Phase 7A).
// The Turbine mesh is now a static permissioned registry — see config.toml / APPROVED_VALIDATORS.

/// GET /turbine/status — Turbine shred propagation status
async fn turbine_status_handler(
    State(state): State<AppState>,
) -> impl IntoResponse {
    let current_slot = state.current_slot.load(Ordering::Relaxed);
    // Shred the latest block (if any) to show real stats
    let latest_block = state.block_producer.get_block(current_slot.saturating_sub(1));
    let (data_shreds, fec_shreds, block_bytes) = match &latest_block {
        Some(block) => {
            let shredder = TurbineShredder::new(block.slot, state.validator_id.clone());
            let shreds = shredder.shred_block(block);
            let data = shreds.iter().filter(|s| !s.is_coding).count();
            let fec = shreds.len() - data;
            let bytes = serde_json::to_vec(block).map(|b| b.len()).unwrap_or(0);
            (data, fec, bytes)
        }
        None => (0, 0, 0),
    };
    let validators = [state.validator_id.clone()];
    let max_hops = TurbinePropagator::max_hops(validators.len());
    Json(serde_json::json!({
        "current_slot": current_slot,
        "latest_shredded_slot": latest_block.as_ref().map(|b| b.slot),
        "data_shreds": data_shreds,
        "fec_shreds": fec_shreds,
        "block_bytes": block_bytes,
        "validator_count": validators.len(),
        "propagation_max_hops": max_hops,
        "turbine_fanout": 200,
    }))
}

// ============================================================================
// SEALEVEL PARALLEL EXECUTION
// ============================================================================

/// POST /sealevel/submit — Retired dual async execution path.
///
/// Immediately returns `410 Gone` without touching Gulf Stream or Sealevel queues.
async fn gulf_stream_submit_handler() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::GONE,
        Json(serde_json::json!({
            "error": "Deprecated: use synchronous signed ACID endpoints"
        })),
    )
}

// ============================================================================
// ADMIN — Dealer role for minting (L2 receipt settlement)
// ============================================================================

#[derive(Deserialize)]
#[cfg(feature = "unsafe_admin")]
struct MintRequest {
    to: String,
    amount: f64,
    /// Dealer Ed25519 signature (hex, 64 bytes) over the canonical message.
    dealer_signature: Option<String>,
    /// Unix timestamp (seconds) — rejected outside ±120s.
    timestamp: u64,
    /// Unique nonce string — replay protection.
    nonce: String,
    /// Optional: receipt ID from L2 for audit trail
    l2_receipt_id: Option<String>,
}

/// Verify an admin (dealer) Ed25519 signature over a canonical action message.
///
/// Signed message: `"{action}:{body}:{timestamp}:{nonce}"` where `body` carries
/// the integer lamport amount so floating-point ambiguity cannot be exploited.
/// The signing key MUST be the dealer (derived from `DEALER_PRIVATE_KEY`); the
/// verifying key is decoded from `state.dealer_address` (its base58 pubkey).
#[cfg(feature = "unsafe_admin")]
fn verify_dealer_auth(
    state: &AppState,
    action: &str,
    body: &str,
    signature_hex: &str,
    timestamp: u64,
    nonce: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let err = |code: StatusCode, msg: &str| -> (StatusCode, Json<serde_json::Value>) {
        (code, Json(serde_json::json!({ "error": msg })))
    };

    // Dealer must be configured (DEALER_PRIVATE_KEY set).
    if state.dealer_address.is_empty() {
        return Err(err(
            StatusCode::SERVICE_UNAVAILABLE,
            "DEALER_PRIVATE_KEY not configured on this node",
        ));
    }

    // Derive the dealer verifying key from its base58 address.
    let dealer_pk_bytes = bs58::decode(&state.dealer_address)
        .into_vec()
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Dealer address is invalid base58"))?;
    if dealer_pk_bytes.len() != 32 {
        return Err(err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Dealer address is not 32 bytes",
        ));
    }
    let dealer_pk_arr: &[u8; 32] = dealer_pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Dealer address invalid"))?;
    let verifying_key = VerifyingKey::from_bytes(dealer_pk_arr)
        .map_err(|_| err(StatusCode::INTERNAL_SERVER_ERROR, "Dealer public key invalid"))?;

    // Reconstruct the signed message.
    let message = format!("{action}:{body}:{timestamp}:{nonce}");

    // Decode the signature.
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid dealer_signature hex"))?;
    if sig_bytes.len() != 64 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "dealer_signature must be 64 bytes",
        ));
    }
    let sig_arr: &[u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| err(StatusCode::BAD_REQUEST, "Invalid signature length"))?;
    let signature = Signature::from_bytes(sig_arr);

    if verifying_key.verify(message.as_bytes(), &signature).is_err() {
        return Err(err(StatusCode::UNAUTHORIZED, "Invalid dealer signature"));
    }

    // Timestamp freshness (±120s window, slightly looser than user txs).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now.abs_diff(timestamp) > 120 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "Request timestamp outside ±120s window",
        ));
    }

    // Replay protection via atomic nonce insert + ReDB persistence.
    let nonce_key = format!("{action}:{body}:{nonce}");
    match state.used_nonces.entry(nonce_key.clone()) {
        dashmap::mapref::entry::Entry::Occupied(_) => {
            Err(err(StatusCode::CONFLICT, "Nonce already used — possible replay"))
        }
        dashmap::mapref::entry::Entry::Vacant(v) => {
            v.insert(now);
            let _ = state.blockchain.record_used_nonce(&nonce_key, now);
            Ok(())
        }
    }
}

/// POST /admin/mint — Mint $BB tokens (Dealer only in production)
#[allow(dead_code)]
///
/// The Dealer collects losing bets from L2 via receipts, then mints
/// those tokens to the Dealer wallet for payout to winners.
#[cfg(feature = "unsafe_admin")]
async fn admin_mint_handler(
    State(state): State<AppState>,
    Json(req): Json<MintRequest>,
) -> impl IntoResponse {
    if req.amount <= 0.0 || req.to.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid mint parameters"
        })));
    }
    if !is_valid_bb_address(&req.to) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid address format. Expected base58 Solana-style address, not an 0x EVM address."
        })));
    }

    // ═══ SINGLE f64 → u64 conversion at the HTTP boundary ═══
    let mint_lamports = (req.amount * crate::svm::LAMPORTS_PER_BB as f64).round() as u64;

    // ── Dealer authorization: rigorous Ed25519 signature verification ─────
    let signature = match req.dealer_signature {
        Some(s) if !s.is_empty() => s,
        _ => {
            warn!("⚠️  Mint request without dealer_signature to={}", req.to);
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({
                "error": "Missing dealer signature for admin mint"
            })));
        }
    };
    // Signed message binds the integer lamport amount + target so the signature
    // cannot be replayed against a different recipient or amount.
    let body = format!("{}:{}", req.to, mint_lamports);
    if let Err((code, body_json)) =
        verify_dealer_auth(&state, "ADMIN_MINT", &body, &signature, req.timestamp, &req.nonce)
    {
        return (code, body_json);
    }

    match state.blockchain.mint_lamports(&req.to, mint_lamports) {
        Ok(_) => {
            let new_bal = state.blockchain.get_balance(&req.to);
            info!("🪙 MINT: {} BB → {} (receipt: {:?})",
                req.amount, req.to, req.l2_receipt_id);

            // Record admin mint into PoH block
            {
                use protocol::Transaction as ProtoTx;
                use protocol::TxData;
                let tx = ProtoTx {
                    hash: uuid::Uuid::new_v4().to_string(),
                    from: "SYSTEM_MINT".to_string(),
                    timestamp: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                    data: TxData::DepositUsdt {
                        usdt_amount: req.amount as u64,
                        external_tx_hash: req.l2_receipt_id.clone(),
                    },
                    signature: "admin_mint".to_string(),
                    signer_pubkey: "SYSTEM_MINT".to_string(),
                };
                state.block_producer.record_executed_transaction(tx);
            }

            (StatusCode::OK, Json(serde_json::json!({
                "success": true,
                "minted": req.amount,
                "to": req.to,
                "new_balance": new_bal,
                "l2_receipt_id": req.l2_receipt_id,
            })))
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({
            "error": e
        }))),
    }
}

#[derive(Deserialize)]
#[cfg(feature = "unsafe_admin")]
struct BurnRequest {
    from: String,
    amount: f64,
    /// Dealer Ed25519 signature (hex, 64 bytes) over the canonical message.
    dealer_signature: Option<String>,
    /// Unix timestamp (seconds) — rejected outside ±120s.
    timestamp: u64,
    /// Unique nonce string — replay protection.
    nonce: String,
    l2_receipt_id: Option<String>,
}

/// POST /admin/burn — Burn $BB tokens (Dealer only)
#[allow(dead_code)]
#[cfg(feature = "unsafe_admin")]
async fn admin_burn_handler(
    State(state): State<AppState>,
    Json(req): Json<BurnRequest>,
) -> impl IntoResponse {
    if req.amount <= 0.0 || req.from.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid burn parameters" })));
    }
    if !is_valid_bb_address(&req.from) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid address format. Expected base58 Solana-style address, not an 0x EVM address."
        })));
    }

    let balance = state.blockchain.get_balance(&req.from);
    if balance < req.amount {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": format!("Insufficient balance: {} < {}", balance, req.amount)
        })));
    }

    // ═══ SINGLE f64 → u64 conversion at the HTTP boundary ═══
    let burn_lamports = (req.amount * crate::svm::LAMPORTS_PER_BB as f64).round() as u64;

    // ── Dealer authorization: rigorous Ed25519 signature verification ─────
    let signature = match req.dealer_signature {
        Some(s) if !s.is_empty() => s,
        _ => {
            warn!("⚠️  Burn request without dealer_signature from={}", req.from);
            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({
                "error": "Missing dealer signature for admin burn"
            })));
        }
    };
    let body = format!("{}:{}", req.from, burn_lamports);
    if let Err((code, body_json)) =
        verify_dealer_auth(&state, "ADMIN_BURN", &body, &signature, req.timestamp, &req.nonce)
    {
        return (code, body_json);
    }

    match state.blockchain.burn_lamports(&req.from, burn_lamports) {
        Ok(_) => {
            let new_bal = state.blockchain.get_balance(&req.from);
            info!("🔥 BURN: {} BB from {} (receipt: {:?})", req.amount, req.from, req.l2_receipt_id);
            (StatusCode::OK, Json(serde_json::json!({
                "success": true,
                "burned": req.amount,
                "from": req.from,
                "new_balance": new_bal,
                "l2_receipt_id": req.l2_receipt_id,
            })))
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e }))),
    }
}

// ============================================================================
// FAUCET — Ed25519 Signature-Verified Token Mint (0.1 BB per request)
// ============================================================================

#[derive(Deserialize)]
struct FaucetRequest {
    /// Wallet address to receive funds
    wallet_address: String,
    /// Amount to request (capped at MAX_FAUCET_BB)
    amount: f64,
    /// Ed25519 public key (hex, 32 bytes)
    public_key: String,
    /// Ed25519 signature (hex, 64 bytes)
    signature: String,
    /// Unix timestamp for replay protection
    timestamp: u64,
    /// Unique nonce for replay protection
    nonce: String,
}

/// POST /faucet — Mint up to 0.1 BB to any wallet with Ed25519 proof-of-ownership
///
/// User signs: "FAUCET:{wallet_address}:{amount}:{timestamp}:{nonce}"
/// L1 verifies the signature, then mints tokens to the wallet.
/// Rate-limited: once per epoch per address.
async fn faucet_handler(
    State(state): State<AppState>,
    Json(req): Json<FaucetRequest>,
) -> impl IntoResponse {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    const MAX_FAUCET_BB: f64 = 0.1;

    // ── VALIDATE INPUTS ────────────────────────────────────────────────────
    if req.wallet_address.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Missing 'wallet_address'"
        })));
    }
    let amount = req.amount.min(MAX_FAUCET_BB).max(0.0);
    if amount <= 0.0 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Amount must be between 0 and 0.1 BB"
        })));
    }

    // ── Ed25519 SIGNATURE VERIFICATION ─────────────────────────────────────
    let message = format!("FAUCET:{}:{}:{}:{}", req.wallet_address, amount, req.timestamp, req.nonce);

    let pubkey_bytes = match hex::decode(&req.public_key) {
        Ok(b) if b.len() == 32 => b,
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid public key (must be 32 bytes hex)" }))),
    };
    let sig_bytes = match hex::decode(&req.signature) {
        Ok(b) if b.len() == 64 => b,
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid signature (must be 64 bytes hex)" }))),
    };

    let pubkey_arr = match pubkey_bytes.as_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid pubkey length" }))),
    };
    let verifying_key = match VerifyingKey::from_bytes(pubkey_arr) {
        Ok(k) => k,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Bad public key" }))),
    };
    let sig_arr = match sig_bytes.as_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": "Invalid signature length" }))),
    };
    let signature = Signature::from_bytes(sig_arr);

    if verifying_key.verify(message.as_bytes(), &signature).is_err() {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": "Signature verification failed" })));
    }

    // Verify the public key matches the claimed wallet address
    let derived_address = bs58::encode(verifying_key.to_bytes()).into_string();
    if derived_address != req.wallet_address {
        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({
            "error": "Public key does not match wallet_address",
            "derived": derived_address,
            "claimed": req.wallet_address
        })));
    }

    // ── EPOCH RATE LIMITING ────────────────────────────────────────────────
    // Hot cache is a fast reject. The durable seal is inside atomic_faucet_mint,
    // so a restart cannot reset the once-per-epoch cap.
    let current_slot = state.current_slot.load(std::sync::atomic::Ordering::Relaxed);
    let current_epoch = current_slot / POH_SLOTS_PER_EPOCH;
    let already = state.faucet_claims.get(&req.wallet_address)
        .map(|e| e.value().0)
        .or_else(|| state.blockchain.load_faucet_claim_epoch(&req.wallet_address));
    if already.is_some_and(|claimed| claimed >= current_epoch) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({
            "error": "Faucet: already claimed this epoch",
            "wallet": req.wallet_address,
            "epoch": current_epoch,
            "retry_after_slot": (current_epoch + 1) * POH_SLOTS_PER_EPOCH
        })));
    }

    // ── REPLAY PROTECTION ──────────────────────────────────────────────────
    let nonce_key = format!("faucet:{}:{}", req.wallet_address, req.nonce);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now.abs_diff(req.timestamp) > 60 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Request timestamp outside ±60s window",
            "server_time": now,
            "request_time": req.timestamp
        })));
    }

    // Atomic nonce check+insert via DashMap entry() + ReDB persistence across restarts
    match state.used_nonces.entry(nonce_key.clone()) {
        dashmap::mapref::entry::Entry::Occupied(_) => {
            return (StatusCode::CONFLICT, Json(serde_json::json!({
                "error": "Nonce already used — possible replay attack",
                "nonce": req.nonce
            })));
        }
        dashmap::mapref::entry::Entry::Vacant(v) => {
            v.insert(now);
            let _ = state.blockchain.record_used_nonce(&nonce_key, now);
        }
    }

    // ── MINT TOKENS ────────────────────────────────────────────────────────
    // Cap is integer lamports, not the signed float. 0.1 BB = 10_000 lamports.
    const MAX_FAUCET_LAMPORTS: u64 = crate::svm::LAMPORTS_PER_BB / 10;
    let lamports = ((amount * crate::svm::LAMPORTS_PER_BB as f64).round() as u64)
        .min(MAX_FAUCET_LAMPORTS);
    if lamports == 0 || lamports > MAX_FAUCET_LAMPORTS {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Amount must be between 1 lamport and 0.1 BB"
        })));
    }
    match state.blockchain.atomic_faucet_mint(&req.wallet_address, lamports, current_epoch) {
        Err(e) if e == "already_claimed" => {
            return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({
                "error": "Faucet: already claimed this epoch",
                "wallet": req.wallet_address,
                "epoch": current_epoch,
                "retry_after_slot": (current_epoch + 1) * POH_SLOTS_PER_EPOCH
            })));
        }
        Ok(_) => {
            let new_bal = state.blockchain.get_balance(&req.wallet_address);
            info!("🚰 FAUCET: {} BB → {} (Ed25519 verified)", amount, req.wallet_address);

            // Record epoch claim for rate limiting (epoch, lamports)
            let amount_lamports = lamports;
            state.faucet_claims.insert(req.wallet_address.clone(), (current_epoch, amount_lamports));

            // Record faucet mint into PoH block.
            // Encoded as TransferBb from "SYSTEM_FAUCET" so the Reader can apply it:
            //   - debit "SYSTEM_FAUCET" (virtual addr, balance=0, saturating_sub → no-op)
            //   - credit req.wallet_address with the correct lamport amount
            {
                use protocol::Transaction as ProtoTx;
                use protocol::TxData;
                let tx = ProtoTx {
                    hash: uuid::Uuid::new_v4().to_string(),
                    from: "SYSTEM_FAUCET".to_string(),
                    timestamp: now,
                    data: TxData::TransferBb {
                        to: req.wallet_address.clone(),
                        amount: lamports, // already in lamports, consistent with Sealevel encoding
                    },
                    signature: req.signature.clone(),
                    signer_pubkey: req.public_key.clone(),
                };
                state.block_producer.record_executed_transaction(tx);
            }

            (StatusCode::OK, Json(serde_json::json!({
                "success": true,
                "minted": amount,
                "to": req.wallet_address,
                "new_balance": new_bal,
                "auth_method": "ed25519_signature"
            })))
        }
        Err(e) => {
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({
                "error": format!("Mint failed: {}", e)
            })))
        }
    }
}

/// POST /admin/dealer/settle — Dealer settles L2 receipts in batch
///
/// Flow: L2 sends receipts of losing bets → Dealer mints to self → pays winners
#[derive(Deserialize)]
#[cfg(feature = "unsafe_admin")]
struct DealerSettlementRequest {
    /// List of payouts: (address, amount) pairs
    payouts: Vec<PayoutEntry>,
    /// L2 batch receipt ID
    batch_receipt_id: String,
}

#[derive(Deserialize)]
#[cfg(feature = "unsafe_admin")]
struct PayoutEntry {
    address: String,
    amount: f64,
}

#[cfg(feature = "unsafe_admin")]
#[allow(dead_code)]
async fn dealer_settle_handler(
    State(state): State<AppState>,
    Json(req): Json<DealerSettlementRequest>,
) -> impl IntoResponse {
    let mut results = Vec::new();
    let mut total_paid = 0.0;

    for payout in &req.payouts {
        if payout.amount <= 0.0 { continue; }

        // Mint to recipient directly — convert f64 → u64 at the boundary
        let payout_lamports = (payout.amount * crate::svm::LAMPORTS_PER_BB as f64).round() as u64;
        match state.blockchain.mint_lamports(&payout.address, payout_lamports) {
            Ok(_) => {
                total_paid += payout.amount;
                let new_bal = state.blockchain.get_balance(&payout.address);
                results.push(serde_json::json!({
                    "address": payout.address,
                    "amount": payout.amount,
                    "status": "paid",
                    "new_balance": new_bal,
                }));
            }
            Err(e) => {
                results.push(serde_json::json!({
                    "address": payout.address,
                    "amount": payout.amount,
                    "status": "failed",
                    "error": e,
                }));
            }
        }
    }

    info!("🎰 DEALER SETTLEMENT: {} BB across {} payouts (batch: {})", 
        total_paid, req.payouts.len(), req.batch_receipt_id);

    Json(serde_json::json!({
        "success": true,
        "batch_receipt_id": req.batch_receipt_id,
        "total_paid": total_paid,
        "payout_count": req.payouts.len(),
        "results": results,
    }))
}

// ============================================================================
// ADMIN — Operations
// ============================================================================

/// GET /admin/accounts — View all on-chain account balances (dynamic)
#[cfg(feature = "unsafe_admin")]
async fn admin_accounts_handler(State(state): State<AppState>) -> impl IntoResponse {
    let mut accounts: Vec<serde_json::Value> = Vec::new();

    // Enumerate all accounts from SVM hot state (DashMap)
    for entry in state.blockchain.svm_accounts.hot_state.iter() {
        let address = bs58::encode(entry.key().to_bytes()).into_string();
        let lamports = {
            use solana_sdk::account::ReadableAccount;
            entry.value().lamports()
        };
        if lamports > 0 {
            let balance = lamports as f64 / 100_000.0;
            accounts.push(serde_json::json!({
                "address": address,
                "balance": balance,
                "lamports": lamports,
            }));
        }
    }

    // Sort by balance descending
    accounts.sort_by(|a, b| {
        let ba = a["balance"].as_f64().unwrap_or(0.0);
        let bb = b["balance"].as_f64().unwrap_or(0.0);
        bb.partial_cmp(&ba).unwrap_or(std::cmp::Ordering::Equal)
    });

    let total_supply = state.blockchain.total_supply();

    Json(serde_json::json!({
        "accounts": accounts,
        "total_accounts": accounts.len(),
        "total_supply": total_supply,
    }))
}

/// GET /admin/security/stats
#[cfg(feature = "unsafe_admin")]
async fn security_stats_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "throttler": state.throttler.get_stats(),
        "circuit_breaker": state.circuit_breaker.get_stats(),
        "fee_market": state.fee_market.get_stats(),
    }))
}

#[cfg(feature = "unsafe_admin")]
async fn backup_database_handler(State(state): State<AppState>) -> impl IntoResponse {
    // Determine path based on REDB_PATH or default
    let db_path = std::env::var("REDB_PATH").unwrap_or_else(|_| "blockchain_data/blockchain.redb".to_string());
    let dest_path = format!("{}.bak", db_path);
    let bc = state.blockchain.clone();
    let dest_for_task = dest_path.clone();

    let backup_res = tokio::task::spawn_blocking(move || bc.backup_database(&dest_for_task))
        .await
        .map_err(|e| format!("Backup task join error: {e}"))
        .and_then(|r| r);

    match backup_res {
        Ok(size) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            state.backup_last_at.store(now, Ordering::Relaxed);
            state.backup_last_size.store(size as u64, Ordering::Relaxed);
            (StatusCode::OK, Json(serde_json::json!({
                "status": "success",
                "file": dest_path,
                "size_bytes": size,
                "timestamp": now
            })))
        }
        Err(e) => {
            tracing::error!("Backup failed: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "error": e })))
        }
    }
}

#[cfg(feature = "unsafe_admin")]
async fn backup_status_handler(State(state): State<AppState>) -> impl IntoResponse {
    let last_at = state.backup_last_at.load(Ordering::Relaxed);
    let last_size = state.backup_last_size.load(Ordering::Relaxed);
    (StatusCode::OK, Json(serde_json::json!({
        "last_backup_timestamp": last_at,
        "last_backup_size_bytes": last_size,
    })))
}

// ============================================================================
// USDC SPL TOKEN ENDPOINTS
// ============================================================================

#[derive(Deserialize)]
#[cfg(feature = "unsafe_admin")]
struct UsdcMintRequest {
    /// Recipient wallet address (base58)
    to: String,
    /// Amount in human USDC (e.g. 100.50 = 100_500_000 smallest units)
    amount: f64,
}

#[derive(Deserialize)]
struct UsdcTransferRequest {
    /// Sender wallet address (base58)
    from: String,
    /// Recipient wallet address (base58)
    to: String,
    /// Amount in human USDC
    amount: f64,
    // ── Auth fields (required for signature verification) ───────────────
    /// Ed25519 public key (hex 32 bytes)
    public_key: String,
    /// Ed25519 signature (hex 64 bytes) over canonical message
    signature: String,
    /// Unix timestamp (seconds) — rejected if >60s old
    timestamp: u64,
    /// Unique nonce string — replay protection
    nonce: String,
}

#[derive(Deserialize)]
#[cfg(feature = "unsafe_admin")]
struct DealerSendWusdcRequest {
    /// Recipient wallet address (base58) — the buyer's BB wallet
    to: String,
    /// Amount of wUSDT to send (human units, e.g. 5.0 = 5 wUSDT)
    amount: f64,
}

/// POST /admin/dealer/send_wusdt — Transfer wUSDT from the dealer's ATA to a buyer's ATA.
///
/// Used when a user has purchased wUSDT and the dealer owes them the on-chain tokens.
/// Requires DEALER_PRIVATE_KEY to be set — the dealer address is the sender.
#[cfg(feature = "unsafe_admin")]
async fn dealer_send_wusdt_handler(
    State(state): State<AppState>,
    Json(req): Json<DealerSendWusdcRequest>,
) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes, USDC_UNIT};

    if state.dealer_address.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({
            "error": "DEALER_PRIVATE_KEY not configured on this node"
        })));
    }
    if req.amount <= 0.0 || req.to.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "amount must be > 0 and to must not be empty"
        })));
    }

    let dealer_pubkey = match bs58::decode(&state.dealer_address).into_vec() {
        Ok(v) if v.len() == 32 => {
            let mut arr = [0u8; 32]; arr.copy_from_slice(&v);
            solana_sdk::pubkey::Pubkey::new_from_array(arr)
        }
        _ => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({
            "error": "Dealer address is invalid"
        }))),
    };
    let to_pubkey = match bs58::decode(&req.to).into_vec() {
        Ok(v) if v.len() == 32 => {
            let mut arr = [0u8; 32]; arr.copy_from_slice(&v);
            solana_sdk::pubkey::Pubkey::new_from_array(arr)
        }
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid recipient address"
        }))),
    };

    let mint       = usdc_mint_bytes();
    let raw_amount = (req.amount * USDC_UNIT as f64).round() as u64;

    match SplTokenEngine::transfer_tokens(
        &state.blockchain.svm_accounts, &mint, &dealer_pubkey, &to_pubkey, raw_amount,
    ) {
        Ok(result) => {
            info!("💸 DEALER→BUYER wUSDT: {:.6} to {} (dealer bal: {:.6})",
                req.amount, req.to,
                result.from_balance as f64 / USDC_UNIT as f64);
            let _ = state.blockchain.svm_accounts.flush_block();
            (StatusCode::OK, Json(serde_json::json!({
                "success": true,
                "sent_wusdt": req.amount,
                "from": state.dealer_address,
                "to": req.to,
                "dealer_ata": result.from_ata,
                "recipient_ata": result.to_ata,
                "dealer_remaining_wusdt": result.from_balance as f64 / USDC_UNIT as f64,
                "recipient_wusdt_balance": result.to_balance as f64 / USDC_UNIT as f64,
            })))
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": format!("{:?}", e)
        }))),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// SWAP POOL PDA ENDPOINTS
// ─────────────────────────────────────────────────────────────────────────────

/// GET /swap/pool/balances — Pool PDA reserve health check.
///
/// GET /withdraw/since/:seq — Bridge-watcher polling endpoint.
///
/// Returns all withdrawal records with `withdrawal_seq >= seq`, sorted ascending.
/// The bridge watcher persists the highest seq it has processed and resumes from
/// `last_processed_seq + 1` after a crash — no full table scan needed.
async fn withdraw_since_handler(
    State(state): State<AppState>,
    Path(seq): Path<u64>,
) -> impl IntoResponse {
    match state.blockchain.load_withdrawals_since(seq) {
        Ok(records) => (StatusCode::OK, Json(serde_json::json!({
            "since_seq": seq,
            "count": records.len(),
            "records": records,
        }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({
            "error": format!("Failed to load withdrawals: {}", e)
        }))),
    }
}

/// Returns the Protocol-Owned Liquidity (POL) swap pool PDA address, its BB and
/// wUSDT reserves, the fixed 10:1 base exchange rate, and the swap fee retained
/// inside the closed-loop pool.
async fn swap_pool_balances_handler(
    State(state): State<AppState>,
) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes, USDC_UNIT, LAMPORTS_PER_BB, swap_pool_pda, swap_pool_address, BB_PER_USDT_DEFAULT};

    let pool_address = swap_pool_address();
    let pool_pubkey  = swap_pool_pda();
    let mint         = usdc_mint_bytes();

    let bb_lamports  = state.blockchain.get_balance_lamports(&pool_address);
    let usdt_raw     = SplTokenEngine::get_token_balance(
        &state.blockchain.svm_accounts, &mint, &pool_pubkey,
    );

    let bb_display   = bb_lamports as f64 / LAMPORTS_PER_BB as f64;
    let usdt_display = usdt_raw as f64 / USDC_UNIT as f64;
    let ratio        = if usdt_display > 1e-9 { bb_display / usdt_display } else { 0.0 };
    let fee_bps      = contracts::token_swap::pol_swap_fee_bps();

    (StatusCode::OK, Json(serde_json::json!({
        "pool_address": pool_address,
        "liquidity_model": "Protocol-Owned Liquidity (POL)",
        "bb": { "lamports": bb_lamports, "balance": bb_display },
        "wusdt": { "raw": usdt_raw, "balance": usdt_display },
        "ratio": ratio,
        "base_rate_bb_per_wusdt": BB_PER_USDT_DEFAULT,
        "fee_bps": fee_bps,
        "fee_retained_in_pool_pct": 100,
    })))
}

/// POST /admin/seed_swap_pool — Seed the swap pool PDA with initial liquidity.
///
/// Mints `wusdt_amount` wUSDT directly into the pool PDA's ATA, and credits
/// `bb_amount` BB (as whole-unit display value) to the pool PDA's account.
///
/// This is the successor to /admin/dealer/send_wusdt for seeding swap liquidity.
/// Only available with the `unsafe_admin` feature.
#[cfg(feature = "unsafe_admin")]
#[derive(serde::Deserialize)]
struct SeedSwapPoolRequest {
    /// wUSDT to mint into the pool (whole units, e.g. 1000.0 = 1000 wUSDT)
    wusdt_amount: f64,
    /// BB to credit into the pool (whole units, e.g. 10000.0 = 10000 BB)
    bb_amount: f64,
}

#[cfg(feature = "unsafe_admin")]
#[allow(dead_code)]
async fn admin_seed_swap_pool_handler(
    State(state): State<AppState>,
    Json(req): Json<SeedSwapPoolRequest>,
) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes, USDC_UNIT, swap_pool_pda, swap_pool_address};

    if req.wusdt_amount < 0.0 || req.bb_amount < 0.0 {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Amounts must be non-negative"
        })));
    }

    let pool_address = swap_pool_address();
    let pool_pubkey  = swap_pool_pda();
    let mint         = usdc_mint_bytes();

    // Mint wUSDT to pool PDA
    let wusdt_raw = (req.wusdt_amount * USDC_UNIT as f64).round() as u64;
    if wusdt_raw > 0 {
        match SplTokenEngine::mint_to(&state.blockchain.svm_accounts, &mint, &pool_pubkey, wusdt_raw) {
            Ok(_)  => info!("💧 Seeded swap pool with {:.6} wUSDT", req.wusdt_amount),
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({
                "error": format!("wUSDT mint to pool failed: {:?}", e)
            }))),
        }
    }

    // Credit BB to pool PDA — convert f64 → u64 at the boundary
    if req.bb_amount > 0.0 {
        let bb_lamports = (req.bb_amount * crate::svm::LAMPORTS_PER_BB as f64).round() as u64;
        match state.blockchain.mint_lamports(&pool_address, bb_lamports) {
            Ok(_)  => info!("💧 Seeded swap pool with {} BB", req.bb_amount),
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({
                "error": format!("BB credit to pool failed: {}", e)
            }))),
        }
    }

    let _ = state.blockchain.svm_accounts.flush_block();

    (StatusCode::OK, Json(serde_json::json!({
        "success": true,
        "pool_address": pool_address,
        "wusdt_minted": req.wusdt_amount,
        "bb_credited": req.bb_amount,
    })))
}

/// GET /dealer/balances — Returns the dealer's BB and wUSDT balances.
///
/// This is a read-only health/monitoring endpoint. Returns HTTP 503 if the dealer
/// address is not configured (DEALER_PRIVATE_KEY env var not set).
async fn dealer_balances_handler(
    State(state): State<AppState>,
) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes, USDC_UNIT, LAMPORTS_PER_BB};

    if state.dealer_address.is_empty() {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(serde_json::json!({
            "error": "Dealer not configured — set DEALER_PRIVATE_KEY environment variable"
        }))).into_response();
    }

    let addr = &state.dealer_address;

    // BB balance
    let bb_lamports = state.blockchain.get_balance_lamports(addr);
    let bb_balance  = bb_lamports as f64 / LAMPORTS_PER_BB as f64;

    // wUSDT balance (via SPL token engine)
    let wusdt_raw = match bs58::decode(addr).into_vec() {
        Ok(v) if v.len() == 32 => {
            let mut arr = [0u8; 32]; arr.copy_from_slice(&v);
            let pk = solana_sdk::pubkey::Pubkey::new_from_array(arr);
            SplTokenEngine::get_token_balance(&state.blockchain.svm_accounts, &usdc_mint_bytes(), &pk)
        }
        _ => 0u64,
    };
    let wusdt_balance = wusdt_raw as f64 / USDC_UNIT as f64;

    (StatusCode::OK, Json(serde_json::json!({
        "dealer_address": addr,
        "bb": {
            "balance": bb_balance,
            "lamports": bb_lamports,
            "unit": "BB"
        },
        "wusdt": {
            "balance": wusdt_balance,
            "raw": wusdt_raw,
            "unit": "wUSDT"
        }
    }))).into_response()
}

/// POST /admin/usdc/mint — Mint USDC tokens to a wallet's ATA
///
/// Called when bridge deposits arrive or for initial liquidity seeding.
/// Only the Dealer (mint authority) should call this in production.
#[cfg(feature = "unsafe_admin")]
async fn usdc_mint_handler(
    State(state): State<AppState>,
    Json(req): Json<UsdcMintRequest>,
) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes, USDC_UNIT};

    if req.amount <= 0.0 || req.to.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid mint parameters (amount must be > 0)"
        })));
    }

    // Convert human USDC to smallest units (6 decimals)
    let raw_amount = (req.amount * USDC_UNIT as f64) as u64;

    let wallet_bytes = match bs58::decode(&req.to).into_vec() {
        Ok(v) if v.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&v);
            arr
        }
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid base58 wallet address"
        }))),
    };
    let wallet_pubkey = solana_sdk::pubkey::Pubkey::new_from_array(wallet_bytes);
    let mint = usdc_mint_bytes();

    match SplTokenEngine::mint_to(&state.blockchain.svm_accounts, &mint, &wallet_pubkey, raw_amount) {
        Ok(result) => {
            let _ = state.blockchain.svm_accounts.flush_block();
            info!("💵 USDC MINT: {} USDC → {} (ATA: {})", req.amount, req.to, result.ata);
            (StatusCode::OK, Json(serde_json::json!({
                "success": true,
                "minted_usdc": req.amount,
                "raw_amount": result.amount,
                "to": req.to,
                "ata": result.ata,
                "mint": result.mint,
                "new_total_supply": result.new_supply,
            })))
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({
            "error": format!("{:?}", e)
        }))),
    }
}

/// GET /usdc/balance/{address} — Get USDC balance for a wallet
async fn usdc_balance_handler(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes, usdc_mint_address, USDC_DECIMALS, USDC_UNIT};

    let wallet_bytes = match bs58::decode(&address).into_vec() {
        Ok(v) if v.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&v);
            arr
        }
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid base58 wallet address"
        }))),
    };
    let wallet_pubkey = solana_sdk::pubkey::Pubkey::new_from_array(wallet_bytes);
    let mint = usdc_mint_bytes();

    let raw_balance = SplTokenEngine::get_token_balance(&state.blockchain.svm_accounts, &mint, &wallet_pubkey);
    let human_balance = raw_balance as f64 / USDC_UNIT as f64;

    (StatusCode::OK, Json(serde_json::json!({
        "address": address,
        "usdc_balance": human_balance,
        "raw_balance": raw_balance,
        "decimals": USDC_DECIMALS,
        "mint": usdc_mint_address(),
    })))
}

/// GET /usdc/supply — Get total USDC supply on BlackBook L1
async fn usdc_supply_handler(
    State(state): State<AppState>,
) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes, usdc_mint_address, USDC_DECIMALS, USDC_UNIT};

    let mint = usdc_mint_bytes();
    match SplTokenEngine::get_mint_supply(&state.blockchain.svm_accounts, &mint) {
        Ok(supply) => {
            let human_supply = supply as f64 / USDC_UNIT as f64;
            (StatusCode::OK, Json(serde_json::json!({
                "mint": usdc_mint_address(),
                "total_supply": human_supply,
                "raw_supply": supply,
                "decimals": USDC_DECIMALS,
            })))
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({
            "error": format!("{:?}", e)
        }))),
    }
}

/// GET /usdc/accounts/{address} — Get all USDC token accounts for a wallet
/// (Used by wallets to discover ATAs)
async fn usdc_accounts_handler(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes, USDC_UNIT};

    let wallet_bytes = match bs58::decode(&address).into_vec() {
        Ok(v) if v.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&v);
            arr
        }
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid base58 wallet address"
        }))),
    };
    let wallet_pubkey = solana_sdk::pubkey::Pubkey::new_from_array(wallet_bytes);
    let mint = usdc_mint_bytes();

    let accounts = SplTokenEngine::get_token_accounts_for_owner(&state.blockchain.svm_accounts, &mint, &wallet_pubkey);
    let result: Vec<serde_json::Value> = accounts.iter().map(|a| {
        serde_json::json!({
            "address": a.address,
            "mint": a.mint,
            "owner": a.owner,
            "balance_usdc": a.amount as f64 / USDC_UNIT as f64,
            "raw_balance": a.amount,
            "decimals": a.decimals,
        })
    }).collect();

    (StatusCode::OK, Json(serde_json::json!({
        "owner": address,
        "token_accounts": result,
    })))
}

/// POST /usdc/transfer - Direct REST transfer of USDC
/// Canonical message: "USDC_TRANSFER:{from}:{to}:{amount}:{timestamp}:{nonce}"
/// where {amount} is the raw micro-USDT integer (amount * USDC_UNIT), not the f64.
async fn usdc_transfer_handler(
    State(state): State<AppState>,
    Json(req): Json<UsdcTransferRequest>,
) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes, USDC_UNIT};

    if req.amount <= 0.0 || req.to.is_empty() || req.from.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid parameters"
        })));
    }

    // ── Ed25519 signature verification ────────────────────────────────────
    // Canonical body encodes the integer micro-USDT amount so floating-point
    // ambiguity cannot be exploited to alter the effective transfer value.
    let raw_amount_for_auth = (req.amount * USDC_UNIT as f64).round() as u64;
    let body_str = format!("{}:{}:{}", req.from, req.to, raw_amount_for_auth);
    if let Err((code, body)) = crate::auth::verify_signed_action(
        &state, "USDC_TRANSFER", &req.from,
        &req.public_key, &req.signature,
        req.timestamp, &req.nonce, &body_str,
    ) {
        return (code, body);
    }

    // ── Per-wallet rate limiting ───────────────────────────────────────────
    if let Err(msg) = state.throttler.check_transaction(&req.from, 0.0) {
        return (StatusCode::TOO_MANY_REQUESTS, Json(serde_json::json!({ "error": msg })));
    }

    let from_pubkey = match bs58::decode(&req.from).into_vec() {
        Ok(v) if v.len() == 32 => {
            let mut arr = [0u8; 32]; arr.copy_from_slice(&v);
            solana_sdk::pubkey::Pubkey::new_from_array(arr)
        }
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid from address"
        }))),
    };
    if crate::svm::pda::is_reserved_pda(&from_pubkey) {
        return (StatusCode::FORBIDDEN, Json(serde_json::json!({
            "error": "Reserved protocol PDA cannot initiate user transfers"
        })));
    }

    let to_pubkey = match bs58::decode(&req.to).into_vec() {
        Ok(v) if v.len() == 32 => {
            let mut arr = [0u8; 32]; arr.copy_from_slice(&v);
            solana_sdk::pubkey::Pubkey::new_from_array(arr)
        }
        _ => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": "Invalid to address"
        }))),
    };

    let mint       = usdc_mint_bytes();
    let raw_amount = (req.amount * USDC_UNIT as f64).round() as u64;

    match SplTokenEngine::transfer_tokens(
        &state.blockchain.svm_accounts, &mint, &from_pubkey, &to_pubkey, raw_amount,
    ) {
        Ok(result) => {
            let _ = state.blockchain.svm_accounts.flush_block();
            // Add block history
            let tx_id = format!("usdc_{}", uuid::Uuid::new_v4());
            let proto_tx = protocol::Transaction {
                hash: tx_id.clone(),
                from: req.from.clone(),
                timestamp: chrono::Utc::now().timestamp() as u64,
                data: protocol::TxData::TransferBb { // using this data structure as generic log
                    to: req.to.clone(),
                    amount: raw_amount,
                },
                signature: String::new(),
                signer_pubkey: String::new(),
            };
            
            let r_tx_type = crate::storage::TxType::Transfer;
            let tx_record = crate::storage::TransactionRecord::with_id(
                tx_id.clone(),
                r_tx_type,
                &req.from,
                &req.to,
                raw_amount,
                0,
                result.from_balance.saturating_add(raw_amount),
                result.from_balance,
                result.to_balance,
                crate::storage::AuthType::SystemInternal,
            );
            
            if let Err(e) = state.blockchain.log_transaction(tx_record) {
                tracing::warn!("Failed to log USDC REST transfer: {}", e);
            }
            state.block_producer.record_executed_transaction(proto_tx);
            if let Some(slot) = state.blockchain.latest_block_slot().unwrap_or(Some(0)) {
                state.finality_tracker.record_inclusion(&tx_id, slot);
            }

            (StatusCode::OK, Json(serde_json::json!({
                "success": true,
                "amount_usdc": req.amount,
                "from": req.from,
                "to": req.to,
                "tx_id": tx_id
            })))
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(serde_json::json!({
            "error": format!("{:?}", e)
        }))),
    }
}

// ============================================================================
/// GET /tx/:tx_id - Get full transaction details
async fn transaction_details_handler(
    State(state): State<AppState>,
    Path(tx_id): Path<String>,
) -> impl IntoResponse {
    // Try lookup by tx_id first, then fall back to tx_hash
    let found = state.blockchain.get_tx_by_id(&tx_id)
        .ok()
        .flatten()
        .or_else(|| state.blockchain.get_tx_by_hash(&tx_id).ok().flatten());

    if let Some(record) = found {
        Json(serde_json::json!({
            "success": true,
            "status": "Finalized",
            "transaction": record
        }))
    } else {
        // If not finalized, check if it's pending in memory
        let status = state.finality_tracker.get_status(&tx_id);
        match status {
            crate::runtime::poh_service::ConfirmationStatus::Pending | crate::runtime::poh_service::ConfirmationStatus::Processing { .. } => {
                Json(serde_json::json!({
                    "success": true,
                    "status": "Pending",
                    "transaction": null
                }))
            },
            _ => {
                Json(serde_json::json!({
                    "success": false,
                    "error": "Transaction not found"
                }))
            }
        }
    }
}

/// GET /address/:address/transactions - Get transaction history for a specific wallet
async fn address_transactions_handler(
    State(state): State<AppState>,
    Path(address): Path<String>,
    Query(query): Query<LedgerQuery> // Reuse LedgerQuery for pagination
) -> impl IntoResponse {
    let limit = query.limit.min(100).max(1);
    let offset = (query.page.max(1) - 1) * limit;
    
    // Fallback to searching all or mapping via the fast index if available
    let all_txs = state.blockchain.get_all_transactions(10000); // Temporary brute force until full index
    let filtered_txs: Vec<_> = all_txs.into_iter().filter(|tx| {
        tx.from_address == address || tx.to_address == address
    }).collect();
    
    let total = filtered_txs.len();
    let start = offset.min(total);
    let end = (offset + limit).min(total);
    let paginated = &filtered_txs[start..end];

    Json(serde_json::json!({
        "success": true,
        "address": address,
        "page": query.page,
        "limit": limit,
        "total": total,
        "transactions": paginated
    }))
}

// LEDGER — ASCII Art Visualization
// ============================================================================

#[derive(Deserialize)]
struct LedgerQuery {
    #[serde(default = "default_page")]
    page: usize,
    #[serde(default = "default_limit")]
    limit: usize,
}
fn default_page() -> usize { 1 }
fn default_limit() -> usize { 50 }

/// GET /ledger - ASCII art visualization of all ledger entries
async fn ledger_handler(
    State(state): State<AppState>,
    Query(query): Query<LedgerQuery>
) -> impl IntoResponse {
    let mut transactions = state.blockchain.get_all_transactions(10000);
    // Sort by timestamp descending (most recent first)
    transactions.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    let stats = state.blockchain.stats();
    let total_supply = state.blockchain.total_supply();
    
    // Pagination
    let limit = query.limit.min(100).max(1); // Max 100, min 1
    let page = query.page.max(1); // Min page 1
    let total_pages = transactions.len().div_ceil(limit);
    let start_idx = (page - 1) * limit;
    let end_idx = (start_idx + limit).min(transactions.len());
    
    let page_transactions = if start_idx < transactions.len() {
        &transactions[start_idx..end_idx]
    } else {
        &[]
    };
    
    let mut output = String::new();
    
    // ═══════════════════════════════════════════════════════════════════════════
    // HEADER - Chain Summary
    // ═══════════════════════════════════════════════════════════════════════════
    output.push('\n');
    output.push_str(" ═══ BLACKBOOK L1 AUDIT LEDGER ═════════════════════════════════════════════════════════════════════════════════════════════════════════════════════\n");
    output.push_str(&format!("  BLOCK HEIGHT : {:>12}                     NETWORK : [ MAINNET-ZK ]           VERSION : 5.0.0-mainnet-beta\n", stats.block_count));
    output.push_str(&format!("  TOTAL SUPPLY : {:>12.2} BB              WALLETS : {:>6}                    STATUS  : [ FINALIZED ]\n", total_supply, stats.total_accounts));
    output.push_str(&format!("  TRANSACTIONS : {:>12}                     PAGE    : {:>4} of {:>4}                SHOWING : {} - {}\n", transactions.len(), page, total_pages, start_idx + 1, end_idx));
    output.push_str(" ════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════\n");
    output.push('\n');
    
    // ═══════════════════════════════════════════════════════════════════════════
    // TRANSACTION TABLE - Compact but Complete
    // ═══════════════════════════════════════════════════════════════════════════
    output.push_str(" ┌─────┬─────────────────────┬──────────────┬──────────────┬──────────────────────────────────────────────────────────────────────────────────────────────────┐\n");
    output.push_str(" │ BLK │      TIMESTAMP      │    TX HASH   │   PREV HASH  │                                    TRANSACTION DETAILS                                          │\n");
    output.push_str(" ├─────┼─────────────────────┼──────────────┼──────────────┼──────────────────────────────────────────────────────────────────────────────────────────────────┤\n");
    
    for tx in page_transactions.iter() {
        let timestamp_str = chrono::DateTime::from_timestamp(tx.timestamp as i64, 0)
            .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_else(|| "N/A".to_string());
        
        let tx_hash_short = if tx.tx_hash.len() > 12 {
            format!("{}..{}", &tx.tx_hash[..6], &tx.tx_hash[tx.tx_hash.len()-4..])
        } else {
            tx.tx_hash.clone()
        };
        
        let prev_hash_short = if tx.prev_tx_hash.len() > 12 {
            format!("{}..{}", &tx.prev_tx_hash[..6], &tx.prev_tx_hash[tx.prev_tx_hash.len()-4..])
        } else {
            tx.prev_tx_hash.clone()
        };
        
        let action_icon = match tx.tx_type.as_str() {
            "transfer" => "💸",
            "mint" => "🪙",
            "burn" => "🔥",
            "bridge_out" => "🌉⬆️",
            "bridge_in" => "🌉⬇️",
            "lock" => "🔒",
            "unlock" => "🔓",
            _ => "❓",
        };
        
        let auth_icon = match tx.auth_type.as_str() {
            "master_key" => "🔑",
            "session_key" => "⚡",
            "zk_proof" => "🔮",
            "system_internal" => "⚙️",
            _ => "🔐",
        };
        
        let from_display = format_address_with_username(&tx.from_address, tx.from_username.as_deref());
        let to_display = format_address_with_username(&tx.to_address, tx.to_username.as_deref());
        
        let balance_change = format!("{:.2}→{:.2}", tx.balance_before, tx.balance_after);
        let amount_str = format!("{:.2} BB", tx.amount);
        
        let reconciled_icon = if tx.status == "completed" || tx.status == "finalized" { "✓" } else { "✗" };
        
        let details = format!(
            "{} {} {} {} → {} │ Amt: {} │ Bal: {}",
            action_icon,
            auth_icon,
            reconciled_icon,
            from_display,
            to_display,
            amount_str,
            balance_change
        );
        
        output.push_str(&format!(
            " │{:>5}│ {} │ {:^12} │ {:^12} │ {:<108} │\n",
            tx.block_height,
            timestamp_str,
            tx_hash_short,
            prev_hash_short,
            if details.len() > 108 {
                format!("{}...", &details[..105])
            } else {
                details
            }
        ));
    }
    
    // Close table
    output.push_str(" └─────┴─────────────────────┴──────────────┴──────────────┴──────────────────────────────────────────────────────────────────────────────────────────────────┘\n");
    output.push('\n');
    
    // ═══════════════════════════════════════════════════════════════════════════
    // LEGEND
    // ═══════════════════════════════════════════════════════════════════════════
    output.push_str(" ─── LEGEND ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────\n");
    output.push_str("  ACTIONS: 💸 TRANSFER │ 🪙 MINT │ 🔥 BURN │ 🌉 BRIDGE (OUT/IN) │ 🔒 LOCK │ 🔓 UNLOCK\n");
    output.push_str("  AUTH:    🔑 Master Key │ ⚡ Session Key │ 🔮 ZK Proof │ ⚙️ System Internal\n");
    output.push_str("  STATUS:  ✅ Finalized │ ⏳ Pending │ ↩️ Reverted │ ❌ Failed      RECONCILED: [✓] Valid │ [✗] Mismatch\n");
    output.push_str("  COLUMNS: BLK=Block Height │ TX HASH=Transaction Hash │ PREV HASH=Chain Link │ Bal=Balance Before→After │ Recv=Recipient Balance\n");
    output.push_str(" ════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════\n");
    output.push('\n');
    
    // ═══════════════════════════════════════════════════════════════════════════
    // PAGINATION
    // ═══════════════════════════════════════════════════════════════════════════
    if total_pages > 1 {
        output.push_str(&format!(" 📄 Page {} of {} │ ", page, total_pages));
        if page > 1 {
            output.push_str(&format!("Previous: /ledger?page={}&limit={} │ ", page - 1, limit));
        }
        if page < total_pages {
            output.push_str(&format!("Next: /ledger?page={}&limit={}", page + 1, limit));
        }
        output.push('\n');
    }
    
    // Footer
    output.push('\n');
    output.push_str(" 🛡️  Ed25519 Signatures │ SHA-256 TX Hashes │ Chain-Linked │ State Validated │ Immutably Stored on BlackBook L1\n");
    output.push('\n');
    
    (
        StatusCode::OK,
        [("Content-Type", "text/plain; charset=utf-8")],
        output
    )
}

/// Helper to format addresses WITH USERNAME for ledger display
/// Format: "username (bb_1234...abcd)" or just "bb_1234...abcd" if no username
fn format_address_with_username(addr: &str, username: Option<&str>) -> String {
    let addr_short = if addr.starts_with("bb_") {
        format!("bb_{}..{}", &addr[3..].chars().take(4).collect::<String>(), &addr[addr.len()-4..])
    } else if addr == "USDC_TREASURY" || addr == "DESTROYED" {
        addr.to_string()
    } else if addr.starts_with("L1_") {
        format!("L1_{}..{}", &addr[3..].chars().take(4).collect::<String>(), &addr[addr.len()-4..])
    } else if addr.len() > 16 {
        format!("{}...{}", &addr[..6], &addr[addr.len()-6..])
    } else {
        addr.to_string()
    };
    
    match username {
        Some(name) => format!("{} ({})", name, addr_short),
        None => addr_short,
    }
}

// ============================================================================
// SUPPLY AUDIT — Invariant: total_bb == total_wUSDT * 10 ($0.10/BB, 10 BB per wUSDT)
// ============================================================================

// ============================================================================
// DUAL-RAIL TREASURY GATEWAY HTTP HANDLERS (`/treasury/*`)
// ============================================================================

#[derive(Deserialize)]
struct TreasuryBurnHttpRequest {
    /// BlackBook L1 wallet burning `$BB` (base58 Ed25519 pubkey).
    wallet_address: String,
    /// Exact integer `$BB` lamports to burn (`1 BB = 100_000`; `payout_micro_usd == bb_lamports`).
    bb_lamports: u64,
    /// Target payout chain: `"solana"`, `"base"`, `"hyperevm"`, `"ethereum"`, or `"bsc"`.
    destination_chain: String,
    /// Target payout stablecoin symbol: `"USDC"`, `"USDT"`, or `"USDH"`.
    destination_asset: String,
    /// Target recipient address on the destination chain (Solana base58 or EVM `0x...`).
    destination_address: String,
    /// Optional Devnet SPL mint / ERC-20 address override.
    #[serde(default)]
    destination_token_mint: Option<String>,
    /// Ed25519 public key (64 hex chars) matching `wallet_address`.
    public_key: String,
    /// Ed25519 signature (128 hex chars) over:
    /// `"TREASURY_BURN:{wallet_address}:{destination_chain_lower}:{destination_asset_upper}:{destination_address}:{bb_lamports}:{timestamp}:{nonce}"`
    signature: String,
    timestamp: u64,
    nonce: String,
}

/// POST /treasury/burn — User-signed `$BB` burn producing a signed Ed25519 (Solana)
/// or secp256k1 (EVM) Burn Proof for `bb-treasury-gateway`.
async fn treasury_burn_handler(
    State(state): State<AppState>,
    Json(req): Json<TreasuryBurnHttpRequest>,
) -> impl IntoResponse {
    if req.bb_lamports == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "bb_lamports must be > 0" })),
        );
    }
    if !is_valid_bb_address(&req.wallet_address) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "Invalid wallet_address (expected base58 Ed25519 pubkey)" })),
        );
    }

    let Some(chain) = treasury_gateway::parse_destination_chain(&req.destination_chain) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("Unsupported destination_chain '{}'", req.destination_chain)
            })),
        );
    };

    let chain_label = treasury_gateway::chain_canonical_label(chain);
    let asset_upper = req.destination_asset.trim().to_ascii_uppercase();
    let dest_trimmed = req.destination_address.trim();
    if dest_trimmed.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "destination_address is required" })),
        );
    }

    // Verify user Ed25519 signature + address binding + ±60s freshness + durable nonce
    let signed_body = format!(
        "{}:{}:{}:{}",
        chain_label, asset_upper, dest_trimmed, req.bb_lamports
    );
    if let Err(auth_err) = auth::verify_signed_action(
        &state,
        "TREASURY_BURN",
        &req.wallet_address,
        &req.public_key,
        &req.signature,
        req.timestamp,
        &req.nonce,
        &signed_body,
    ) {
        return auth_err;
    }

    if let Err(msg) = state.throttler.check_transaction(&req.wallet_address, 0.0) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": msg })),
        );
    }

    let bc = state.blockchain.clone();
    let signers = state.treasury_signers.clone();
    let slot = state.current_slot.clone();
    let bp = state.block_producer.clone();
    let bal_tx = state.balance_event_tx.clone();
    let burn_tx = state.burn_event_tx.clone();
    let wallet = req.wallet_address.clone();
    let bb_lamports = req.bb_lamports;
    let dest_addr = dest_trimmed.to_string();
    let token_override = req.destination_token_mint.clone();
    let nonce = req.nonce.clone();

    let res = tokio::task::spawn_blocking(move || {
        treasury_gateway::execute_treasury_burn(
            &bc,
            &signers,
            &slot,
            Some(&bp),
            Some(&bal_tx),
            Some(&burn_tx),
            &wallet,
            bb_lamports,
            chain,
            &asset_upper,
            &dest_addr,
            token_override.as_deref(),
            &nonce,
        )
    })
    .await;

    match res {
        Ok(Ok((committed, new_balance_lamports))) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "burn_id": committed.burn_id,
                "l1_tx_id": committed.l1_tx_id,
                "l1_slot": committed.l1_slot,
                "burner_l1_address": committed.burner_l1_address,
                "burned_bb_lamports": committed.burned_bb_lamports,
                "burned_bb": treasury_gateway::format_bb_lamports_exact(committed.burned_bb_lamports),
                "payout_micro_usd": committed.payout_micro_usd,
                "destination_chain": chain_label,
                "destination_asset": committed.destination_asset,
                "destination_address": committed.destination_address,
                "new_balance_lamports": new_balance_lamports,
                "proof": {
                    "scheme": committed.proof_scheme,
                    "payload_hash_hex": committed.payload_hash_hex,
                    "canonical_payload_hex": committed.canonical_payload_hex,
                    "signer_pubkey_hex": committed.signer_pubkey_hex,
                    "signature_hex": committed.signature_hex,
                }
            })),
        ),
        Ok(Err(e)) => {
            let status = if e.contains("Insufficient funds") || e.contains("Invalid") || e.contains("Unsupported") {
                StatusCode::BAD_REQUEST
            } else if e.contains("not configured") {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, Json(serde_json::json!({ "error": e })))
        }
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Burn task join error: {join_err}") })),
        ),
    }
}

/// GET /treasury/burn/:burn_id — Inspect burn + external settlement status.
async fn treasury_burn_status_handler(
    State(state): State<AppState>,
    Path(burn_id): Path<String>,
) -> impl IntoResponse {
    let bc = state.blockchain.clone();
    let id = burn_id.trim().to_ascii_lowercase();
    match tokio::task::spawn_blocking(move || bc.get_treasury_burn(&id)).await {
        Ok(Ok(Some(rec))) => (StatusCode::OK, Json(serde_json::json!({ "ok": true, "burn": rec }))),
        Ok(Ok(None)) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "burn_id not found" })),
        ),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("Join error: {e}") })),
        ),
    }
}

/// GET /treasury/config — Public read-only Burn-Proof signer public keys.
async fn treasury_config_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "svm_signer_pubkey_hex": state.treasury_signers.svm_pubkey_hex(),
        "evm_signer_address": state.treasury_signers.evm_address_hex(),
        "solana_usdc_mint": state.treasury_signers.solana_usdc_mint,
        "solana_usdt_mint": state.treasury_signers.solana_usdt_mint,
    }))
}

/// GET /supply/audit
///
/// Reports total $BB supply, wUSDT supply, Protocol-Owned Liquidity (POL) swap
/// pool reserves, and L2 rollup vault locked $BB balance.
async fn supply_audit_handler(State(state): State<AppState>) -> impl IntoResponse {
    use svm::{SplTokenEngine, usdc_mint_bytes, usdc_mint_address, USDC_UNIT, LAMPORTS_PER_BB, swap_pool_pda, swap_pool_address, BB_PER_USDT_DEFAULT};
    use svm::pda::rollup_vault_address;

    let bb_supply_lamports = state.blockchain.svm_accounts.total_lamports();
    let bb_supply = bb_supply_lamports as f64 / LAMPORTS_PER_BB as f64;

    let usdc_mint = usdc_mint_bytes();
    let raw_wusdt = SplTokenEngine::get_mint_supply(&state.blockchain.svm_accounts, &usdc_mint)
        .unwrap_or(0);
    let wusdt_supply = raw_wusdt as f64 / USDC_UNIT as f64;

    let pool_address = swap_pool_address();
    let pool_pubkey  = swap_pool_pda();
    let pool_bb_lamports = state.blockchain.get_balance_lamports(&pool_address);
    let pool_wusdt_micro = SplTokenEngine::get_token_balance(
        &state.blockchain.svm_accounts, &usdc_mint, &pool_pubkey,
    );

    let l2_vault_addr = rollup_vault_address("L2");
    let l2_vault_lamports = state.blockchain.get_balance_lamports(&l2_vault_addr);

    Json(serde_json::json!({
        "liquidity_model": "Protocol-Owned Liquidity (POL)",
        "bb_total_supply": bb_supply,
        "bb_total_supply_lamports": bb_supply_lamports,
        "wusdt_total_supply": wusdt_supply,
        "wusdt_total_supply_micro": raw_wusdt,
        "wusdt_mint": usdc_mint_address(),
        "base_rate_bb_per_wusdt": BB_PER_USDT_DEFAULT,
        "pol_fee_bps": contracts::token_swap::pol_swap_fee_bps(),
        "pol_pool": {
            "address": pool_address,
            "bb_lamports": pool_bb_lamports,
            "bb_balance": pool_bb_lamports as f64 / LAMPORTS_PER_BB as f64,
            "wusdt_micro": pool_wusdt_micro,
            "wusdt_balance": pool_wusdt_micro as f64 / USDC_UNIT as f64,
        },
        "l2_rollup_vault": {
            "address": l2_vault_addr,
            "locked_bb_lamports": l2_vault_lamports,
            "locked_bb_balance": l2_vault_lamports as f64 / LAMPORTS_PER_BB as f64,
        },
        "note": "Closed-loop POL: swap_pool_pda is sole liquidity provider (100% of swap fees retained); L2 funds are 1:1 locked in rollup_vault_address(\"L2\").",
    }))
}

// ============================================================================
// ROUTER
// ============================================================================

// ============================================================================ 
// EVENT BROADCASTER
// ============================================================================ 

pub fn spawn_account_notification_broadcaster(state: AppState) {
    let mut rx = state.block_tx.subscribe();
    let ws_state = state.clone();
    
    tokio::spawn(async move {
        while let Ok(block) = rx.recv().await {
            let mut modified_keys = std::collections::HashSet::new();
            for otx in &block.transactions {
                // Target recipient
                match &otx.tx.data {
                    crate::protocol::blockchain::TxData::TransferBb { to, .. } => {
                        modified_keys.insert(crate::storage::ConcurrentBlockchain::addr_to_pubkey(to));
                    }
                    _ => {}
                }
            }

            // ── Slot notifications ─────────────────────────────────────────
            if !ws_state.ws_subscriptions.slot_subs.is_empty() {
                let slot_msg = serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": "slotNotification",
                    "params": {
                        "subscription": 2,
                        "result": {
                            "slot": block.slot,
                            "parent": block.slot.saturating_sub(1),
                            "root": block.slot.saturating_sub(32)
                        }
                    }
                });
                if let Ok(msg_text) = serde_json::to_string(&slot_msg) {
                    for addr in ws_state.ws_subscriptions.slot_subs.iter() {
                        if let Some(tx) = ws_state.ws_subscriptions.clients.get(&*addr) {
                            let _ = tx.send(axum::extract::ws::Message::Text(msg_text.clone().into()));
                        }
                    }
                }
            }

            for pubkey in modified_keys {
                // In Solana, pubkeys are tracked via base58 string.
                let pubkey_b58 = solana_sdk::bs58::encode(pubkey).into_string(); 
                if let Some(subs) = ws_state.ws_subscriptions.account_subs.get(&pubkey_b58) {
                    if subs.is_empty() { continue; }
                    
                    if let Some(acct) = ws_state.blockchain.svm_accounts.get_account(&pubkey) {
                        let res = RpcResponse {
                            jsonrpc: "2.0".to_string(),
                            id: None,
                            result: None,
                            method: Some("accountNotification".to_string()),
                            params: Some(RpcParams {
                                subscription: 1, // Dummy fixed ID
                                result: RpcAccountResult {
                                    context: RpcContext { slot: block.slot },
                                    value: RpcAccountValue {
                                        lamports: acct.lamports(),
                                        data: vec!["".to_string(), "base64".to_string()],
                                        owner: "11111111111111111111111111111111".to_string(),
                                        executable: false,
                                        rent_epoch: 0,
                                    }
                                }
                            })
                        };
                        
                        let msg_text = match serde_json::to_string(&res) {
                            Ok(t) => t,
                            Err(_) => continue,
                        };
                        for client_addr in subs.iter() {
                            if let Some(tx) = ws_state.ws_subscriptions.clients.get(&*client_addr) {
                                let _ = tx.send(axum::extract::ws::Message::Text(msg_text.clone().into()));
                            }
                        }
                    }
                }
            }
        }
    });
}

// ============================================================================ 
// ROUTER
// ============================================================================ 

async fn ws_handler(
    ws: axum::extract::ws::WebSocketUpgrade,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    axum::extract::State(state): axum::extract::State<AppState>,
) -> impl axum::response::IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, addr, state))
}

async fn handle_socket(socket: axum::extract::ws::WebSocket, who: std::net::SocketAddr, state: AppState) {
    use futures_util::stream::StreamExt;
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    
    state.ws_subscriptions.clients.insert(who, tx);
    
    let mut send_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            use futures_util::SinkExt;
            if sender.send(msg).await.is_err() {
                break;
            }
        }
    });

    let mut recv_task = {
        let state = state.clone();
        tokio::spawn(async move {
            while let Some(Ok(msg)) = receiver.next().await {
                if let axum::extract::ws::Message::Text(text) = msg {
                    if let Ok(req) = serde_json::from_str::<RpcRequest>(&text) {
                        if req.method == "accountSubscribe" {
                            if let Some(params) = req.params {
                                if let Some(pubkey_val) = params.get(0) {
                                    if let Some(pubkey) = pubkey_val.as_str() {
                                        state.ws_subscriptions.account_subs
                                            .entry(pubkey.to_string())
                                            .or_insert_with(dashmap::DashSet::new)
                                            .insert(who);

                                        let res = RpcResponse {
                                            jsonrpc: "2.0".to_string(),
                                            id: req.id,
                                            result: Some(1), // Sub ID
                                            method: None,
                                            params: None,
                                        };
                                        if let Some(tx) = state.ws_subscriptions.clients.get(&who) {
                                            if let Ok(text) = serde_json::to_string(&res) {
                                                let _ = tx.send(axum::extract::ws::Message::Text(text.into()));
                                            }
                                        }
                                    }
                                }
                            }
                        } else if req.method == "slotSubscribe" {
                            state.ws_subscriptions.slot_subs.insert(who);
                            let res = RpcResponse {
                                jsonrpc: "2.0".to_string(),
                                id: req.id,
                                result: Some(2), // Sub ID 2 = slot subscription
                                method: None,
                                params: None,
                            };
                            if let Some(tx) = state.ws_subscriptions.clients.get(&who) {
                                if let Ok(text) = serde_json::to_string(&res) {
                                    let _ = tx.send(axum::extract::ws::Message::Text(text.into()));
                                }
                            }
                        } else if req.method == "slotUnsubscribe" {
                            state.ws_subscriptions.slot_subs.remove(&who);
                        }
                    }
                }
            }
        })
    };

    tokio::select! {
        _ = (&mut send_task) => recv_task.abort(),
        _ = (&mut recv_task) => send_task.abort(),
    };

    // Cleanup
    state.ws_subscriptions.clients.remove(&who);
    state.ws_subscriptions.slot_subs.remove(&who);
    for mut entry in state.ws_subscriptions.account_subs.iter_mut() {
        entry.value_mut().remove(&who);
    }
}

/// Axum middleware: when this node is a Reader, proxy all state-changing
/// (POST/PUT/DELETE/PATCH) requests to the Writer node. GET requests are
/// served locally from the synced state. This ensures a single canonical
/// blockchain regardless of which node the wallet connects to.
async fn reader_proxy_middleware(
    axum::extract::State(state): axum::extract::State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let Some(ref writer_base) = state.writer_http_url else {
        // Writer mode — handle locally
        return next.run(req).await;
    };

    let method = req.method().clone();
    // Only proxy state-changing methods
    if !matches!(
        method,
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::DELETE
            | axum::http::Method::PATCH
    ) {
        return next.run(req).await;
    }

    let path = req.uri().path().to_owned();
    let query = req.uri()
        .query()
        .map(|q| format!("?{q}"))
        .unwrap_or_default();
    let target_url = format!("{writer_base}{path}{query}");

    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, 1_048_576).await {
        Ok(b) => b,
        Err(_) => {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "error": "failed to read request body" })),
            )
                .into_response()
        }
    };

    let client = reqwest::Client::new();
    let mut builder = match method.as_str() {
        "POST" => client.post(&target_url),
        "PUT" => client.put(&target_url),
        "DELETE" => client.delete(&target_url),
        "PATCH" => client.patch(&target_url),
        _ => {
            return next
                .run(axum::extract::Request::from_parts(
                    parts,
                    axum::body::Body::from(bytes),
                ))
                .await
        }
    };

    if let Some(ct) = parts.headers.get(axum::http::header::CONTENT_TYPE) {
        builder = builder.header(axum::http::header::CONTENT_TYPE, ct);
    }

    match builder.body(bytes).send().await {
        Ok(resp) => {
            let status = axum::http::StatusCode::from_u16(resp.status().as_u16())
                .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
            let body_bytes = resp.bytes().await.unwrap_or_default();
            (status, body_bytes).into_response()
        }
        Err(e) => {
            error!("❌ Reader proxy failed → {}: {}", target_url, e);
            (
                axum::http::StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({
                    "error": "Reader node could not reach Writer — try again",
                    "writer_url": target_url
                })),
            )
                .into_response()
        }
    }
}

/// Single HTTP router (`127.0.0.1:8080`).
/// Public reads & user-signed routes are served directly; all sequencer-only
/// rollup mutations (`/consume`, `/submit_root`, `/settle_payouts`) and admin
/// routes are wrapped in `require_internal_peer` (`ConnectInfo::is_loopback()`
/// + immediate `404` if any proxy header is present).
fn build_router(state: AppState) -> Router {

    // CORS: allow a hardcoded set of production + dev origins, plus any
    // Vercel preview/production domain (*.vercel.app) and any *.blackbook.id
    // subdomain via suffix matching. Add extra origins at runtime via
    // CORS_EXTRA_ORIGINS (comma-separated).
    // Example: CORS_EXTRA_ORIGINS=https://staging.blackbook.id,http://localhost:3000
    let mut allowed: Vec<HeaderValue> = vec![
        // Production
        "https://blackbook.id".parse().unwrap(),
        "https://wallet.blackbook.id".parse().unwrap(),
        // Local dev (Vite on 5173, fallback ports)
        "http://localhost:5173".parse().unwrap(),
        "http://localhost:5174".parse().unwrap(),
        "http://localhost:3000".parse().unwrap(),
        "http://127.0.0.1:5173".parse().unwrap(),
        "http://127.0.0.1:3000".parse().unwrap(),
    ];
    // Append any runtime-injected extra origins
    if let Ok(extra) = std::env::var("CORS_EXTRA_ORIGINS") {
        for raw in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match raw.parse::<HeaderValue>() {
                Ok(v) => { info!("🔒 CORS: adding extra origin {}", raw); allowed.push(v); }
                Err(_) => warn!("⚠️  CORS_EXTRA_ORIGINS: invalid entry '{}' — skipped", raw),
            }
        }
    }
    info!("🔒 CORS: {} explicit origin(s) allowed (+ *.vercel.app, *.blackbook.id)", allowed.len());
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _req| {
            // Exact match against the explicit allowlist.
            if allowed.contains(origin) {
                return true;
            }
            // Suffix match for Vercel (dynamic preview + production) and any
            // blackbook.id subdomain. `origin` is a HeaderValue; compare its
            // ASCII bytes so we don't allocate a String per request.
            let bytes = origin.as_bytes();
            bytes.ends_with(b".vercel.app") || bytes.ends_with(b".blackbook.id")
        }))
        .allow_methods(Any)
        .allow_headers(Any);

    let router = Router::new()
        // Public
        .route("/health", get(health_handler))
        .route("/live", get(live_handler))
        .route("/ready", get(ready_handler))
        .route("/metrics", get(metrics_handler))
        .route("/ws", get(ws_handler))
        .route("/stats", get(stats_handler))
        .route("/chain/volume", get(chain_volume_handler))
        .route("/supply/audit", get(supply_audit_handler))
        .route("/balance/:address", get(balance_handler))
        .route("/dealer/balances", get(dealer_balances_handler))
        .route("/tx/:tx_id", get(transaction_details_handler))
        .route("/address/:address/transactions", get(address_transactions_handler))
        .route("/ledger", get(ledger_handler))
        // Transfers (User-Signed; `/transfer/simple` is internal-peer gated below)
        .route("/transfer", post(signed_transfer_handler))
        // PoH & Consensus
        .route("/poh/status", get(poh_status_handler))
        .route("/poh/block/latest", get(poh_latest_block_handler))
        .route("/poh/block/:slot", get(poh_block_by_slot_handler))
        .route("/poh/transactions/recent", get(poh_recent_transactions_handler))
        .route("/poh/tx/:tx_id/status", get(poh_tx_status_handler))
        // Block & Tx explorer aliases
        .route("/blocks", get(poh_latest_block_handler))
        .route("/blocks/latest", get(poh_latest_block_handler))
        .route("/txs/:address", get(address_transactions_handler))
        // Consensus
        .route("/consensus/tower", get(tower_bft_handler))
        // Turbine
        .route("/turbine/status", get(turbine_status_handler))
        // Sealevel (retired 410 Gone)
        .route("/sealevel/submit", post(gulf_stream_submit_handler))
        // Faucet (public, rate-limited, Ed25519 verified)
        .route("/faucet", post(faucet_handler))
        // Deposit Gateway (public submit + status + claim)
        .route("/deposit/request", post(contracts::deposit_gateway::deposit_request_handler))
        .route("/deposit/status/:tx_hash", get(contracts::deposit_gateway::deposit_status_handler))
        .route("/deposit/claim", post(contracts::deposit_gateway::deposit_claim_handler))
        // Deposit webhooks — Helius (Solana) and Alchemy (BSC) push notifications
        .route("/deposit/webhook/helius", post(watcher_webhook::helius_webhook_handler))
        .route("/deposit/webhook/alchemy", post(watcher_webhook::alchemy_webhook_handler))
        // Withdrawal Gateway (public request + status)
        .route("/withdraw/request", post(contracts::withdrawal_gateway::withdraw_request_handler))
        .route("/withdraw/status/:id", get(contracts::withdrawal_gateway::withdraw_status_handler))
        .route("/withdraw/since/:seq", get(withdraw_since_handler))
        // Dual-Rail Treasury Gateway (`bb-treasury-gateway` burn + status + signer pubkeys)
        .route("/treasury/burn", post(treasury_burn_handler))
        .route("/treasury/burn/:burn_id", get(treasury_burn_status_handler))
        .route("/treasury/config", get(treasury_config_handler))
        // Swap
        .route("/swap/bb-to-usdc", post(contracts::token_swap::swap_bb_for_usdc_handler))
        .route("/swap/usdc-to-bb", post(contracts::token_swap::swap_usdc_for_bb_handler))
        .route("/swap/pool/balances", get(swap_pool_balances_handler))
        // USDC SPL Token (Public read, user-signed transfer)
        .route("/usdc/balance/:address", get(usdc_balance_handler))
        .route("/usdc/supply", get(usdc_supply_handler))
        .route("/usdc/accounts/:address", get(usdc_accounts_handler))
        .route("/usdc/transfer", post(usdc_transfer_handler))
        // Wrapped token aliases (wUSDT / wUSDC → same SPL handlers)
        .route("/wusdt/balance/:address", get(usdc_balance_handler))
        .route("/wusdt/supply", get(usdc_supply_handler))
        .route("/wusdt/accounts/:address", get(usdc_accounts_handler))
        .route("/wusdt/transfer", post(usdc_transfer_handler))
        .route("/wusdc/balance/:address", get(usdc_balance_handler))
        .route("/wusdc/supply", get(usdc_supply_handler))
        .route("/wusdc/accounts/:address", get(usdc_accounts_handler))
        .route("/wusdc/transfer", post(usdc_transfer_handler))
        // L3 NFT Bridge (on-chain anchoring + transfers)
        .route("/nft/:collection_id/:token_id", get(contracts::nft_bridge::get_nft_handler))
        .route("/nft/:collection_id/:token_id/owner", get(contracts::nft_bridge::get_nft_owner_handler))
        .route("/nft/transfer", post(contracts::nft_bridge::transfer_nft_handler))
        // Oracle (public reads + signed dispute/vote)
        .route("/oracle/nodes", get(contracts::oracle::list_oracle_nodes_handler))
        .route("/oracle/event/:market_id", get(contracts::oracle::oracle_event_handler))
        .route("/oracle/submit-pending-root", post(contracts::oracle::submit_pending_root_handler))
        .route("/oracle/dispute", post(contracts::oracle::oracle_dispute_handler))
        .route("/oracle/vote", post(contracts::oracle::oracle_vote_handler))
        // Universal Rollup Vault — PUBLIC user-signed & read-only endpoints.
        .route("/rollup/:rollup_id/lock_bb", post(contracts::rollup::lock_bb_handler))
        .route("/rollup/:rollup_id/locks/:lock_id", get(contracts::rollup::get_lock_by_id_handler))
        .route("/rollup/:rollup_id/locks/creator/:creator_address", get(contracts::rollup::get_locks_by_creator_handler))
        .route("/rollup/:rollup_id/roots/:batch_id", get(contracts::rollup::get_root_handler))
        .route("/rollup/:rollup_id/exited/:address", get(contracts::rollup::get_exit_watermark_handler))
        .route("/rollup/:rollup_id/exit", post(contracts::rollup::exit_handler))
        // DA read-only inspection endpoints
        .route("/da/:market_id", get(contracts::da::get_da_market_handler))
        .route("/da/:rollup_id/pool", get(contracts::da::get_da_pool_handler));

    // Sequencer-only, dealer-transfer & admin routes on `:8080` — strictly gated by
    // `require_internal_peer` (`ConnectInfo::is_loopback()` + 404 on any proxy header).
    #[allow(unused_mut)]
    let mut internal_routes = Router::new()
        .route("/transfer/simple", post(signed_transfer_handler))
        .route("/rollup/:rollup_id/locks/:lock_id/consume", post(contracts::rollup::consume_lock_handler))
        .route("/rollup/:rollup_id/submit_root", post(contracts::rollup::submit_root_handler))
        .route("/rollup/:rollup_id/settle_payouts", post(contracts::rollup::settle_payouts_handler));

    #[cfg(feature = "unsafe_admin")]
    {
        internal_routes = internal_routes
            // Admin (Dealer)
            .route("/admin/accounts", get(admin_accounts_handler))
            .route("/admin/security/stats", get(security_stats_handler))
            .route("/admin/backup", post(backup_database_handler))
            .route("/admin/backup/status", get(backup_status_handler))
            // Admin USDC
            .route("/admin/usdc/mint", post(usdc_mint_handler))
            .route("/admin/dealer/send_wusdt", post(dealer_send_wusdt_handler))
            // Oracle (admin-only registration)
            .route("/oracle/register", post(contracts::oracle::register_oracle_handler))
            // Deposit Gateway (admin approve)
            .route("/admin/deposit/approve", post(contracts::deposit_gateway::deposit_approve_handler))
            // Withdrawal Gateway (admin release)
            .route("/admin/withdraw/release", post(contracts::withdrawal_gateway::withdraw_release_handler));
    }

    let internal_routes = internal_routes
        .route_layer(axum::middleware::from_fn(require_internal_peer));

    router
        .merge(internal_routes)
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            reader_proxy_middleware,
        ))
        .with_state(state)
        .layer(DefaultBodyLimit::max(1_048_576)) // 1 MB — prevents JSON DoS
        .layer(tower_http::catch_panic::CatchPanicLayer::custom(l1_panic_response))
        .layer(TraceLayer::new_for_http())
        .layer(cors)
}

// ============================================================================
// GRACEFUL SHUTDOWN
// ============================================================================

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let ctrl_c = async {
            signal::ctrl_c().await.expect("Failed to install Ctrl+C handler");
        };
        let terminate = async {
            signal::unix::signal(signal::unix::SignalKind::terminate())
                .expect("Failed to install signal handler")
                .recv()
                .await;
        };
        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate => {},
        }
    }
    #[cfg(windows)]
    {
        let mut sig_c = signal::windows::ctrl_c().expect("Failed to install Windows ctrl_c handler");
        let mut sig_break = signal::windows::ctrl_break().expect("Failed to install Windows ctrl_break handler");
        let mut sig_close = signal::windows::ctrl_close().expect("Failed to install Windows ctrl_close handler");
        let mut sig_shutdown = signal::windows::ctrl_shutdown().expect("Failed to install Windows ctrl_shutdown handler");
        tokio::select! {
            _ = sig_c.recv() => {},
            _ = sig_break.recv() => {},
            _ = sig_close.recv() => {},
            _ = sig_shutdown.recv() => {},
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        signal::ctrl_c().await.expect("Failed to install Ctrl+C handler");
    }
    warn!("🛑 Shutdown signal received");
}

// ============================================================================
// MAIN
// ============================================================================

#[tokio::main]
async fn main() {
    // 0. Load Environment Variables (Load BEFORE any other initialization)
    let dotenv_result = dotenv::dotenv();
    let cwd_result = std::env::current_dir().ok();

    // 0b. Parse CLI arguments
    let config = NodeConfig::parse();

    // 1. Logging — set LOG_FORMAT=json for structured JSON output
    let log_format = std::env::var("LOG_FORMAT").unwrap_or_default();
    let registry = tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("info")));
    if log_format.eq_ignore_ascii_case("json") {
        registry
            .with(tracing_subscriber::fmt::layer()
                .json()
                .with_target(true)
                .with_level(true))
            .init();
    } else {
        registry
            .with(tracing_subscriber::fmt::layer()
                .with_target(true)
                .with_level(true))
            .init();
    }

    // 1b. Offline CLI maintenance modes (`--audit-db` / `--compact-db` / `--prune-empty-blocks`)
    if config.audit_db || config.compact_db {
        let redb_path = config
            .redb_path
            .clone()
            .or_else(|| std::env::var("REDB_PATH").ok())
            .unwrap_or_else(|| REDB_DATA_PATH_DEFAULT.to_string());

        if config.audit_db {
            match ConcurrentBlockchain::audit_database_offline(&redb_path) {
                Ok(report) => {
                    println!("{report}");
                    if !config.compact_db {
                        return;
                    }
                }
                Err(e) => {
                    error!("❌ ReDB audit failed: {}", e);
                    eprintln!("❌ ReDB audit failed: {e}");
                    std::process::exit(1);
                }
            }
        }

        if config.compact_db {
            match ConcurrentBlockchain::compact_database_offline(&redb_path) {
                Ok(report) => {
                    println!("{}", report.summary_text);
                    return;
                }
                Err(e) => {
                    error!("❌ ReDB compaction failed: {}", e);
                    eprintln!("❌ ReDB compaction failed: {e}");
                    std::process::exit(1);
                }
            }
        }
    }

    let (block_tx, _) = tokio::sync::broadcast::channel(256);
    // Balance update feed for L2 SubscribeBalances stream. Capacity 4096 so that
    // a briefly-lagging L2 does not lose events during a high-throughput burst.
    // Lagged subscribers receive a RecvError::Lagged and should call GetBalance.
    let (balance_event_tx, _) = tokio::sync::broadcast::channel::<settlement::BalanceUpdateEvent>(4096);
    let (burn_event_tx, _) = tokio::sync::broadcast::channel::<treasury_gateway::proto::PendingBurn>(1024);
    let treasury_signers = Arc::new(treasury_gateway::TreasurySigners::from_env());

    let mode_label = match config.mode {
        NodeMode::Writer => "WRITER (Block Producer)",
        NodeMode::Reader => "READER (Block Consumer)",
    };

    info!("╔══════════════════════════════════════════════════════╗");
    info!("║   BLACKBOOK L1 — CONSORTIUM PERMISSIONED SETTLEMENT  ║");
    info!("╠══════════════════════════════════════════════════════╣");
    info!("║  Version:   {} ({})                          ║", VERSION, NETWORK);
    info!("║  Mode:      {:44}║", mode_label);
    info!("║  Identity:  {:44}║", &config.identity);
    info!("║  Engine:    PoH + Sealevel + Gulf Stream             ║");
    info!("║  Auth:      Ed25519 Signature Verification           ║");
    info!("╚══════════════════════════════════════════════════════╝");

    // Log dotenv/cwd results now that tracing is initialized
    if let Some(path) = cwd_result {
        info!("Working directory: {:?}", path);
    }
    match dotenv_result {
        Ok(path) => info!(".env loaded from: {:?}", path),
        Err(e) => warn!("Failed to load .env (using system env): {:?}", e),
    }

    // Shared slot counter — PoH clock, BlockProducer, GulfStream, and the health
    // handler all read/write the same Arc<AtomicU64> so the slot is always in sync.
    // Starts at 0 and is bumped to recovered_slot once the blockchain is loaded.
    let current_slot = Arc::new(AtomicU64::new(0u64));

    // 2. PoH Clock — shares slot counter with the rest of the system
    let poh_config = PoHConfig {
        slot_duration_ms: POH_SLOT_DURATION_MS,
        hashes_per_tick: POH_HASHES_PER_TICK,
        ticks_per_slot: POH_TICKS_PER_SLOT,
        slots_per_epoch: POH_SLOTS_PER_EPOCH,
    };
    let poh_service: SharedPoHService = create_poh_service_with_slot(poh_config, current_slot.clone());
    // Bounded tick broadcast channel — drops shreds when TurbineTickService stalls (never OOM).
    let (tick_tx_for_clock, tick_rx_for_service) = if config.mode == NodeMode::Writer {
        let (tx, rx) = tokio::sync::mpsc::channel::<runtime::TickShred>(runtime::turbine::TICK_CHANNEL_CAPACITY);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    let poh_runner = poh_service.clone();
    tokio::spawn(async move { run_poh_clock(poh_runner, tick_tx_for_clock).await; });
    info!("🕐 PoH clock started ({}ms slots)", POH_SLOT_DURATION_MS);

    // 3. Blockchain (ReDB)
    let blockchain = {
        // Priority: --redb-path CLI flag > REDB_PATH env var > default
        let redb_path = config.redb_path.clone()
            .or_else(|| std::env::var("REDB_PATH").ok())
            .unwrap_or_else(|| REDB_DATA_PATH_DEFAULT.to_string());
        info!("🗄️  Initializing ReDB at {}", redb_path);
        match ConcurrentBlockchain::new(&redb_path) {
            Ok(bc) => { info!("✅ Blockchain initialized"); bc }
            Err(e) => { error!("❌ FATAL: {}", e); panic!("Storage init failed: {:?}", e); }
        }
    };

    // ── Rollup L2 Vault & POL Swap Pool PDAs ──────────────────────────────
    info!("🔐 L2 Rollup Vault PDA: {}", crate::svm::pda::rollup_vault_address("L2"));
    info!("💧 POL Swap Pool PDA:   {}", crate::svm::swap_pool_address());

    let l2_sequencer_pubkey = std::env::var("L2_SEQUENCER_PUBKEY").unwrap_or_else(|_| {
        warn!("⚠️  L2_SEQUENCER_PUBKEY not set — gRPC SubscribeBalances fail-closed until configured");
        String::new()
    });
    if !l2_sequencer_pubkey.is_empty() {
        info!("🔑 L2 Sequencer pubkey: {}…", &l2_sequencer_pubkey[..l2_sequencer_pubkey.len().min(16)]);
    }

    // ── L2 Sequencer Allowlist (fail-closed if empty) ─────────────────────
    let l2_sequencer_allowlist: std::collections::HashSet<String> = {
        let raw = std::env::var("L2_SEQUENCER_ALLOWLIST").unwrap_or_default();
        let mut set: std::collections::HashSet<String> = raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
            .collect();
        if l2_sequencer_pubkey.len() == 64 && l2_sequencer_pubkey.chars().all(|c| c.is_ascii_hexdigit()) {
            set.insert(l2_sequencer_pubkey.clone());
        }
        info!("🔐 L2 sequencer allowlist: {} key(s)", set.len());
        set
    };

    // ── Universal Rollup Hub: per-rollup sequencer pubkey registry ───────────
    // Each rollup registers its sequencer pubkey via a separate env var.
    // If the env var is not set, that rollup will return 503 on submit/consume.
    let authorized_sequencers: Arc<dashmap::DashMap<String, String>> =
        Arc::new(dashmap::DashMap::new());
    for (rollup_id, env_var) in &[("L2", "L2_SEQUENCER_PUBKEY"), ("L3", "L3_SEQUENCER_PUBKEY"), ("L5", "L5_SEQUENCER_PUBKEY")] {
        match std::env::var(env_var) {
            Ok(pk) if pk.len() == 64 => {
                info!("🔑 {} sequencer registered: {}...", rollup_id, &pk[..16]);
                authorized_sequencers.insert(rollup_id.to_string(), pk);
            }
            Ok(pk) => warn!("⚠️  {} has invalid length {} (expected 64 hex chars) — {} disabled", env_var, pk.len(), rollup_id),
            Err(_) => warn!("⚠️  {} not set — {} sequencer disabled", env_var, rollup_id),
        }
    }

    // ── Deposit Gateway: custody wallet + reload pending requests ──
    let custody_wallet_address = std::env::var("CUSTODY_WALLET_ADDRESS")
        .unwrap_or_else(|_| {
            warn!("⚠️  CUSTODY_WALLET_ADDRESS not set — deposit gateway disabled");
            String::new()
        });
    if !custody_wallet_address.is_empty() {
        info!("🏦 Custody wallet: {}", custody_wallet_address);
    }
    let deposit_requests: Arc<dashmap::DashMap<String, storage::DepositRecord>> =
        Arc::new(dashmap::DashMap::new());
    if let Ok(records) = blockchain.load_all_deposit_requests() {
        let count = records.len();
        for record in records {
            deposit_requests.insert(record.external_tx_hash.clone(), record);
        }
        info!("📥 Loaded {} deposit request(s) from ReDB", count);
    }

    // ── Withdrawal requests: recover from ReDB ────────────────────────────
    let withdrawal_requests: Arc<dashmap::DashMap<String, storage::WithdrawalRecord>> =
        Arc::new(dashmap::DashMap::new());
    if let Ok(records) = blockchain.load_all_withdrawals() {
        let count = records.len();
        for record in records {
            withdrawal_requests.insert(record.withdrawal_id.clone(), record);
        }
        info!("💸 Loaded {} withdrawal record(s) from ReDB", count);
    }
    // Restore seq counter from ReDB so the bridge watcher's /since/:seq endpoint
    // returns the correct window immediately after a restart.
    let withdrawal_seq_counter = Arc::new(std::sync::atomic::AtomicU64::new(
        blockchain.load_withdrawal_seq_counter(),
    ));

    // ── Dealer address: derive from DEALER_PRIVATE_KEY ───────────────────
    let dealer_address: String = match std::env::var("DEALER_PRIVATE_KEY") {
        Ok(hex_key) if hex_key.len() == 64 => {
            match hex::decode(&hex_key) {
                Ok(bytes) => match bytes.as_slice().try_into() as Result<[u8; 32], _> {
                    Ok(arr) => {
                        use ed25519_dalek::SigningKey;
                        let sk = SigningKey::from_bytes(&arr);
                        let addr = bs58::encode(sk.verifying_key().to_bytes()).into_string();
                        info!("💼 Dealer address: {}", addr);
                        addr
                    }
                    Err(_) => { warn!("⚠️  DEALER_PRIVATE_KEY wrong length"); String::new() }
                },
                Err(_) => { warn!("⚠️  DEALER_PRIVATE_KEY invalid hex"); String::new() }
            }
        }
        _ => { info!("ℹ️  DEALER_PRIVATE_KEY not set — dealer swap/withdrawal disabled"); String::new() }
    };

    // 3a. Startup Recovery — resume from persisted chain tip (or latest non-empty block)
    let (recovered_slot, recovered_hash) = match blockchain.recover_chain_tip() {
        Ok(Some((slot, hash))) => {
            info!("🔄 Resumed from slot {}, block hash: {}…", slot, &hash[..hash.len().min(16)]);
            (slot + 1, hash) // start at next slot
        }
        _ => {
            info!("🆕 Fresh genesis — no previous blocks found");
            (0u64, String::new())
        }
    };

    // Jump the shared slot counter to the recovered position.
    // Both the PoH clock and BlockProducer read this same Arc, so one store is enough.
    if recovered_slot > 0 {
        current_slot.store(recovered_slot, Ordering::Relaxed);
        info!("🕐 Slot counter → slot {}", recovered_slot);
    }

    // 4. Consensus Infrastructure
    let validator_id = config.identity.clone();
    let leader_schedule = Arc::new(RwLock::new(LeaderSchedule::new()));
    {
        let mut schedule = leader_schedule.write();
        // 10,000 BB in lamports — genesis validator's starting stake weight.
        schedule.set_stake(&validator_id, 1_000_000_000u64);
        let epoch = recovered_slot / POH_SLOTS_PER_EPOCH;
        schedule.generate_schedule(epoch, POH_SLOTS_PER_EPOCH);
    }

    let (pipeline, commit_rx) = TransactionPipeline::new();
    pipeline.start(current_slot.clone());
    info!("🔄 Pipeline started");

    let parallel_scheduler = Arc::new(
        ParallelScheduler::new()
            .with_svm(blockchain.svm_accounts.clone())
    );
    let gulf_stream = GulfStreamService::new(leader_schedule.clone(), current_slot.clone());
    gulf_stream.start();
    info!("🌊 Gulf Stream started");

    let block_producer = Arc::new(BlockProducer::new(
        blockchain.clone(),
        poh_service.clone(),
        leader_schedule.clone(),
        current_slot.clone(),
        validator_id.clone(),
    ));

    // 4b. Restore block hash chain from persisted state (Phase 7.2)
    if recovered_slot > 0 {
        let prev_slot = recovered_slot - 1;
        if !recovered_hash.is_empty() {
            block_producer.restore_chain_state(prev_slot, recovered_hash);
        } else if let Ok(Some(last_block)) = blockchain.load_block(prev_slot) {
            block_producer.restore_chain_state(prev_slot, last_block.hash.clone());
        } else {
            warn!("⚠️  Could not load block {} for chain restoration — starting fresh hash chain", prev_slot);
        }
    }

    let finality_tracker = Arc::new(FinalityTracker::new(current_slot.clone()));

    // Tower BFT — single-validator mode with genesis stake (1,000,000,000 lamports = 10,000 BB)
    let tower_bft = TowerBFT::new(validator_id.clone(), current_slot.clone());
    tower_bft.register_validator(&validator_id, 1_000_000_000u64);
    info!("🗼 Tower BFT initialized (single-validator mode, id={})", &validator_id);

    // 4a.1 Pipeline commit drain — record finality for committed pipeline txs
    {
        let fin = finality_tracker.clone();
        let mut rx = commit_rx;
        tokio::spawn(async move {
            while let Some(packet) = rx.recv().await {
                if packet.success {
                    fin.record_inclusion(&packet.tx_id, packet.slot);
                }
            }
        });
    }

    // ── Permissioned Turbine registry (Phase 7A) ──────────────────────────
    let approved_validators = Arc::new(
        runtime::validator_registry::ValidatorRegistry::load(
            None,
            std::env::var("APPROVED_VALIDATORS").ok().as_deref(),
        )
        .unwrap_or_else(|e| {
            error!("❌ ValidatorRegistry load error: {} — continuing with empty registry", e);
            runtime::validator_registry::ValidatorRegistry::empty()
        }),
    );

    // ── Validator identity keypair (Phase 7C) ─────────────────────────────
    // Used to sign outgoing Turbine shreds. Absent = ephemeral key (dev only).
    let turbine_signing_key: Arc<ed25519_dalek::SigningKey> = Arc::new(
        match std::env::var("VALIDATOR_KEYPAIR_PATH") {
            Ok(path) => {
                let raw = std::fs::read_to_string(&path)
                    .unwrap_or_else(|e| { panic!("VALIDATOR_KEYPAIR_PATH '{}' unreadable: {}", path, e); });
                let trimmed = raw.trim();
                let seed_bytes: Vec<u8> = if trimmed.len() == 64 {
                    hex::decode(trimmed).unwrap_or_else(|e| panic!("VALIDATOR_KEYPAIR_PATH hex decode: {}", e))
                } else {
                    // treat as raw 32-byte binary
                    trimmed.as_bytes().to_vec()
                };
                if seed_bytes.len() != 32 {
                    panic!("VALIDATOR_KEYPAIR_PATH: expected 32-byte seed (64 hex chars), got {} bytes", seed_bytes.len());
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&seed_bytes);
                let sk = ed25519_dalek::SigningKey::from_bytes(&arr);
                info!("🔑 Turbine identity: pubkey={}", hex::encode(sk.verifying_key().to_bytes()));
                sk
            }
            Err(_) => {
                use ed25519_dalek::SigningKey;
                let sk = SigningKey::generate(&mut rand::rngs::OsRng);
                warn!(
                    "⚠️  VALIDATOR_KEYPAIR_PATH not set — using ephemeral turbine identity: {}. \
                     Add this pubkey to other nodes' registries for shred verification.",
                    hex::encode(sk.verifying_key().to_bytes())
                );
                sk
            }
        }
    );

    // 4b. Block Production Loop + Relay (WRITER MODE ONLY)
    // In Reader mode, block production is disabled — blocks come from the Writer via gRPC.
    let relay_sender: Option<tokio::sync::broadcast::Sender<FinalizedBlock>> = if config.mode == NodeMode::Writer {
        // Create relay service for streaming blocks to reader nodes
        let (relay_service, block_sender) = relay::create_relay(
            block_producer.clone(),
            blockchain.clone(),
            validator_id.clone(),
            block_tx.clone(),
        );

        // Spawn gRPC relay server (loopback 127.0.0.1 by default; override via L1_GRPC_BIND_HOST / L1_BIND_HOST)
        let grpc_port = config.grpc_port;
        let grpc_bind_host = resolve_grpc_bind_host();
        tokio::spawn(async move {
            let addr: std::net::SocketAddr = match format!("{}:{}", grpc_bind_host, grpc_port).parse() {
                Ok(a) => a,
                Err(e) => { error!("Invalid gRPC relay address: {}", e); return; }
            };
            info!("📡 Writer relay gRPC server starting on {}", addr);
            if let Err(e) = tonic::transport::Server::builder()
                .add_service(relay_service.into_server())
                .serve(addr)
                .await
            {
                error!("❌ gRPC relay server error: {}", e);
            }
        });

        // Spawn Settlement gRPC server (L2↔L1 bridge RPCs; loopback 127.0.0.1 by default)
        {
            let settlement_port: u16 = std::env::var("SETTLEMENT_GRPC_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(config.grpc_port + 1); // default: 50052 (relay + 1)
            let settlement_bind_host = resolve_grpc_bind_host();
            let settlement_svc = settlement::BlackBookSettlementService::new(
                blockchain.clone(),
                current_slot.clone(),
                l2_sequencer_allowlist.clone(),
                balance_event_tx.clone(),
            );
            tokio::spawn(async move {
                let addr: std::net::SocketAddr = match format!("{}:{}", settlement_bind_host, settlement_port).parse() {
                    Ok(a) => a,
                    Err(e) => { error!("Invalid settlement gRPC address: {}", e); return; }
                };
                info!("🔗 Settlement gRPC server starting on {}", addr);
                if let Err(e) = tonic::transport::Server::builder()
                    .add_service(settlement_svc.into_server())
                    .serve(addr)
                    .await
                {
                    error!("❌ Settlement gRPC server error: {}", e);
                }
            });
        }

        // Spawn Dual-Rail Treasury Gateway gRPC server (`bb-treasury-gateway`; loopback 127.0.0.1:50053 by default)
        {
            let treasury_port: u16 = std::env::var("TREASURY_GRPC_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(config.grpc_port + 2); // default: 50053 (relay + 2)
            let treasury_bind_host = resolve_grpc_bind_host();
            let treasury_api_key = std::env::var("BB_L1_API_KEY").unwrap_or_default();
            if treasury_api_key.trim().is_empty() {
                warn!("⚠️  BB_L1_API_KEY not set — TreasuryGatewayService will fail closed until configured");
            }
            let treasury_svc = treasury_gateway::BlackBookTreasuryGatewayService::new(
                blockchain.clone(),
                current_slot.clone(),
                block_producer.clone(),
                balance_event_tx.clone(),
                burn_event_tx.clone(),
                treasury_api_key,
            );
            tokio::spawn(async move {
                let addr: std::net::SocketAddr = match format!("{}:{}", treasury_bind_host, treasury_port).parse() {
                    Ok(a) => a,
                    Err(e) => { error!("Invalid treasury gRPC address: {}", e); return; }
                };
                info!("🏛️  TreasuryGatewayService gRPC server starting on {}", addr);
                if let Err(e) = tonic::transport::Server::builder()
                    .add_service(treasury_svc.into_server())
                    .serve(addr)
                    .await
                {
                    error!("❌ TreasuryGatewayService gRPC server error: {}", e);
                }
            });
        }

        let validator_id_for_loop = validator_id.clone();
        let relay_tx = block_sender.clone();

        // ── Turbine Tick Streaming service (Writer mode only) ──────────────────
        if let Some(tick_rx) = tick_rx_for_service {
            let svc = runtime::turbine::TurbineTickService::new(
                tick_rx,
                approved_validators.clone(),
                turbine_signing_key.clone(),
            );
            tokio::spawn(svc.run());
            info!("📡 Turbine tick service started on UDP port {} ({} approved targets)",
                runtime::turbine::TURBINE_TICK_PORT, approved_validators.len());
        }
        {
            let bp = block_producer.clone();
            let ft = finality_tracker.clone();
            let tower = tower_bft.clone();
            let ls = leader_schedule.clone();
            let vid = validator_id_for_loop;
            let balance_event_tx_loop = balance_event_tx.clone();
            let balance_event_blockchain = blockchain.clone();
            tokio::spawn(async move {
                info!("🏭 Block production loop started (400ms slots)");
                let mut interval = tokio::time::interval(tokio::time::Duration::from_millis(POH_SLOT_DURATION_MS));
                let mut last_epoch: u64 = 0;
                loop {
                    interval.tick().await;
                    match bp.produce_block() {
                        Ok(block) => {
                            // Wire finality tracker — advance confirmations for all tracked txs
                            ft.update_confirmations(block.slot);

                            // Tower BFT self-vote — even single-validator builds the vote tower
                            match tower.vote(&vid, block.slot, &block.hash) {
                                Ok(supermajority) => {
                                    if supermajority {
                                        tracing::debug!("🗼 Slot {} confirmed (supermajority)", block.slot);
                                    }
                                }
                                Err(e) => tracing::debug!("🗼 Vote skip slot {}: {}", block.slot, e),
                            }

                            // Epoch rotation
                            let epoch = block.slot / POH_SLOTS_PER_EPOCH;
                            if epoch > last_epoch {
                                last_epoch = epoch;
                                let mut sched = ls.write();
                                sched.generate_schedule(epoch, POH_SLOTS_PER_EPOCH);
                                info!("📅 Epoch {}: leader schedule rotated for {} slots",
                                    epoch, POH_SLOTS_PER_EPOCH);
                            }

                            if block.tx_count > 0 {
                                info!("📦 Block {} produced: {} txs, hash: {}",
                                    block.slot, block.tx_count, &block.hash[..16]);
                            }

                            // Turbine shredding — break block into propagatable shreds
                            let shredder = TurbineShredder::new(block.slot, vid.clone());
                            let shreds = shredder.shred_block(&block);
                            let data_shreds = shreds.iter().filter(|s| !s.is_coding).count();
                            let fec_shreds = shreds.len() - data_shreds;
                            if block.tx_count > 0 {
                                info!("🌊 Turbine: Block {} → {} data + {} FEC shreds",
                                    block.slot, data_shreds, fec_shreds);
                            }

                            // Turbine propagation tree (single-node for now)
                            let validators = vec![vid.clone()];
                            let _tree = TurbinePropagator::calculate_tree(&validators, &vid);

                            // Emit per-block BB balance updates for L2's SubscribeBalances.
                            // One event per unique address touched; idempotency key: (address, slot).
                            // We iterate before relay_tx.send because send consumes `block`.
                            if block.tx_count > 0 {
                                use crate::protocol::blockchain::TxData;
                                use std::collections::HashSet;
                                let mut touched: HashSet<String> = HashSet::new();
                                for otx in &block.transactions {
                                    match &otx.tx.data {
                                        TxData::TransferBb { to, .. } => {
                                            touched.insert(otx.tx.from.clone());
                                            touched.insert(to.clone());
                                        }
                                        TxData::DepositUsdt { .. }
                                        | TxData::EscrowDeposit { .. }
                                        | TxData::EscrowWithdraw { .. }
                                        | TxData::VaultBurn { .. } => {
                                            touched.insert(otx.tx.from.clone());
                                        }
                                        TxData::EscrowSweep { treasury_address, .. } => {
                                            touched.insert(treasury_address.clone());
                                        }
                                        TxData::EscrowStateRoot { .. } => {}
                                    }
                                }
                                let slot = block.slot;
                                let timestamp = block.timestamp;
                                let block_hash = block.hash.clone();
                                for addr in touched {
                                    let new_balance =
                                        balance_event_blockchain.get_balance_lamports(&addr);
                                    // delta_lamports = 0: L2 computes from cached vs new value.
                                    let _ = balance_event_tx_loop.send(
                                        crate::settlement::BalanceUpdateEvent {
                                            address: addr,
                                            new_balance_lamports: new_balance,
                                            delta_lamports: 0,
                                            slot,
                                            timestamp,
                                            block_hash: block_hash.clone(),
                                        },
                                    );
                                }
                            }

                            // Stream block to connected reader nodes via relay
                            let _ = relay_tx.send(block);
                        }
                        Err(e) => {
                            // "Not leader" and "Already produced" are normal — don't log as errors
                            let msg = e.to_string();
                            if !msg.contains("not leader") && !msg.contains("already produced") {
                                warn!("⚠️  Block production: {}", msg);
                            }
                        }
                    }
                }
            });
        }

        Some(block_sender)
    } else {
        info!("📖 Reader mode — block production disabled");
        None
    };

    // Suppress unused variable warning when in reader mode
    let _ = &relay_sender;

    // 5. Security
    let throttler = Arc::new(NetworkThrottler::new());
    let circuit_breaker = Arc::new(CircuitBreaker::new());
    circuit_breaker.add_exemption("genesis");
    circuit_breaker.add_exemption("system");
    let fee_market = Arc::new(LocalizedFeeMarket::new());
    let account_metadata: Arc<dashmap::DashMap<String, AccountMetadata>> = Arc::new(dashmap::DashMap::new());
    info!("🛡️  Security initialized");

    // 6. Transaction History Flush Loop (WRITER MODE ONLY — async Sealevel execution retired;
    //    all token movements execute synchronously inside ACID ReDB write transactions)
    if config.mode == NodeMode::Writer {
        let flush_bc = blockchain.clone();
        tokio::spawn(async move {
            info!("💾 Synchronous ACID tx-log flush loop started (100ms interval)");
            let mut interval = tokio::time::interval(tokio::time::Duration::from_millis(POH_SLOT_DURATION_MS / 4));
            loop {
                interval.tick().await;
                match flush_bc.flush_tx_log_buffer() {
                    Ok(n) if n > 0 => tracing::debug!("💾 Flushed {} tx log entries to ReDB", n),
                    Err(e) => warn!("⚠️  tx log flush failed: {}", e),
                    _ => {}
                }
            }
        });
    }

    // 6b. Reader Node Sync (READER MODE ONLY)
    if config.mode == NodeMode::Reader {
        let reader_node = Arc::new(reader::ReaderNode::new(
            config.writer_addr.clone(),
            blockchain.clone(),
            current_slot.clone(),
            validator_id.clone(),
            block_tx.clone(),
        ));
        tokio::spawn(async move {
            reader_node.run().await;
        });
        info!("📖 Reader sync task started → {}", config.writer_addr);

        // ── Turbine Tick Receiver — verify PoH chain in real-time from Writer ───
        let genesis_hash = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(b"LAYER1_POH_GENESIS_2024_CONTINUOUS_PROOF_OF_HISTORY");
            format!("{:x}", h.finalize())
        };
        let tick_listen: std::net::SocketAddr =
            format!("{}:{}", resolve_http_bind_host(), runtime::turbine::TURBINE_TICK_PORT)
                .parse()
                .expect("valid turbine listen addr");
        let tick_recv = runtime::turbine::TurbineTickReceiver::new(
            tick_listen,
            genesis_hash,
            POH_HASHES_PER_TICK,
            approved_validators.clone(),
        );
        tokio::spawn(tick_recv.run());
        info!("👂 Turbine tick receiver started — {} approved source(s)",
            approved_validators.len());
    }

    // ── Custody Watcher — Solana RPC balance poller + auto-approver ───────────
    let custody_watcher: Option<Arc<watcher::CustodyWatcher>> = if !custody_wallet_address.is_empty() {
        let rpc_url = std::env::var("SOLANA_RPC_URL")
            .unwrap_or_else(|_| "https://api.mainnet-beta.solana.com".to_string());
        let poll_secs = std::env::var("WATCHER_POLL_SECS")
            .ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(30);
        let usdc_mint_addr = std::env::var("USDC_MINT")
            .unwrap_or_else(|_| watcher::USDC_MINT.to_string());
        let usdt_mint_addr = std::env::var("USDT_MINT")
            .unwrap_or_else(|_| watcher::USDT_MINT.to_string());
        info!("👀 Custody watcher: rpc={} poll={}s", rpc_url, poll_secs);
        Some(Arc::new(watcher::CustodyWatcher::new(
            rpc_url,
            custody_wallet_address.clone(),
            usdc_mint_addr,
            usdt_mint_addr,
            poll_secs,
            blockchain.clone(),
            Arc::clone(&deposit_requests),
            Arc::clone(&block_producer),
        )))
    } else {
        None
    };

    // ── BSC watcher — construct before state so it can be stored in AppState ──
    let bsc_watcher_arc: Option<Arc<watcher::BscWatcher>> = {
        let bsc_custody = std::env::var("BSC_CUSTODY_WALLET").unwrap_or_default();
        if !bsc_custody.is_empty() {
            let bsc_rpc = std::env::var("BSC_RPC_URL")
                .unwrap_or_else(|_| "https://bsc-dataseed.binance.org/".to_string());
            let bsc_poll_secs = std::env::var("BSC_WATCHER_POLL_SECS")
                .ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(30);
            let bsc_usdc = std::env::var("BSC_USDC_CONTRACT")
                .unwrap_or_else(|_| watcher::BSC_USDC_CONTRACT.to_string());
            let bsc_usdt = std::env::var("BSC_USDT_CONTRACT")
                .unwrap_or_else(|_| watcher::BSC_USDT_CONTRACT.to_string());
            info!("⛓️  BSC watcher: rpc={} wallet={} poll={}s", bsc_rpc, bsc_custody, bsc_poll_secs);
            Some(Arc::new(watcher::BscWatcher::new(
                bsc_rpc,
                bsc_custody,
                bsc_usdc,
                bsc_usdt,
                bsc_poll_secs,
                blockchain.clone(),
                Arc::clone(&deposit_requests),
                Arc::clone(&block_producer),
            )))
        } else {
            None
        }
    };

    // 7. Build State
    let state = AppState {
        blockchain: blockchain.clone(),
        poh: poh_service.clone(),
        current_slot: current_slot.clone(),
        leader_schedule: leader_schedule.clone(),
        pipeline,
        parallel_scheduler,
        gulf_stream: gulf_stream.clone(),
        block_producer,
        finality_tracker,
        tower_bft,
        node_mode: config.mode,
        validator_id: validator_id.clone(),
        throttler,
        ws_subscriptions: Arc::new(WsSubscriptions::new()),
        block_tx: block_tx.clone(),
        balance_event_tx: balance_event_tx.clone(),
        circuit_breaker,
        fee_market,
        account_metadata,
        used_nonces: {
            let map = dashmap::DashMap::new();
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let cutoff = now_ts.saturating_sub(120);
            for (k, ts) in blockchain.load_active_nonces(cutoff) {
                map.insert(k, ts);
            }
            let _ = blockchain.prune_expired_nonces(cutoff);
            Arc::new(map)
        },
        faucet_claims: Arc::new(dashmap::DashMap::new()),

        l2_sequencer_pubkey,
        l2_sequencer_allowlist,
        authorized_sequencers,
        custody_wallet_address,
        deposit_requests,
        custody_watcher: custody_watcher.clone(),
        bsc_watcher: bsc_watcher_arc.clone(),
        bridge_authority_pubkey: std::env::var("BRIDGE_AUTHORITY_PUBKEY").unwrap_or_default(),
        dealer_address,
        withdrawal_requests,
        withdrawal_seq_counter,
        withdrawal_window_start: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        withdrawal_window_total: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        withdrawal_daily_cap_micro: {
            let default_cap = 10_000u64 * 1_000_000u64; // 10,000 wUSDT
            std::env::var("WITHDRAWAL_DAILY_CAP_WUSDT")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .map(|wusdt| wusdt * 1_000_000u64)
                .unwrap_or(default_cap)
        },
        // Layer 5: rollup liquidity bridge (pre-loaded from ReDB at startup)
        rollup_lock_records: Arc::new(dashmap::DashMap::new()),
        backup_last_at: Arc::new(AtomicU64::new(0)),
        backup_last_size: Arc::new(AtomicU64::new(0)),
        approved_validators: approved_validators.clone(),
        writer_http_url: if config.mode == NodeMode::Reader {
            // Derive the Writer's HTTP URL from its gRPC address.
            // gRPC default port 50051 → HTTP port 8080.
            // Override via WRITER_HTTP_URL env var if ports differ.
            let url = std::env::var("WRITER_HTTP_URL")
                .unwrap_or_else(|_| {
                    let addr = config.writer_addr
                        .replace("http://", "")
                        .replace(":50051", ":8080");
                    format!("http://{addr}")
                });
            info!("📡 Reader mode: proxying writes to {}", url);
            Some(url)
        } else {
            None
        },
        treasury_signers,
        burn_event_tx,
    };

    // Start custody watcher background task (if custody wallet is configured)
    if let Some(w) = custody_watcher {
        w.start();
    }

    // Start BSC watcher background task (if BSC custody wallet is configured)
    if let Some(w) = bsc_watcher_arc {
        w.start();
    }

    // Start background database backup task (every 6 hours)
    {
        let db_path = std::env::var("REDB_PATH").unwrap_or_else(|_| "blockchain_data/blockchain.redb".to_string());
        let dest_path = format!("{}.bak", db_path);
        let app_state = state.clone();
        spawn_supervised("l1_hot_backup", move || {
            let st = app_state.clone();
            let dst = dest_path.clone();
            async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(6 * 60 * 60)); // 6 hours
                interval.tick().await; // skip immediate tick
                loop {
                    interval.tick().await;
                    tracing::info!("Running scheduled ReDB background hot snapshot (spawn_blocking)...");
                    let bc = st.blockchain.clone();
                    let dest_for_task = dst.clone();
                    let backup_res = tokio::task::spawn_blocking(move || bc.backup_database(&dest_for_task))
                        .await
                        .map_err(|e| format!("Backup task join error: {e}"))
                        .and_then(|r| r);
                    match backup_res {
                        Ok(size) => {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            st.backup_last_at.store(now, Ordering::Relaxed);
                            st.backup_last_size.store(size as u64, Ordering::Relaxed);
                            tracing::info!("Background backup completed successfully ({} bytes) to {}", size, dst);
                        }
                        Err(e) => {
                            tracing::error!("Background ReDB backup failed: {}", e);
                        }
                    }
                }
            }
        });
    }

    // Start oracle finalize task (polls every 30s for dispute window expiry)
    contracts::oracle::finalize::spawn_finalize_task(state.clone());

    // Extract Arcs for RPC before state is moved into build_router
    let rpc_svm_accounts = Arc::clone(&state.blockchain.svm_accounts);
    let rpc_current_slot = Arc::clone(&state.current_slot);
    let rpc_block_producer = Arc::clone(&state.block_producer);

    // Bootstrap the wUSDT SPL Token Mint account (idempotent 0-supply account creation;
    // NEVER mints or burns user/pool balances on startup — strict No-Seed invariant).
    {
        use svm::SplTokenEngine;
        use crate::svm::pda::swap_pool_pda;
        use crate::svm::usdc_mint_bytes;

        let pol_authority = swap_pool_pda();
        match SplTokenEngine::bootstrap_usdc_mint(&rpc_svm_accounts, &pol_authority) {
            Ok(mint_addr) => info!("💵 wUSDT Mint initialized: {} (authority: swap_pool_pda {})", mint_addr, crate::svm::swap_pool_address()),
            Err(e) => error!("❌ wUSDT mint bootstrap failed: {:?}", e),
        }

        // Ensure wUSDT mint authority is locked to swap_pool_pda (idempotent)
        match SplTokenEngine::set_mint_authority(
            &rpc_svm_accounts,
            &usdc_mint_bytes(),
            &pol_authority,
        ) {
            Ok(true)  => info!("🔐 wUSDT mint authority → swap_pool PDA ({})", crate::svm::swap_pool_address()),
            Ok(false) => info!("🔐 wUSDT mint authority already set to swap_pool PDA — no-op"),
            Err(e)    => warn!("⚠️  wUSDT mint authority check failed: {:?}", e),
        }
        let _ = rpc_svm_accounts.flush_block();
    }

    // ═══════════════════════════════════════════════════════════════
    // 9b. SVM is the single source of truth — no legacy sync needed.
    // ═══════════════════════════════════════════════════════════════
    // All balances are stored in svm_accounts (u64 lamports).
    // The f64 DashMap cache is a read-behind mirror for backward compat.
    // On fresh start, ReDB→SVM seeding happens in ConcurrentBlockchain::new().

    // ── GENESIS SEEDS (idempotent — only mints when balance is 0) ────────────
    // Format: GENESIS_SEEDS="address1:lamports1,address2:lamports2,..."
    // Example: GENESIS_SEEDS="EJYsHB...mo:10000000000,HouseTreasury...:5000000000"
    // Runs once per seed per boot; skipped if the address already has a balance.
    if let Ok(seeds_raw) = std::env::var("GENESIS_SEEDS") {
        for entry in seeds_raw.split(',') {
            let parts: Vec<&str> = entry.trim().splitn(2, ':').collect();
            if parts.len() != 2 { continue; }
            let addr = parts[0].trim();
            let lamports: u64 = match parts[1].trim().parse() {
                Ok(v) => v,
                Err(_) => { warn!("GENESIS_SEEDS: invalid lamports for '{}' — skipped", addr); continue; }
            };
            if !is_valid_bb_address(addr) {
                warn!("GENESIS_SEEDS: invalid address '{}' — skipped", addr);
                continue;
            }
            let existing = state.blockchain.get_balance_lamports(addr);
            if existing > 0 {
                info!("🌱 GENESIS SEED: {} already has {} lamports — skip", addr, existing);
            } else {
                match state.blockchain.credit_svm_lamports(addr, lamports) {
                    Ok(_) => info!("🌱 GENESIS SEED: minted {} lamports ({:.5} BB) → {}",
                        lamports, lamports as f64 / svm::LAMPORTS_PER_BB as f64, addr),
                    Err(e) => warn!("🌱 GENESIS SEED: mint failed for {}: {}", addr, e),
                }
            }
        }
        let _ = state.blockchain.svm_accounts.flush_block();
    }

    // 9. Start WS Broadcaster
    spawn_account_notification_broadcaster(state.clone());

    // 10. Single HTTP Server (127.0.0.1:8080 by default — proxied locally by cloudflared;
    //     sequencer/admin routes are loopback-only + 404 on any proxy header).
    let app = build_router(state.clone());
    let http_bind_host = resolve_http_bind_host();
    let grpc_banner_host = resolve_grpc_bind_host();
    let addr: SocketAddr = format!("{}:{}", http_bind_host, config.http_port).parse()
        .expect("Failed to parse HTTP listen address — check L1_BIND_HOST / http_port config");

    info!("");
    info!("rocket Listening on http://{} (loopback-locked; internal routes guarded by ConnectInfo + proxy-header 404)", addr);
    info!("");
    info!("📡 CORE ENDPOINTS:");
    info!("   GET  /health                    Health check");
    info!("   GET  /balance/{{address}}         Balance lookup");
    info!("   GET  /ledger                    Transaction history");
    info!("");
    info!("⚡ SYNCHRONOUS ACID EXECUTION ENGINE (all transfers):");
    info!("   POST /transfer/simple           Ed25519 signed → ACID ReDB + PoH receipt");
    info!("   POST /sealevel/submit           410 Gone (retired async queue)");
    info!("   POST /faucet                    Faucet (Ed25519 verified, rate-limited)");
    info!("");
    info!("🏦 ATOMIC ROLLUP VAULT (L2 / L3 / L5):");
    info!("   POST /rollup/:id/lock_bb        Lock 1:1 $BB into rollup vault");
    info!("   POST /rollup/:id/exit           Withdraw proven delta from rollup vault");
    info!("   [loopback-only] POST /rollup/:id/locks/:lock_id/consume, /submit_root, /settle_payouts");
    info!("");
    info!("💧 PROTOCOL-OWNED LIQUIDITY (POL SWAP):");
    info!("   POST /swap/bb-to-usdc           Atomic BB → wUSDT via swap_pool_pda");
    info!("   POST /swap/usdc-to-bb           Atomic wUSDT → BB via swap_pool_pda");
    info!("   GET  /swap/pool/balances        POL pool reserves & fee config");
    info!("");
    info!("🌐 gRPC: {}:{} (relay) / {}:{} (settlement)", grpc_banner_host, config.grpc_port, grpc_banner_host, config.grpc_port + 1);
    info!("");

    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => {
            info!("🌐 HTTP listener bound on {}", addr);
            l
        }
        Err(e) => {
            error!("❌ Failed to bind HTTP listener on {}: {}", addr, e);
            error!("   Check that port {} is not already in use.", addr);
            std::process::exit(1);
        }
    };

    // 11. Solana JSON-RPC server on port 8899 (Phase 2A+2B)
    {
        use std::sync::Mutex;
        use svm::BlackBookSVM;
        use solana_rpc::{BlackBookRpcImpl, start_rpc_server};
        use solana_sdk::hash::Hash;
        use sha2::{Sha256, Digest as _};

        // Compute the same genesis hash used by BlockProducer
        let genesis_bytes: [u8; 32] = Sha256::digest(b"BLACKBOOK_L1_GENESIS_2025").into();
        let rpc_genesis_hash = Hash::new_from_array(genesis_bytes);
        let rpc_svm = Arc::new(Mutex::new(
            BlackBookSVM::new(Arc::clone(&rpc_svm_accounts), rpc_genesis_hash)
        ));

        // Slot ticker: sync shared slot counter from PoH clock + advance SVM blockhash
        // every 400ms. The PoH clock is the single authority for slot progression.
        // This keeps OneKey / Phantom from treating the node as stale.
        let ticker_slot = rpc_current_slot.clone();
        let ticker_svm = Arc::clone(&rpc_svm);
        let ticker_poh = poh_service.clone();
        spawn_supervised("l1_slot_ticker", move || {
            let t_slot = ticker_slot.clone();
            let t_svm = Arc::clone(&ticker_svm);
            let t_poh = ticker_poh.clone();
            async move {
                let mut interval = tokio::time::interval(tokio::time::Duration::from_millis(POH_SLOT_DURATION_MS));
                loop {
                    interval.tick().await;
                    let poh_slot = { t_poh.read().current_slot.load(Ordering::Relaxed) };
                    t_slot.store(poh_slot, Ordering::Relaxed);
                    if let Ok(mut svm) = t_svm.lock() {
                        let slot_hash_bytes: [u8; 32] = Sha256::digest(
                            format!("BB_SLOT_{}", poh_slot).as_bytes()
                        ).into();
                        svm.advance_slot(poh_slot, Hash::new_from_array(slot_hash_bytes));
                    }
                }
            }
        });
        info!("🕐 Slot ticker started (400ms intervals → advancing slot + blockhash)");

        let rpc_impl = {
            let mut rpc = BlackBookRpcImpl::new(rpc_svm_accounts.clone(), rpc_svm, rpc_current_slot);
            rpc.block_producer = Some(rpc_block_producer.clone());
            rpc
        };
        let rpc_bind_host = resolve_rpc_bind_host();
        let rpc_addr = format!("{}:{}", rpc_bind_host, config.rpc_port);
        match start_rpc_server(rpc_impl, &rpc_addr).await {
            Ok(handle) => {
                info!("🔌 Solana JSON-RPC bound on {}", rpc_addr);
                tokio::spawn(async move { handle.stopped().await });
            }
            Err(e) => {
                error!("⚠️  Solana RPC failed to start: {}", e);
            }
        }
    }

    // 12. UDP :8003 TPU Service intentionally disabled at startup (single canonical
    //     synchronous ACID ReDB HTTP execution path).
    info!("🔒 UDP :8003 TPU listener disabled (synchronous ACID HTTP execution only)");

    // 13. Background housekeeping — nonce GC (in-memory DashMap + ReDB USED_NONCES)
    {
        let nonces = state.used_nonces.clone();
        let blockchain_for_nonce_gc = state.blockchain.clone();
        spawn_supervised("l1_nonce_gc", move || {
            let n_map = nonces.clone();
            let bc = blockchain_for_nonce_gc.clone();
            async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
                loop {
                    interval.tick().await;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let before = n_map.len();
                    let cutoff = now.saturating_sub(300);
                    n_map.retain(|_, &mut ts| ts > cutoff);
                    let _ = bc.prune_expired_nonces(cutoff);
                    let pruned = before.saturating_sub(n_map.len());
                    if pruned > 0 {
                        tracing::info!(
                            "🧹 Housekeeping: pruned {} stale nonces (active={})",
                            pruned, n_map.len()
                        );
                    }
                }
            }
        });
    }

    // 14. Nightly 90-day data pruning — keeps the chain lean and transparent
    {
        const RETENTION_SECS: u64 = 90 * 24 * 3600; // 90 days
        let blockchain_for_prune = state.blockchain.clone();
        spawn_supervised("l1_data_pruner", move || {
            let bc = blockchain_for_prune.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(24 * 3600));
                loop {
                    interval.tick().await;
                    match bc.prune_old_data(RETENTION_SECS) {
                        Ok((blocks, txs)) => {
                            if blocks > 0 || txs > 0 {
                                tracing::info!(
                                    "🗑️  90-day prune: removed {} blocks, {} transactions from ReDB",
                                    blocks, txs
                                );
                            }
                        }
                        Err(e) => tracing::warn!("⚠️  90-day prune failed: {}", e),
                    }
                }
            }
        });
        info!("🗓️  90-day data retention pruner scheduled (runs nightly, supervised)");
    }

    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await
        .unwrap();

    // ═══════════════════════════════════════════════════════════════
    // GRACEFUL SHUTDOWN CLEANUP
    // ═══════════════════════════════════════════════════════════════
    warn!("🛑 Shutting down — flushing state…");

    // 0. Capture mempool and nominate next leader
    let slot = current_slot.load(std::sync::atomic::Ordering::SeqCst);
    let pending_txs = gulf_stream.get_all_pending();
    warn!("📦 Captured {} in-flight transactions from GulfStream", pending_txs.len());
    
    let next_leader = leader_schedule.read().nominate_next_writer(slot);
    warn!("👑 Nominated next leader for handoff: {}", next_leader);

    // 1. Flush buffered transaction history + dirty SVM accounts to ReDB (ACID commit)
    match state.blockchain.flush_tx_log_buffer() {
        Ok(n) if n > 0 => info!("✅ Flushed {} buffered transaction log(s) to ReDB", n),
        Err(e) => error!("❌ Transaction log flush failed: {}", e),
        _ => {}
    }
    match rpc_svm_accounts.flush_block() {
        Ok(n) => info!("✅ SVM accounts flushed to ReDB ({} accounts)", n),
        Err(e) => error!("❌ SVM flush failed: {:?}", e),
    }

    // 2. Produce final PoH block if in-flight receipts exist, and persist exact chain_tip
    let flushed_txs = rpc_block_producer.flush_final_block();
    info!("✅ Final block produced ({} txs flushed)", flushed_txs);
    if let Some(latest_blk) = rpc_block_producer.get_latest_block() {
        let _ = state.blockchain.save_chain_tip(latest_blk.slot, &latest_blk.hash, latest_blk.timestamp);
    }

    // 3. Flush again after final block (catches any new dirty accounts)
    match rpc_svm_accounts.flush_block() {
        Ok(n) if n > 0 => info!("✅ Post-block flush: {} additional accounts", n),
        _ => {}
    }

    info!("👋 BlackBook L1 shutdown complete");
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use axum::body::{to_bytes, Body};
    use axum::http::Request as HttpRequest;
    use tower::ServiceExt;

    #[tokio::test]
    async fn sealevel_submit_returns_410_gone_without_touching_queues() {
        // 1. Direct handler check
        let (status, Json(body)) = gulf_stream_submit_handler().await;
        assert_eq!(status, StatusCode::GONE);
        assert_eq!(
            body.get("error").and_then(|v| v.as_str()),
            Some("Deprecated: use synchronous signed ACID endpoints")
        );

        // 2. Full Axum HTTP route check (`POST /sealevel/submit`)
        let router = Router::new().route("/sealevel/submit", post(gulf_stream_submit_handler));
        let req = HttpRequest::builder()
            .method("POST")
            .uri("/sealevel/submit")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"from":"alice","to":"bob","amount":10.0}"#))
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::GONE);
        let bytes = to_bytes(resp.into_body(), 4096).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            json["error"],
            "Deprecated: use synchronous signed ACID endpoints"
        );
    }

    #[test]
    fn listener_bind_hosts_default_to_loopback_and_honor_env_overrides() {
        assert_eq!(resolve_bind_host_with(None, None), "127.0.0.1");
        assert_eq!(resolve_bind_host_with(Some(""), None), "127.0.0.1");
        assert_eq!(resolve_bind_host_with(None, Some("0.0.0.0")), "0.0.0.0");
        assert_eq!(
            resolve_bind_host_with(Some("10.0.0.5"), Some("0.0.0.0")),
            "10.0.0.5"
        );
        // Internal listener never inherits a public bind host unless explicitly configured
        assert_eq!(resolve_bind_host_with(Some("100.64.0.10"), None), "100.64.0.10");
    }

    #[tokio::test]
    async fn internal_peer_guard_requires_loopback_and_404s_proxy_headers() {
        use std::net::{IpAddr, Ipv4Addr};

        let guarded = Router::new()
            .route("/transfer/simple", post(|| async { StatusCode::OK }))
            .route("/rollup/:rollup_id/locks/:lock_id/consume", post(|| async { StatusCode::OK }))
            .route("/rollup/:rollup_id/submit_root", post(|| async { StatusCode::OK }))
            .route("/rollup/:rollup_id/settle_payouts", post(|| async { StatusCode::OK }))
            .route("/admin/backup", post(|| async { StatusCode::OK }))
            .route_layer(axum::middleware::from_fn(require_internal_peer));

        let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50123);
        let lan_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 50123);
        let pub_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 50123);

        for path in [
            "/transfer/simple",
            "/rollup/L2/locks/abc/consume",
            "/rollup/L2/submit_root",
            "/rollup/L2/settle_payouts",
            "/admin/backup",
        ] {
            // 1. Direct loopback (no proxy headers) -> passes middleware (200 OK)
            let mut ok_req = HttpRequest::builder().method("POST").uri(path).body(Body::empty()).unwrap();
            ok_req.extensions_mut().insert(axum::extract::ConnectInfo(loopback));
            assert_eq!(guarded.clone().oneshot(ok_req).await.unwrap().status(), StatusCode::OK);

            // 2. Non-loopback peer WITHOUT proxy headers -> 404 Not Found
            for remote in [lan_peer, pub_peer] {
                let mut req = HttpRequest::builder().method("POST").uri(path).body(Body::empty()).unwrap();
                req.extensions_mut().insert(axum::extract::ConnectInfo(remote));
                assert_eq!(guarded.clone().oneshot(req).await.unwrap().status(), StatusCode::NOT_FOUND);
            }

            // 3. Loopback peer carrying ANY proxy header -> 404 Not Found
            for (hdr, val) in [
                ("cf-connecting-ip", "203.0.113.10"),
                ("x-forwarded-for", "203.0.113.10"),
                ("x-real-ip", "203.0.113.10"),
                ("forwarded", "for=203.0.113.10"),
                ("true-client-ip", "203.0.113.10"),
            ] {
                let mut req = HttpRequest::builder().method("POST").uri(path).header(hdr, val).body(Body::empty()).unwrap();
                req.extensions_mut().insert(axum::extract::ConnectInfo(loopback));
                assert_eq!(
                    guarded.clone().oneshot(req).await.unwrap().status(),
                    StatusCode::NOT_FOUND,
                    "header {hdr} on {path} must return 404"
                );
            }
        }
    }

    #[tokio::test]
    async fn catch_panic_layer_returns_clean_503_and_supervisor_restarts_panicked_task() {
        async fn boom_handler() -> StatusCode {
            panic!("simulated handler panic")
        }
        let router = Router::new()
            .route("/boom", get(boom_handler))
            .layer(tower_http::catch_panic::CatchPanicLayer::custom(l1_panic_response));

        let resp = router
            .oneshot(HttpRequest::builder().uri("/boom").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers().get("retry-after").unwrap(), "1");

        let runs = Arc::new(AtomicU64::new(0));
        let runs_c = Arc::clone(&runs);
        spawn_supervised("test_supervisor", move || {
            let r = Arc::clone(&runs_c);
            async move {
                if r.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("first run panics");
                }
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(1250)).await;
        assert_eq!(runs.load(Ordering::SeqCst), 2, "supervisor must restart task after panic");
    }
}

