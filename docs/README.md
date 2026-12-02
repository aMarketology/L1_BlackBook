# BlackBook L1 — Developer Documentation

Forward-facing documentation for building **on** BlackBook Layer 1: a
permissioned, high-frequency settlement chain for rollup layers (L2, L3, L5).

> **Who this is for.** You are building a wallet, an SDK, a rollup sequencer, an
> oracle client, a bridge, or an explorer against the L1 HTTP/JSON-RPC/gRPC/UDP
> surface. These docs describe the *actual deployed protocol* — every signed
> message format, Merkle encoding, and endpoint here is verified against source.

---

## Reading order

| Doc | What it covers |
|-----|----------------|
| [1. Getting Started](getting-started.md) | Run a node locally, reach it from other devices, first faucet + transfer |
| [2. Authentication & Signing](authentication.md) | Ed25519 envelope, canonical message formats, replay protection |
| [3. Endpoint Reference](endpoints.md) | Every HTTP/JSON-RPC/gRPC/UDP endpoint with auth + signed message |
| [4. Rollup Hub Integration](rollup-hub.md) | lock_bb → submit_root → exit lifecycle for L2/L3/L5 sequencers |
| [5. Merkle Leaves & Proofs](merkle-proofs.md) | Borsh leaf encoding, sorted-pair hashing, exit proof format |
| [6. Token Economy & Math](token-economy.md) | $BB / wUSDT units, integer-math rules, swap rate |
| [7. Liquidity Pools & L2 Events](liquidity-pools.md) | Swap pool, lock_bb → bet → resolve lifecycle, payout flow |
| [8. Pitfalls & Gotchas](pitfalls.md) | Known traps, footguns, and doc-vs-code discrepancies |

---

## The one-sentence mental model

BlackBook L1 is an **asset-custody ledger, state machine, and transaction
execution environment — nothing else.** It stores balances against public keys,
accepts Ed25519-signed transactions, and verifies the signature before
executing. It **never** generates, holds, or transmits user private keys or
mnemonics. Keys are created and kept client-side only.

The L1's relationship with keys is exactly three things:

1. Store a balance against a public key.
2. Receive an Ed25519-signed transaction.
3. Verify the signature before executing.

Do not ask the L1 to generate keys, sign, or custody anything.

---

## Quick reference

| Surface | Transport | Address | Purpose |
|---------|-----------|---------|---------|
| HTTP REST | Axum 0.7 | `:8080` | Wallets, faucet, transfers, swaps, rollup hub, escrow, oracle |
| Solana JSON-RPC | Axum | `:8899` | Solana-compatible RPC (`getBalance`, `getHealth`, …) |
| gRPC relay | tonic | `:50051` | Validator relay (`GetBalance`, `SoftLock`, `SettleBet`, …) |
| gRPC settlement | tonic | `:50052` | Dealer settlement stream |
| UDP TPU | bincode | `:8003` | High-throughput tx ingestion (8 workers) |
| Turbine tick | UDP | `:8004` | Permissioned shred gossip |
| WebSocket | Axum | `:8080/ws` | Live balance / block subscriptions |

Tokens:

| Token | Decimals | Unit constant |
|-------|----------|---------------|
| `$BB` | 5 | `LAMPORTS_PER_BB = 100_000` |
| `wUSDT` | 6 | `USDT_UNIT = 1_000_000` |

Fixed baseline rate: **10 BB = 1 wUSDT**.

---

## Hard rules (do not break)

1. **All financial math uses integers** (`u64` / `u128`). `f64` only at the
   display/API boundary.
2. `get_balance()` returns `f64` (whole BB). Use `get_balance_lamports()` / the
   lamports endpoints for financial logic.
3. SPL token amounts are raw micro-units (`u64`).
4. Every state-changing POST is Ed25519-signed. Replay is blocked by nonce +
   60-second timestamp freshness.
5. ReDB writes precede DashMap hot-state updates (durability first).

---

## Ecosystem Consumer Alignment (Production Mainnet)

`blvkprism` (Next.js frontend), `blackbook-wallet` (Tauri/React wallet), and `L2_BlackBook` (Rust/Axum market & fantasy engine) run in Production Mainnet against Cloudflare Zero Trust endpoints **`https://l1.owire.org`** (`127.0.0.1:8080`) and **`https://l2.owire.org`** (`127.0.0.1:1234`):

1. **Mode 1 — Global Last-One-Standing & LMSR Event Hubs** (`SURVIVOR-S51-MAIN-V2`, `TAR-S39-MAIN-V2`, `MLS-2026-MAIN-V2` + match fixtures): Multi-outcome & 3-way LMSR markets backed by the Unified L2 Rollup Vault (`3Qr2fpeQd6mzJhuLeC1dFJnkrfxQ6u318ARd9rYUtLAW`).
2. **Mode 2 — Salary-Cap Pools & Custom Fantasy Leagues** (`MLS-2026-FANTASY-POOL` + commissioner leagues): Backed strictly by 1:1 user-signed L1 rollup locks (`ROLLUP_LOCK_BB`).

### Pure Custody Boundary (Unified Rollup Hub — 1:1 Lock-Only)
- **Real Reserve Backing (`bb-treasury-gateway`):** Every `$BB` on L1 is minted strictly 1:1 against finalized USD stablecoins (`$1.00 = 10 BB`, `1 BB = 100,000 lamports`). Zero genesis test seeds exist on mainnet.
- L1 stores **zero game logic, rosters, or fantasy scoring rules** — those live in `L2_BlackBook` / `blvkprism`.
- `user_credits` is permanently deleted from both L2 ReDB and Rust memory; legacy per-contest `/escrow/*` routes are retired.
- **Single-Port Loopback Isolation (`127.0.0.1:8080`):** `L1_BIND_HOST` defaults strictly to `127.0.0.1`. Sequencer-only & admin routes (`/rollup/:id/locks/:lock_id/consume`, `/rollup/:id/submit_root`, `/rollup/:id/settle_payouts`, `/admin/*`, `/oracle/register`) are protected by `require_internal_peer` (`ConnectInfo<SocketAddr>::ip().is_loopback()` + immediate `404` on any proxy header: `CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `True-Client-IP`).
- **Mandatory L1 Ownership Validation:** `ROLLUP_LIQUIDITY_LOCKS` is keyed by composite `(rollup_id, lock_id)` and `/consume` enforces `expected_creator`, `expected_lamports`, and `consume_intent` inside both the Ed25519 signature and L1's ACID ReDB write transaction.
- **Windows-Safe MVCC Hot Snapshots:** `backup_database` streams an in-process `ReadTransaction` snapshot inside `tokio::task::spawn_blocking`, drops the read txn immediately, verifies `check_integrity()`, closes explicitly, and swaps `.tmp` → `.bak` atomically.
- **All L2 `$BB` custody flows:**
  - **Inbound:** `POST /rollup/L2/lock_bb` → `GET /rollup/L2/locks/:lock_id` → `POST /rollup/L2/locks/:lock_id/consume`
  - **Settlement & Exit:** `POST /rollup/L2/submit_root` (ACID monotonic `batch_id` + cumulative Borsh `BbClaimLeaf` Merkle tree) → 0-tick `POST /rollup/L2/settle_payouts` (per-leaf poison-pill resilient) + user-signed `POST /rollup/L2/exit` sharing a single atomic ReDB cumulative watermark (`ROLLUP_CONSUMED_EXITS`)
  - **Disputes:** `POST /oracle/submit-pending-root` (`src/contracts/oracle/mod.rs`, 15-min / `2,250`-slot window + `$BB`-staked voting & auto-finalization)
  - **Live Telemetry:** gRPC `SubscribeBalances`, `GetBalance`, `SyncBridge` (`:50052`)
- Never mint or seed unapproved balances.

---

## Production Verification

- **`L1_BlackBook`:** `cargo test --release` → **96/96 passed** (72 lib + 6 bin + 18 integration)
- **`L2_BlackBook`:** `cargo test --release` → **94/94 passed**
- **Dealer / Oracle Keypair Rotation & Institutional Scaling Runbook:** See `L2_BlackBook/BB_mainnet.md`
