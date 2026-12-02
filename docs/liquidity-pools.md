# Liquidity Pools & L2 Prediction Markets

How `$BB` liquidity enters BlackBook L1, converts via the Protocol-Owned Liquidity (POL) Swap Pool, locks 1:1 into the L2 Rollup Vault PDA, prices LMSR prediction markets on `L2_BlackBook`, and settles back to L1 wallets via cumulative Borsh Merkle roots.

> **Scope note:** L2 (`L2_BlackBook`, Rust/Axum + ReDB) is strictly **Lock-Only** — zero `user_credits` shadow balances exist in ReDB or Rust memory. Layer 3 handles NFT anchoring.

---

## The Three Liquidity Surfaces

| Surface | Where | Role |
|---------|-------|------|
| **POL Swap Pool** | L1 `token_swap` (`swap_pool_address()`) | Fixed-rate `$BB ↔ wUSDT` (`10 BB = 1 wUSDT`) with `30 bps` (`0.30%`) closed-loop fee retained in the pool |
| **L2 Rollup Vault PDA** | L1 `3Qr2fpeQd6mzJhuLeC1dFJnkrfxQ6u318ARd9rYUtLAW` | Unified custody vault holding locked user `$BB` + House LMSR subsidy float |
| **L2 Market & Exit Store** | L2 `blackbook.redb` (13 ReDB tables) | LMSR pricing (`b_eff`), signed `ContractReceipt`s, `pending_lock_consumes` + `consumed_locks`, `pending_exits`, and monotonic `lifetime_exits` |

```text
Solana/BSC USDT ──Deposit Gateway──► L1 $BB / wUSDT ──POL Swap (30 bps)──► L1 $BB
                                                                             │
     ┌───────────────────────────────────────────────────────────────────────┘
     ▼ POST /rollup/L2/lock_bb
L2 Rollup Vault PDA (3Qr2...tLAW) ──POST /markets/:id/bet (lock_id)──► LMSR Shares + ContractReceipt
     ▲                                                                       │
     │ atomic_rollup_bb_exit (proven - watermark)                            ▼ resolve / early sell / cancel
L1 User Wallet ◄──settle_payouts (0-tick) or /exit── POST /rollup/L2/submit_root (Borsh Merkle root)
```

---

## Step 1 — Deposit & Swap (`POL` Pool)

1. **Bridge-In (`src/contracts/deposit_gateway/`):** Users deposit stablecoin on Solana or BSC and call `POST /deposit/request` (or `POST /deposit/claim`). L1 verifies the external on-chain tx and atomically mints `$BB` (`atomic_mint_bridge_deposit`, permanently sealed in `PROCESSED_BRIDGE_TXS`).
2. **Swap (`src/contracts/token_swap/`):**
   - `POST /swap/bb-to-usdc` (`SWAP_BB_USDC:{wallet}:{bb_lamports}:{ts}:{nonce}`)
   - `POST /swap/usdc-to-bb` (`SWAP_USDC_BB:{wallet}:{usdc_micro}:{ts}:{nonce}`)
   - `GET /swap/pool/balances` returns `bb_reserve_lamports`, `wusdt_reserve_micro`, and `fee_bps` (`30` bps = `0.30%`). Fees remain inside the non-custodial POL Pool PDA (`atomic_pol_swap_*`), deepening protocol reserves.

---

## Step 2 — Market Funding & Unencumbered Vault Solvency (`fund_bb`)

Before any LMSR market opens (`Draft → Active`), `Dealer::fund_bb` on L2 (`L2_BlackBook/src/main.rs`) enforces `verify_unencumbered_vault_for_market`:

```text
unencumbered_vault = L1_balance(3Qr2...tLAW) - active_market_liabilities - unconsumed_pending_exits
required_subsidy   = ceil(b * ln(N))        (or ceil(b * ln(1 / p_min)) when initial_probs are anchored)
```

If `unencumbered_vault < required_subsidy` (or L1 is unreachable), funding fails closed and the market stays `Draft`.

---

## Step 3 — 1:1 Lock & LMSR Bet (`quote → lock_bb → bet`)

1. **Quote:** Client calls `GET {L2}/markets/:id/quote?outcome=SJ&budget_bb=10&side=buy` to preview exact shares, 2.0% fee (`1.5%` LP + `0.5%` reinvested into `effective_b`), payout, and slippage.
2. **Lock on L1:** Client signs `ROLLUP_LOCK_BB:L2:{wallet}:{lamports}:{hint}:{ts}:{nonce}` → `POST {L1}/rollup/L2/lock_bb`. `atomic_rollup_lock_bb` debits `wallet` and credits `3Qr2…tLAW` in one ReDB write transaction, returning `lock_id`.
3. **Consume & Record Shares on L2:** Client signs `L2_BET:{id}:{wallet}:{side}:{lamports}:{ts}:{nonce}` with `lock_id` → `POST {L2}/markets/:id/bet`:
   - L2 validates market `Active`, `freeze_at`, PoH slot, halt state, and slippage **before** consuming the lock (so rejected bets leave the lock untouched).
   - L2 verifies `GET {L1}/rollup/L2/locks/{lock_id}`, writes `PENDING_LOCK_CONSUMES_TABLE[lock_id]` WAL, and calls `POST {L1}/rollup/L2/locks/{lock_id}/consume`.
   - `save_market_and_contract_atomic` commits `MARKETS_TABLE`, `CONTRACTS_TABLE`, and deletes `PENDING_LOCK_CONSUMES_TABLE[lock_id]` in **one single ReDB write transaction**. If a concurrent race trips freeze/slippage after `/consume`, `refund_consumed_lock_to_exit` atomically writes a 1:1 `refund-{lock_id}` exit so zero `$BB` is ever stranded.

---

## Step 4 — Early Sells, Cancellations & Market Resolution

- **Early Sell (`POST /markets/:id/sell`):** Requires user Ed25519 signature (`L2_SELL:{market_id}:{wallet}:{outcome}:{amount}:{ts}:{nonce}`). `save_market_and_exit_atomic` burns shares and writes `sell-{id}-{wallet}-{nonce}` to `PENDING_EXITS_TABLE` + `LIFETIME_EXITS_TABLE` in one ReDB transaction.
- **Market Resolution (`POST /dealer/:id/resolve` or Two-Tier Auto-Finalize):** Each winning share pays exact `1.00 BB` (`100,000` lamports). `save_resolved_market_atomic` commits `MARKETS_TABLE` (`Resolved`), `SETTLEMENTS_TABLE`, `PENDING_EXITS_TABLE` (`settle-{id}-{wallet}`), and `LIFETIME_EXITS_TABLE` in **one atomic ReDB write transaction**.
- **Anchor & Release:** L2 anchors the updated cumulative Borsh Merkle root via `POST /rollup/L2/submit_root`, then immediately pushes 0-tick winner payouts via `POST /rollup/L2/settle_payouts`. Early sells, refunds, cancellations, and fallback claims are withdrawn by the user via `GET {L2}/wallet/exit-proof/latest/:wallet` → `POST {L1}/rollup/L2/exit`.
