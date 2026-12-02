# Universal Rollup Hub Integration

The Rollup Hub is how every rollup layer (`L2`, `L3`, `L5`) locks collateral, anchors cumulative Borsh Merkle roots, and settles payouts 1:1 on BlackBook L1.
Source: `src/contracts/rollup/mod.rs` and `src/storage/mod.rs`.

The `:rollup_id` path parameter is one of `"L2"`, `"L3"`, or `"L5"`.

## The Core Invariant

> **L2 Rollup Vault PDA (`3Qr2fpeQd6mzJhuLeC1dFJnkrfxQ6u318ARd9rYUtLAW`) >= active_market_liabilities + sum(unclaimed_pending_exits)**

- L1 holds 100% of `$BB` custody in `svm_accounts`.
- L2 (`L2_BlackBook`) runs in **strict 1:1 Lock-Only mode** (`blackbook.redb`, zero `user_credits` shadow balances).
- Every bet or fantasy entry consumes a verified 1:1 L1 lock (`lock_id`).
- Every win, early share sale, market cancellation, or post-consume race refund writes a deterministic `PendingExit` and monotonically increments `LIFETIME_EXITS_TABLE[wallet]` (`u64` lamports).
- L1 releases `$BB` from the Rollup Vault **only** after verifying a Borsh Merkle proof against an anchored sequencer root, paying strictly `withdrawable = proven_cumulative_lamports - already_withdrawn_lamports`.

## Lifecycle

```text
User Wallet                 L1 Rollup Hub (:8080)                L2 Sequencer (:1234)
     │                               │                                    │
     │── POST /rollup/L2/lock_bb ───►│ atomic_rollup_lock_bb (1 ReDB txn) │
     │◄── { lock_id, bb_lamports } ──│ debit user -> credit 3Qr2...tLAW   │
     │                               │                                    │
     │── POST /markets/:id/bet ──────┼───────────────────────────────────►│ pre-check Active/freeze/slippage
     │   (signed L2_BET + lock_id)   │◄── GET /rollup/L2/locks/:lock_id ──│ verify creator & lamports
     │                               │◄── POST /locks/:lock_id/consume ───│ write PENDING_LOCK_CONSUMES WAL first
     │                               │    mark consumed = true (409 replay)
     │◄── { shares_bought, rcpt } ───┼────────────────────────────────────│ 1 ReDB txn: market + contract + clear WAL
     │                               │                                    │
     │                               │◄── POST /rollup/L2/submit_root ────│ Borsh Merkle tree over lifetime_exits
     │                               │    store ROLLUP_STATE_ROOTS        │
     │                               │                                    │
     │   [0-tick prediction win]     │◄── POST /rollup/L2/settle_payouts ─│ auto-push settle-* proofs
     │◄── BB credited on L1 ─────────│    atomic_rollup_bb_exit           │
     │                               │                                    │
     │   [sell / refund / claim]     │                                    │
     │── POST /rollup/L2/exit ──────►│    same atomic_rollup_bb_exit      │
     │◄── BB credited on L1 ─────────│    (shared cumulative watermark)   │
```

## Endpoints

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| POST | `/rollup/:id/lock_bb` | User Ed25519 | Atomically lock `$BB` into the rollup vault PDA (`100M BB` cap) |
| GET | `/rollup/:id/locks/:lock_id` | — | Fetch a single lock record (`consumed`, `bb_lamports`, `creator_address`) |
| GET | `/rollup/:id/locks/creator/:address` | — | List locks created by a wallet (for stranded-lock recovery) |
| POST | `/rollup/:id/locks/:lock_id/consume` | Loopback + Sequencer Ed25519 | Atomically verify `(rollup_id, expected_creator, expected_lamports)` + persist `consume_intent` (`403` creator mismatch, `400` lamports/rollup mismatch, `409` replay, `404` if proxied/non-loopback) |
| POST | `/rollup/:id/submit_root` | Loopback + Sequencer Ed25519 | Anchor ACID strictly monotonic cumulative Borsh Merkle state root (`404` if proxied/non-loopback) |
| GET | `/rollup/:id/roots/:batch_id` | — | Retrieve anchored root for a specific `batch_id` |
| GET | `/rollup/:id/exited/:address` | — | Read cumulative already-withdrawn lamports watermark for one wallet |
| POST | `/rollup/:id/settle_payouts` | Loopback + Sequencer Ed25519 + proofs | 0-tick direct L1 payout push for resolved market winners (per-leaf poison-pill resilient; `404` if proxied/non-loopback) |
| POST | `/rollup/:id/exit` | User Ed25519 + proof | Self-custodial exit for early sells, refunds, cancellations, or fallback claims |

## Signed Messages

```text
lock_bb:         "ROLLUP_LOCK_BB:{id}:{wallet}:{bb_lamports}:{symbol_hint}:{ts}:{nonce}"
consume_lock:    "CONSUME_LOCK:{id}:{lock_id}:{expected_creator}:{expected_lamports}:{consume_intent}:{ts}"
submit_root:     "ROLLUP_SUBMIT_ROOT:{id}:{batch_id}:{merkle_root_hex}:{ts}"
settle_payouts:  "ROLLUP_SETTLE_PAYOUTS:{id}:{batch_id}:{market_id}:{ts}"
exit BB:         "ROLLUP_EXIT:{id}:BB:{address}:{batch_id}:{ts}:{nonce}"
exit NFT:        "ROLLUP_EXIT:{id}:NFT:{address}:{batch_id}:{ts}:{nonce}"
```

All user-signed nonces (`ROLLUP_LOCK_BB`, `ROLLUP_EXIT`) are persisted write-through to ReDB (`USED_NONCES`) *after* Ed25519 signature verification so replay protection survives L1 restarts.

## Sequencer Authorization & Loopback Lockdown

`consume_lock`, `submit_root`, and `settle_payouts` enforce two layers of protection on `127.0.0.1:8080`:
1. **`require_internal_peer` middleware:** Requires `ConnectInfo<SocketAddr>::ip().is_loopback()` and returns `404 Not Found` immediately if ANY reverse-proxy header (`CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `True-Client-IP`) is present.
2. **Ed25519 sequencer signature:** Verified against `state.authorized_sequencers` (`rollup_id -> 64-char hex Ed25519 pubkey`):

| Env var | Rollup |
|---------|--------|
| `L2_SEQUENCER_PUBKEY` | L2 |
| `L3_SEQUENCER_PUBKEY` | L3 |
| `L5_SEQUENCER_PUBKEY` | L5 |

If unset, sequencer-gated endpoints for that rollup fail closed with `503 Service Unavailable` while user `exit` remains available.

## Monotonic Batch IDs & Cumulative Watermark Accounting

1. **ACID Monotonic `batch_id`:** `store_rollup_state_root` checks `batch_id > latest` inside the same ReDB `WriteTransaction` that inserts `"{id}:{batch_id:020}"` into `ROLLUP_STATE_ROOTS`, eliminating TOCTOU races and blocking older root replays across restarts.
2. **Cumulative Watermark (`atomic_rollup_bb_exit`):** Both `POST /rollup/:id/settle_payouts` and `POST /rollup/:id/exit` share the exact same watermark key in `ROLLUP_CONSUMED_EXITS`:
   - **BB key:** `SHA-256("{id}:BB:{address_lowercase}") -> cumulative_withdrawn_lamports (u64)`
   - **NFT key:** `SHA-256("{id}:NFT:{collection_id}:{token_id}") -> 1u64`
   - Inside a single ReDB `WriteTransaction`, L1 computes `withdrawable = proven_lamports.checked_sub(already_withdrawn)` (returning `409 Conflict` when `0`), verifies `vault_lamports >= withdrawable`, debits the Rollup Vault PDA, credits the user's `svm_accounts` entry, and advances `ROLLUP_CONSUMED_EXITS` to `proven_lamports`. Double-payment between `settle_payouts` and `/exit` is mathematically impossible.

## ReDB Tables (`blockchain.redb`)

| Table | Key → Value |
|-------|-------------|
| `rollup_liquidity_locks` | `"{rollup_id}:{lock_id}" (&str)` → `RollupLockRecord` JSON (with `consume_intent`; legacy bare keys auto-migrated on consume) |
| `rollup_total_locked` | `rollup_id (&str)` → cumulative locked `u64` lamports (`100M BB` cap) |
| `rollup_state_roots` | `"{id}:{batch_id:020}" (&str)` → `[u8; 32]` Merkle root |
| `rollup_consumed_exits` | `[u8; 32]` SHA-256 watermark key → `u64` cumulative withdrawn lamports |
| `used_nonces` | `nonce_key (&str)` → `u64` unix timestamp |
