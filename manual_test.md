# Manual Test — Zero-Loss 1:1 Lock-Only BB Cycle

Click-through runbook for verifying the live BlackBook L1 + L2 stack end-to-end with zero shadow credits (`user_credits` deleted) and 1:1 Rollup Vault solvency.

## Endpoints

| Environment | Layer 1 | Layer 2 |
|---|---|---|
| **Production (Cloudflare Zero Trust)** | `https://l1.owire.org` | `https://l2.owire.org` |
| **Localhost (Direct)** | `http://127.0.0.1:8080` | `http://127.0.0.1:1234` |

**L2 Rollup Vault PDA:** `3Qr2fpeQd6mzJhuLeC1dFJnkrfxQ6u318ARd9rYUtLAW`

---

## 1. Check Node & Vault Health

1. `GET /health` on L1 (`:8080` or `https://l1.owire.org/health`) → `"status": "healthy"`.
2. `GET /l1/health` on L2 (`:1234` or `https://l2.owire.org/l1/health`) → `"online": true`, `"betting_enabled": true`.
3. `GET /status` on L2 → inspect `oracle_dealer`:
   - `vault_l1_spl` matches `GET {L1}/balance/3Qr2fpeQd6mzJhuLeC1dFJnkrfxQ6u318ARd9rYUtLAW` (`* 100_000`).
   - `unencumbered_vault_bb > 0` (`vault - active_liabilities - pending_exits`).
   - `minted_spl == 0` (confirming zero shadow credits).

---

## 2. Place a 1:1 Lock-Only Bet (`quote → lock_bb → bet`)

1. Open `blackbook-wallet` (`/predict`) or `blvkprism` (`/mls/2026`), unlock your wallet, and note your starting L1 `$BB` balance.
2. Pick an active funded MLS 2026 market and enter a stake (e.g., `5 BB`).
3. Confirm the trade:
   - Step A: Signs `ROLLUP_LOCK_BB` → `POST {L1}/rollup/L2/lock_bb` (debits your L1 balance by `5.00000 BB`, credits `3Qr2…tLAW`, returns `lock_id`).
   - Step B: Signs `L2_BET` with `lock_id` → `POST {L2}/markets/:id/bet` (pre-checks market/slippage, consumes `lock_id` on L1, and commits `MARKETS_TABLE` + `CONTRACTS_TABLE` + clears `PENDING_LOCK_CONSUMES` in one atomic ReDB transaction).
4. Verify:
   - Your L1 `$BB` balance fell by the exact locked amount.
   - `3Qr2…tLAW` rose by the exact locked amount.
   - Your shares and sequencer-signed `ContractReceipt` appear under your positions.

---

## 3. Test Early Cash-Out (`POST /markets/:id/sell` → Claim)

1. Click **Sell / Cash Out** on part of an open position before `freeze_at`.
2. Wallet signs `L2_SELL:{market_id}:{wallet}:{outcome}:{amount}:{ts}:{nonce}` → `POST {L2}/markets/:id/sell`.
3. L2 atomically burns shares, records `sell-{id}-{wallet}-{nonce}` in `pending_exits` + increments `lifetime_exits`, and auto-anchors the new cumulative Borsh Merkle root onto L1 (`POST /rollup/L2/submit_root`).
4. In **Claims**, click **Claim**:
   - Wallet fetches `GET {L2}/wallet/exit-proof/latest/:wallet`, signs `ROLLUP_EXIT:L2:BB:{wallet}:{batch_id}:{ts}:{nonce}`, and posts to `POST {L1}/rollup/L2/exit`.
   - L1 verifies the Borsh Merkle proof and transfers `proven_lamports - already_withdrawn` from `3Qr2…tLAW` back to your L1 wallet.

---

## 4. Test Market Resolution (0-Tick Direct Push)

1. Resolve a test market via `POST {L2}/dealer/:id/resolve` (or let Two-Tier `propose-resolution` auto-finalize after its challenge window).
2. L2 atomically commits `MARKETS_TABLE` (`Resolved`) + `SETTLEMENTS_TABLE` + `settle-{id}-{wallet}` exits, anchors the cumulative Borsh Merkle root via `POST /rollup/L2/submit_root`, and immediately calls `POST /rollup/L2/settle_payouts`.
3. Verify:
   - Winners receive `1.00000 BB × winning_shares` directly in their L1 wallet on 0 ticks (no manual claim needed).
   - Calling `POST /rollup/L2/exit` afterward with the same batch proof returns `409 Conflict` (`already_withdrawn`), proving the shared `ROLLUP_CONSUMED_EXITS` watermark blocks double-payment.

---

## Stop Conditions (Zero-Tolerance)

Stop immediately if any of the following occur:
- Any lock, early sell, refund, or resolved market pays out twice.
- Total L1 supply (`GET {L1}/supply/audit`) changes across a `lock_bb → bet → resolve → payout` cycle (only bridge-in deposits or dev faucet may mint).
- A failed/slipped bet consumes a `lock_id` without issuing an automatic 1:1 `refund-{lock_id}` exit.
