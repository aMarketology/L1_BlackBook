# Pitfalls & Gotchas

Known traps and doc-vs-code discrepancies found while auditing the source.
Treat these as **actionable** — several are real bugs that will bite a
developer or operator.

---

## 1. NFT `token_id` type mismatch — ✅ FIXED (2026-09-29)

**Severity: high (was a real bug).** The Rust and TypeScript disagreed on the
NFT leaf's `token_id` type:

- Rust `NftClaimLeaf.token_id` is `&str` (Borsh encodes as `u32_LE(len) || utf8`).
- TypeScript `merkle.ts` `serializeNftLeaf` wrote `tokenId` as **`u64`**
  (8 bytes LE, via `borshWriteU64`).

These produced different leaf bytes, so an NFT exit proof built by the
TypeScript sequencer **failed L1 `verify_merkle_proof`** for NFT exits.

**Resolution:** `sequencer/shared/src/merkle.ts` `serializeNftLeaf` now writes
`token_id` via `borshWriteString(buf, tokenId)` (matching Rust `&str`). The
`NftEntry.tokenId` field was already `string` end-to-end; only the leaf
serializer diverged. BB leaves are unaffected.

---

## 2. `NODE_MODE` env var is dead config

`.env` sets `NODE_MODE=reader`, but the node **ignores** this env var. Mode is
selected by the **`--mode` CLI flag** only (`--mode writer|reader|validator`).

A developer reading `.env` will assume the node runs as a reader; it will
actually run in whatever the CLI says (default writer). **Action:** always pass
`--mode` explicitly; treat `.env`'s `NODE_MODE` as misleading.

---

## 3. `USDC_MINT_AUTHORITY` empty → fallback warning

If `USDC_MINT_AUTHORITY` is unset/empty, the node logs
`"Invalid USDC_MINT_AUTHORITY"` and bootstraps the wUSDT mint with a
deterministic genesis authority. This is fine for dev but means real wUSDT
minting control is **not** under your key. **Action:** set a real mint authority
for any non-toy deployment.

---

## 4. Faucet cap is 0.1 BB per epoch

`MAX_FAUCET_BB = 0.1`. Too small for real multi-token testing (a swap at 10 BB =
1 wUSDT needs >10 BB to get 1 wUSDT). **Action:** seed test wallets with
`GENESIS_SEEDS` (format `addr:lamports`, comma-separated) or use `unsafe_admin`
`POST /admin/mint` in dev builds.

---

## 5. `get_balance()` returns `f64`, not lamports

`/balance/:address` returns whole-BB `f64`. Any financial logic built on it is
lossy. Use lamports endpoints / `get_balance_lamports()`.

---

## 6. UDP ports do not traverse consumer NAT

TPU `:8003` and Turbine `:8004` are UDP. They won't reach the public internet
behind a home router without explicit forwarding, and generally should **not**
be exposed publicly (permissioned consortium mesh). Public-facing traffic should
go through TLS-fronted HTTP (`:8080`) + JSON-RPC (`:8899`).

---

## 7. `L5_SEQUENCER_PUBKEY` commonly unset → L5 disabled

Missing sequencer pubkey for a rollup → its `submit_root` / `consume_lock`
return `503`. `lock_bb` and `exit` still work. Local `.env` setups frequently
leave `L5_SEQUENCER_PUBKEY` unset. **Action:** set all three (`L2`/`L3`/`L5`)
if you exercise the full hub.

---

## 8. ReDB-before-DashMap ordering

Durability rule: persist to ReDB **first**, then update the in-memory DashMap
hot-state. A crash between the two leaves disk and memory consistent on restart.
Do not invert this.

---

## 9. Timestamp freshness windows

- Standard auth: ±60s (`MAX_TIMESTAMP_AGE_SECS`).
- Some payout/settlement paths use ±120s.

A client whose clock drifts, or that signs a request and then waits too long to
send, gets `400 Request expired`. Sign-and-send immediately.

---

## 10. Nonce must be fresh & unique (persisted across restarts)

Reused nonce → `409 Conflict`. Nonces are scoped per action + wallet, checked **after** Ed25519 signature verification, inserted atomically into `state.used_nonces`, and persisted write-through to ReDB (`USED_NONCES`) so replays across a node restart still fail closed. Generate a fresh nonce (`crypto.randomUUID()`) per request.

---

## 11. Integer formatting in signed messages

The signed message is a plain decimal string. Formatting like `1e6`, leading
zeros, or `+` breaks the signature. Always emit integers as plain ASCII decimal
(`1000000`, not `1e6`).

---

## 12. Transfer vs. action signing schemes differ

`/transfer` uses `[chain_id_byte] + payload + "\n" + ts + "\n" + nonce`. All
other action endpoints use `"{ACTION}:{from}:{body}:{ts}:{nonce}"`. Do not mix
the two. See [Authentication](authentication.md).

---

## 13. Merkle leaves are Borsh, not string concatenation

Older docs described leaves as `"{id}:BB:{addr}:{lamports}"` string hashes. The
**actual** encoding is Borsh (see [Merkle Proofs](merkle-proofs.md)). A proof
built from the string-concatenation form will not verify.

---

## 14. Legacy `/escrow/*` HTTP & gRPC routes are retired

All legacy `/escrow/deposit`, `/escrow/withdraw`, `/escrow/status`, `/escrow/contest/:id` HTTP routes and per-contest gRPC escrow RPCs (`InitContestReserve`, `SubmitMerkleRoot`, `GetContestStatus`, `DistributePayouts`) have been retired. Clients and SDKs must exclusively use the Universal Rollup Hub (`/rollup/L2/lock_bb`, `/locks/:id/consume`, `/submit_root`, `/settle_payouts`, `/exit`) and `GET /da/L2/pool`.

## 15. Cumulative Merkle roots must be strictly monotonic

`ROLLUP_CONSUMED_EXITS` on L1 tracks each wallet's **cumulative withdrawn lamports** (`withdrawable = proven_lamports - already_withdrawn`), not a per-batch delta. Every root submitted to `POST /rollup/L2/submit_root` must include all wallets in `LIFETIME_EXITS_TABLE` with monotonically non-decreasing balances (`verify_cumulative_snapshot_monotonic` enforces this fail-closed on L2). Dropping a wallet or shrinking its cumulative total makes its unclaimed balance unpayable.
