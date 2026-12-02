# Merkle Leaves & Proofs

This is the **canonical** encoding spec for cumulative state roots anchored on L1 (`POST /rollup/:id/submit_root`) and the proofs verified by both `POST /rollup/:id/settle_payouts` and `POST /rollup/:id/exit`.
Source: `L1_BlackBook/src/contracts/rollup/mod.rs` and `L2_BlackBook/src/handlers.rs`.

> **The L1 verifier is the authority.** A proof that does not match this exact Borsh byte layout will fail verification on L1.

---

## Leaf Encoding: Borsh + SHA-256

Leaves are **Borsh-serialized** structs hashed with SHA-256 into a 64-character lowercase hex digest:

| Type | Encoding |
|------|----------|
| `String` / `&str` | `u32_LE(len)` \|\| UTF-8 bytes |
| `[u8; 32]` | 32 raw bytes (no length prefix) |
| `u64` | 8 bytes little-endian |

### BB Cumulative Claim Leaf

```rust
struct BbClaimLeaf<'a> {
    rollup_id: &'a str,   // "L2" | "L3" | "L5"
    token:     &'a str,   // always "BB"
    address:   [u8; 32],  // 32-byte Ed25519 pubkey (bs58-decoded wallet address)
    lamports:  u64,       // cumulative lifetime exit balance in $BB lamports (1 BB = 100_000)
}
// leaf_hash = hex(SHA-256(borsh(BbClaimLeaf)))
```

Exact 50-byte layout for `"L2"` + `"BB"`:

```text
[02 00 00 00] "L2"                (6 bytes)
[02 00 00 00] "BB"                (6 bytes)
[32 raw pubkey bytes]             (32 bytes)
[8-byte little-endian u64]        (8 bytes)
```

### NFT Ownership Leaf

```rust
struct NftClaimLeaf<'a> {
    rollup_id:     &'a str, // "L2" | "L3" | "L5"
    token:         &'a str, // always "NFT"
    collection_id: &'a str,
    token_id:      &'a str, // Borsh UTF-8 string (NOT u64)
    owner:         [u8; 32],
    metadata_hash: &'a str, // 64-char lowercase hex SHA-256 of metadata JSON
}
// leaf_hash = hex(SHA-256(borsh(NftClaimLeaf)))
```

---

## Merkle Tree Construction

- Leaves on L2 are sorted deterministically by wallet address (`BTreeMap` / lexicographic base58 order) over `LIFETIME_EXITS_TABLE`.
- **Odd layer rule:** when a tree layer has an odd number of nodes, the trailing node is promoted unchanged to the next layer (never duplicated with itself). Single-leaf trees therefore have `proof_siblings = []` and `root == leaf_hash`.
- **Internal node combine (`hash_pair`):** sorted-pair SHA-256 over the 64-char lowercase ASCII hex strings:

```rust
fn hash_pair(a: &str, b: &str) -> String {
    if a <= b { sha256_hex(&format!("{}{}", a, b)) }
    else      { sha256_hex(&format!("{}{}", b, a)) }
}
```

---

## Cumulative Watermark Verification (`atomic_rollup_bb_exit`)

Every anchored L2 root is a **cumulative lifetime exit snapshot**, never a per-batch delta:

1. **Monotonicity Guard on L2:** Before anchoring a new batch, `verify_cumulative_snapshot_monotonic` checks `LIFETIME_EXITS_TABLE` against `STATE_TABLE["last_anchored_lifetime_exits"]` and aborts if any previously anchored wallet is missing or has a smaller lamport value.
2. **Delta Payout on L1:** `atomic_rollup_bb_exit` (`src/storage/mod.rs`) opens a single ReDB write transaction and reads `ROLLUP_CONSUMED_EXITS`:
   ```text
   BB watermark key:  SHA-256("{rollup_id}:BB:{address_lowercase}") -> already_withdrawn (u64)
   NFT seal key:      SHA-256("{rollup_id}:NFT:{collection_id}:{token_id}") -> 1u64
   ```
3. If `proven_lamports <= already_withdrawn`, L1 returns `409 Conflict` (`already_withdrawn`).
4. Otherwise L1 transfers `withdrawable = proven_lamports - already_withdrawn` from the Rollup Vault PDA (`3Qr2fpeQd6mzJhuLeC1dFJnkrfxQ6u318ARd9rYUtLAW`) to `address` and updates the watermark to `proven_lamports` in the same ReDB write transaction.

Because both sequencer-pushed `POST /rollup/L2/settle_payouts` and user-signed `POST /rollup/L2/exit` execute `atomic_rollup_bb_exit` against this single watermark, a payout can never be claimed twice across batches or endpoints.
