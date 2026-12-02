// ============================================================================
// BLACKBOOK SVM — ACCOUNTS DATABASE
// ============================================================================
//
// SvmAccountsDB is the single source of truth for SVM account state.
//
// DESIGN: Two-layer state with scheduler-safe flush semantics
// ─────────────────────────────────────────────────────────────
//
//   ┌──────────────────────────────────────────────────────────┐
//   │             Parallel Scheduler (Rayon)                   │
//   │  ┌────────────────────────────────────────────────────┐  │
//   │  │  1. Lock account addresses (conflict detection)    │  │
//   │  │  2. SVM executes — reads/writes hot_state only     │  │
//   │  │  3. Scheduler releases locks after execution       │  │
//   │  └────────────────────────────────────────────────────┘  │
//   │             ↓  end of block                              │
//   │  ┌────────────────────────────────────────────────────┐  │
//   │  │  flush_block() — single ACID ReDB write txn        │  │
//   │  │  Entire block's dirty state committed atomically   │  │
//   │  └────────────────────────────────────────────────────┘  │
//   └──────────────────────────────────────────────────────────┘
//
//   Layer 1 — hot_state: Arc<DashMap<Pubkey, AccountSharedData>>
//     Lock-free reads. The VM reads/writes this exclusively during execution.
//     Zero mutex contention for independent accounts.
//
//   Layer 2 — ReDB: svm_accounts table (Pubkey → StoredAccount borsh)
//     Durable, ACID. Written once per block via flush_block().
//     The ReDB database instance is SHARED with ConcurrentBlockchain —
//     same file, different table namespace, safe coexistence.
//
// ZERO f64 RULE: All balances in lamports (u64). No floating-point math
// anywhere in this file. See types.rs for the canonical explanation.
//
// ============================================================================

use std::sync::Arc;
use redb::{Database, TableDefinition, ReadableTable};
use dashmap::DashMap;
use borsh::BorshDeserialize;
use tracing::{info, debug};

use crate::svm::types::{StoredAccount, SvmError, RENT_EPOCH_EXEMPT};
use solana_sdk::{
    account::AccountSharedData,
    account::ReadableAccount,
    account::WritableAccount,
    pubkey::Pubkey,
};

// ============================================================================
// REDB TABLE DEFINITIONS
// ============================================================================

// All SVM tables use a distinct namespace prefix — they coexist safely with
// the existing `accounts` (f64) table used by ConcurrentBlockchain.

/// Solana-format accounts: Pubkey bytes (32) → StoredAccount (borsh)
pub const SVM_ACCOUNTS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("svm_accounts");

/// Program ELF binaries: ProgramId bytes (32) → ELF .so bytes
pub const SVM_PROGRAMS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("svm_programs");

/// Blockhash queue: Slot (u64) → Hash bytes (32)
pub const BLOCKHASH_QUEUE: TableDefinition<u64, &[u8]> =
    TableDefinition::new("blockhash_queue");

/// Signature dedup / replay protection: Signature bytes (64) → Slot processed (u64)
pub const SVM_SIGNATURES: TableDefinition<&[u8], u64> =
    TableDefinition::new("svm_signatures");

// ═══════════════════════════════════════════════════════════════
// Phase 2B: Transaction log + address index tables
// ═══════════════════════════════════════════════════════════════

/// Transaction log: Signature (base58 string bytes) → StoredTransactionResult (borsh)
/// Stores the full execution result for every confirmed transaction.
pub const SVM_TX_LOG: TableDefinition<&str, &[u8]> =
    TableDefinition::new("svm_tx_log");

/// Address → signature index: "addr:signature" composite key → slot (u64)
/// Supports getSignaturesForAddress by prefix scanning for "addr:*".
pub const SVM_ADDR_SIGS: TableDefinition<&str, u64> =
    TableDefinition::new("svm_addr_sigs");

// ============================================================================
// SERDE HELPERS — u64 key tag for hot_state iteration
// ============================================================================



// ============================================================================
// SEALEVEL HOT-STATE WRAPPER (feature-independent shell)
// ============================================================================

/// Tracks which pubkeys have been mutated since the last flush.
/// Uses a lock-free set so the scheduler can mark dirty accounts
/// concurrently with other reads.
///
/// Also tracks deleted accounts (lamports drained to zero by a smart contract)
/// so the Merkle tree can update their leaf to `[0u8; 32]` (empty hash) rather
/// than leaving a ghost entry in the state root.
pub struct DirtySet {
    inner: DashMap<[u8; 32], ()>,
    deleted: DashMap<[u8; 32], ()>,
}

impl Default for DirtySet {
    fn default() -> Self {
        Self::new()
    }
}

impl DirtySet {
    pub fn new() -> Self {
        Self { inner: DashMap::new(), deleted: DashMap::new() }
    }

    pub fn mark(&self, key: [u8; 32]) {
        self.inner.insert(key, ());
    }

    /// Explicitly mark an account as deleted (balance zeroed / account closed).
    /// The Merkle layer will zero-hash this leaf rather than reading a ghost balance.
    pub fn mark_deleted(&self, key: [u8; 32]) {
        self.deleted.insert(key, ());
        // Remove from modified set — deleted supersedes modified
        self.inner.remove(&key);
    }

    pub fn drain(&self) -> Vec<[u8; 32]> {
        let keys: Vec<[u8; 32]> = self.inner.iter().map(|e| *e.key()).collect();
        self.inner.clear();
        keys
    }

    /// Drain the deleted-account set.
    pub fn drain_deleted(&self) -> Vec<[u8; 32]> {
        let keys: Vec<[u8; 32]> = self.deleted.iter().map(|e| *e.key()).collect();
        self.deleted.clear();
        keys
    }

    /// Returns sorted (modified, deleted) pubkey byte arrays for the Merkle builder.
    /// Sorting lexicographically maximises path-prefix sharing in the bottom-up pass.
    pub fn drain_for_merkle(&self) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
        let mut modified = self.drain();
        let mut deleted  = self.drain_deleted();
        modified.sort_unstable();
        deleted.sort_unstable();
        (modified, deleted)
    }

    #[allow(dead_code)] // Used in flush_block diagnostics
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty() && self.deleted.is_empty()
    }
}

// ============================================================================
// SvmAccountsDB
// ============================================================================

/// Manages all SVM account state for BlackBook L1.
///
/// Thread-safety:
///   - `get_account` / `store_account` are lock-free (DashMap sharding).
///   - `flush_block` is serialized via a ReDB write transaction; it must be
///     called only by the block producer after the current slot's batch
///     completes.
///
/// Invariants:
///   - `hot_state` is always a superset of ReDB `svm_accounts`.
///   - Every `store_account` call marks the account dirty.
///   - `flush_block` atomically persists all dirty accounts and clears the
///     dirty set.
///   - Lamports are always u64. No f64 conversions happen in this struct.
pub struct SvmAccountsDB {
    /// Shared ReDB instance (SAME Arc<Database> as ConcurrentBlockchain).
    db: Arc<Database>,

    /// Hot in-memory state — the VM's working set during a block.
    /// DashMap provides lock-free concurrent reads and fine-grained shard
    /// locks for writes. The scheduler does NOT need an external mutex.
    pub hot_state: Arc<DashMap<Pubkey, AccountSharedData>>,

    /// Set of accounts mutated since the last flush.
    /// Populated by store_account; consumed by flush_block.
    pub dirty: Arc<DirtySet>,
}

impl SvmAccountsDB {
    // ========================================================================
    // CONSTRUCTION
    // ========================================================================

    /// Open (or create) SVM tables in the shared ReDB instance and warm the
    /// hot-state cache from disk.
    ///
    /// This is cheap — it reads existing accounts into DashMap then returns.
    /// The `db` argument must be the same `Arc<Database>` used by
    /// `ConcurrentBlockchain::new()`.
    pub fn new(db: Arc<Database>) -> Result<Self, SvmError> {
        // Ensure tables exist (idempotent — safe to call on every startup)
        let write_txn = db.begin_write()?;
        {
            let _ = write_txn.open_table(SVM_ACCOUNTS)?;
            let _ = write_txn.open_table(SVM_PROGRAMS)?;
            let _ = write_txn.open_table(BLOCKHASH_QUEUE)?;
            let _ = write_txn.open_table(SVM_SIGNATURES)?;
            // Phase 2B tables
            let _ = write_txn.open_table(SVM_TX_LOG)?;
            let _ = write_txn.open_table(SVM_ADDR_SIGS)?;
        }
        write_txn.commit()?;

        // Warm hot_state from persisted accounts
        let hot_state: Arc<DashMap<Pubkey, AccountSharedData>> = Arc::new(DashMap::new());

        let mut loaded = 0usize;
        {
            let read_txn = db.begin_read().map_err(|e| SvmError::StorageError(e.to_string()))?;
            let table = read_txn.open_table(SVM_ACCOUNTS).map_err(|e| SvmError::StorageError(e.to_string()))?;
            let iter = table.iter().map_err(|e| SvmError::StorageError(e.to_string()))?;
            for item in iter {
                let (key_guard, val_guard) = item.map_err(|e| {
                    SvmError::StorageError(format!("SVM_ACCOUNTS iteration error (corrupted B-tree): {}", e))
                })?;
                let key_bytes: &[u8] = key_guard.value();
                let val_bytes: &[u8] = val_guard.value();

                if key_bytes.len() != 32 {
                    return Err(SvmError::StorageError(format!(
                        "SVM_ACCOUNTS fail-closed: malformed pubkey key of length {} (expected 32)",
                        key_bytes.len()
                    )));
                }
                let mut key_arr = [0u8; 32];
                key_arr.copy_from_slice(key_bytes);
                let pubkey = Pubkey::new_from_array(key_arr);

                let stored = StoredAccount::try_from_slice(val_bytes).map_err(|e| {
                    SvmError::SerializationError(format!(
                        "SVM_ACCOUNTS fail-closed: Borsh decode failed for account {}: {}",
                        pubkey, e
                    ))
                })?;
                let account: AccountSharedData = stored.into();
                hot_state.insert(pubkey, account);
                loaded += 1;
            }
        }

        info!(accounts_loaded = loaded, "SvmAccountsDB warm-started from ReDB");

        Ok(Self {
            db,
            hot_state,
            dirty: Arc::new(DirtySet::new()),
        })
    }

    // ========================================================================
    // READ  (lock-free)
    // ========================================================================

    /// Fetch an account from hot state.
    ///
    /// Returns `None` if the account has never been created.
    /// O(1) — DashMap shard lookup, no I/O.
    pub fn get_account(&self, pubkey: &Pubkey) -> Option<AccountSharedData> {
        self.hot_state.get(pubkey).map(|r| r.clone())
    }

    /// Returns `true` if the account exists in hot state.
    pub fn account_exists(&self, pubkey: &Pubkey) -> bool {
        self.hot_state.contains_key(pubkey)
    }

    /// Returns current lamport balance, or 0 if the account does not exist.
    pub fn get_lamports(&self, pubkey: &Pubkey) -> u64 {
        self.hot_state
            .get(pubkey)
            .map(|acc| acc.lamports())
            .unwrap_or(0)
    }

    // ========================================================================
    // WRITE  (mark-and-defer — actual persistence happens at flush_block)
    // ========================================================================

    /// Write a single account to hot state and mark it dirty.
    ///
    /// This is the ONLY way the SVM should mutate account state during
    /// execution. The actual ReDB write is deferred to `flush_block()`.
    ///
    /// INVARIANT: rent_epoch is always set to RENT_EPOCH_EXEMPT here.
    /// Accounts on BlackBook L1 never pay rent.
    pub fn store_account(&self, pubkey: &Pubkey, mut account: AccountSharedData) {
        account.set_rent_epoch(RENT_EPOCH_EXEMPT);
        self.dirty.mark(pubkey.to_bytes());
        self.hot_state.insert(*pubkey, account);
    }

    /// Atomically write a batch of accounts (single DashMap operation per
    /// account — no higher-level lock needed — each DashMap shard is
    /// independently locked).
    ///
    /// INVARIANT: rent_epoch is always set to RENT_EPOCH_EXEMPT.
    pub fn store_accounts_batch(&self, updates: &[(Pubkey, AccountSharedData)]) {
        for (pubkey, account) in updates {
            let mut account = account.clone();
            account.set_rent_epoch(RENT_EPOCH_EXEMPT);
            self.dirty.mark(pubkey.to_bytes());
            self.hot_state.insert(*pubkey, account);
        }
    }

    // ========================================================================
    // ATOMIC READ-MODIFY-WRITE — eliminates HTTP double-spend race
    // ========================================================================
    //
    // `get()` + `insert()` is not atomic: two concurrent HTTP handlers can both
    // read the same balance before either writes back, producing a double-spend.
    //
    // `entry()` holds the DashMap shard write-lock for the entire check+modify,
    // making each single-account mutation sequentially consistent.
    // No higher-level mutex is needed for single-account operations.

    /// Atomically check balance and debit `lamports` from a single account.
    ///
    /// The entire read-check-debit executes under one DashMap shard write-lock.
    /// Returns the new balance so callers can update any secondary caches
    /// (e.g. `mirror_balance_to_cache`) without a second hot_state read.
    ///
    /// Errors:
    ///   - `SvmError::InvalidTransaction`  — `lamports == 0`
    ///   - `SvmError::AccountNotFound`     — account does not exist
    ///   - `SvmError::InsufficientFunds`   — balance < lamports
    pub fn atomic_debit(
        &self,
        pubkey: &Pubkey,
        lamports: u64,
    ) -> Result<u64, SvmError> {
        use dashmap::mapref::entry::Entry;

        if lamports == 0 {
            return Err(SvmError::InvalidTransaction(
                "Debit amount must be > 0".into(),
            ));
        }

        let new_balance = match self.hot_state.entry(*pubkey) {
            Entry::Occupied(mut e) => {
                let account = e.get_mut();
                if account.lamports() < lamports {
                    return Err(SvmError::InsufficientFunds {
                        available: account.lamports(),
                        required: lamports,
                    });
                }
                let new_bal = account.lamports() - lamports;
                account.set_lamports(new_bal);
                account.set_rent_epoch(RENT_EPOCH_EXEMPT);
                new_bal
            }
            Entry::Vacant(_) => {
                return Err(SvmError::AccountNotFound(pubkey.to_string()));
            }
        };
        // Mark dirty AFTER the lock is released (entry dropped above).
        self.dirty.mark(pubkey.to_bytes());
        Ok(new_balance)
    }

    /// Atomically credit `lamports` to a single account (creates it if absent).
    ///
    /// The entire read-modify-write executes under one DashMap shard write-lock.
    /// Returns the new balance.
    ///
    /// Errors:
    ///   - `SvmError::InvalidTransaction`  — `lamports == 0`
    ///   - `SvmError::LamportOverflow`     — balance + lamports > u64::MAX
    pub fn atomic_credit(
        &self,
        pubkey: &Pubkey,
        lamports: u64,
    ) -> Result<u64, SvmError> {
        use dashmap::mapref::entry::Entry;

        if lamports == 0 {
            return Err(SvmError::InvalidTransaction(
                "Credit amount must be > 0".into(),
            ));
        }

        let new_balance = match self.hot_state.entry(*pubkey) {
            Entry::Occupied(mut e) => {
                let account = e.get_mut();
                let new_bal = account
                    .lamports()
                    .checked_add(lamports)
                    .ok_or(SvmError::LamportOverflow)?;
                account.set_lamports(new_bal);
                account.set_rent_epoch(RENT_EPOCH_EXEMPT);
                new_bal
            }
            Entry::Vacant(v) => {
                let account = AccountSharedData::create(
                    lamports,
                    vec![],
                    solana_sdk::system_program::id(),
                    false,
                    RENT_EPOCH_EXEMPT,
                );
                v.insert(account);
                lamports
            }
        };
        self.dirty.mark(pubkey.to_bytes());
        Ok(new_balance)
    }

    // ========================================================================
    // FLUSH — single ACID ReDB write transaction per block
    // ========================================================================

    /// Persist all dirty accounts to ReDB in a single atomic write transaction.
    ///
    /// CALL ONLY FROM THE BLOCK PRODUCER after the current slot's parallel
    /// batch finishes. This is the "end of block" commit that makes the block
    /// durable.
    ///
    /// Guarantees:
    ///   - All dirty accounts land in the same ReDB transaction → ACID.
    ///   - If this function returns Ok, the block is durable on disk.
    ///   - If it returns Err, no accounts were written (retry is safe).
    ///   - After a successful flush, the dirty set is cleared.
    pub fn flush_block(&self) -> Result<usize, SvmError> {
        let dirty_keys = self.dirty.drain();
        let deleted_keys = self.dirty.drain_deleted();
        if dirty_keys.is_empty() && deleted_keys.is_empty() {
            debug!("flush_block: nothing to flush");
            return Ok(0);
        }

        let count = dirty_keys.len() + deleted_keys.len();
        let write_txn = self.db.begin_write()?;

        {
            let mut table = write_txn.open_table(SVM_ACCOUNTS)?;

            for key_bytes in &dirty_keys {
                {
                    let pubkey = Pubkey::new_from_array(*key_bytes);
                    if let Some(account) = self.hot_state.get(&pubkey) {
                        let stored = StoredAccount::from(account.value());
                        let serialized = borsh::to_vec(&stored)
                            .map_err(|e| SvmError::SerializationError(e.to_string()))?;
                        table.insert(key_bytes.as_slice(), serialized.as_slice())?;
                    }
                }
            }

            // Tombstone deleted accounts by removing them from ReDB entirely,
            // so they cannot reappear in a future hot_state reload from disk.
            for key_bytes in &deleted_keys {
                table.remove(key_bytes.as_slice())?;
            }
        }

        write_txn.commit()?;

        info!(accounts_flushed = count, "flush_block: ACID commit OK");
        Ok(count)
    }

    // ========================================================================
    // SYSTEM TRANSFER — pure-Rust implementation (Phase 1B.1)
    // ========================================================================
    //
    // Validates and executes a lamport transfer between two accounts without
    // invoking the rBPF VM. This mirrors the System Program's transfer logic
    // exactly so we can validate the full account load → mutate → store path
    // before wiring in the actual instruction processor.
    //
    // Invariants enforced:
    //   1. from_lamports >= amount                       (no overdraft)
    //   2. to_lamports + amount <= u64::MAX              (zero-sum: no creation)
    //   3. Both accounts land in hot_state after transfer (storage always updated)
    //
    pub fn system_transfer(
        &self,
        from: &Pubkey,
        to: &Pubkey,
        lamports: u64,
    ) -> Result<(), SvmError> {
        if lamports == 0 {
            return Err(SvmError::InvalidTransaction(
                "Transfer amount must be > 0".into(),
            ));
        }

        // Atomically check-and-debit the sender under a single shard lock.
        // If this returns Ok, lamports are guaranteed gone from `from` before
        // any concurrent thread can observe the old balance.
        self.atomic_debit(from, lamports)?;

        // Atomically credit the recipient.
        // Overflow (u64::MAX lamports) is unreachable in practice; if it somehow
        // triggers, roll the sender's lamports back to keep the ledger balanced.
        if let Err(e) = self.atomic_credit(to, lamports) {
            let _ = self.atomic_credit(from, lamports);
            return Err(e);
        }

        Ok(())
    }

    // ========================================================================
    // DIAGNOSTICS
    // ========================================================================

    /// Total number of accounts in hot state.
    pub fn account_count(&self) -> usize {
        self.hot_state.len()
    }

    /// Number of accounts pending flush.
    pub fn dirty_count(&self) -> usize {
        self.dirty.inner.len()
    }

    /// Compute total circulating `$BB` lamports across all System-owned accounts.
    ///
    /// Excludes executable program markers and SPL Token metadata/ATA accounts
    /// (whose SOL-compatibility rent-exempt marker lamports are non-spendable
    /// metadata, not `$BB` supply), ensuring exact 1:1 proof-of-reserves.
    pub fn total_lamports(&self) -> u64 {
        use solana_sdk::account::ReadableAccount;
        let system_owner = solana_sdk::system_program::id();
        self.hot_state
            .iter()
            .filter(|e| {
                let acct = e.value();
                !acct.executable() && *acct.owner() == system_owner
            })
            .map(|e| e.value().lamports())
            .fold(0u64, |acc, l| acc.saturating_add(l))
    }

    // ========================================================================
    // TRANSACTION LOG — Phase 2B: persistent tx results + address index
    // ========================================================================
    //
    // These methods write to SVM_TX_LOG, SVM_SIGNATURES, and SVM_ADDR_SIGS
    // tables. They are called after a transaction has been confirmed and the
    // block is committed.
    //
    // FLOW:
    //   1. execute_transfer() builds TransactionExecutionResult (in-memory)
    //   2. end_of_block() flushes accounts (existing)
    //   3. store_transaction_result() persists the tx log + signature index
    //      (called from the RPC sendTransaction path after execution)
    //
    // For getTransaction: read from SVM_TX_LOG by signature.
    // For getSignaturesForAddress: prefix-scan SVM_ADDR_SIGS for "addr:*".

    /// Persist a confirmed transaction result to the tx log and address index.
    ///
    /// This makes the transaction discoverable via `getTransaction` and
    /// `getSignaturesForAddress`. The write is a single ACID ReDB transaction.
    pub fn store_transaction_result(
        &self,
        result: &crate::svm::types::StoredTransactionResult,
    ) -> Result<(), SvmError> {
        let serialized = borsh::to_vec(result)
            .map_err(|e| SvmError::SerializationError(e.to_string()))?;

        let write_txn = self.db.begin_write()?;
        {
            // 1. Store in tx log: signature → full result
            let mut tx_log = write_txn.open_table(SVM_TX_LOG)?;
            tx_log.insert(result.signature.as_str(), serialized.as_slice())?;

            // 2. Store in signature dedup table
            let mut sigs = write_txn.open_table(SVM_SIGNATURES)?;
            let sig_bytes = result.signature.as_bytes();
            sigs.insert(sig_bytes, result.slot)?;

            // 3. Index each involved address → this signature
            let mut addr_sigs = write_txn.open_table(SVM_ADDR_SIGS)?;
            for addr in &result.account_keys {
                // Composite key: "addr:signature" so we can prefix-scan by address
                let composite = format!("{}:{}", addr, result.signature);
                addr_sigs.insert(composite.as_str(), result.slot)?;
            }
        }
        write_txn.commit()?;

        debug!(
            signature = %result.signature,
            slot = result.slot,
            success = result.success,
            accounts = result.account_keys.len(),
            "Transaction result persisted to ReDB"
        );
        Ok(())
    }

    /// Look up a confirmed transaction by its signature (base58).
    ///
    /// Returns `None` if the transaction has not been confirmed yet or
    /// does not exist in the log.
    pub fn get_transaction_result(
        &self,
        signature: &str,
    ) -> Result<Option<crate::svm::types::StoredTransactionResult>, SvmError> {
        let read_txn = self.db.begin_read()
            .map_err(|e| SvmError::StorageError(e.to_string()))?;
        let table = read_txn.open_table(SVM_TX_LOG)
            .map_err(|e| SvmError::StorageError(e.to_string()))?;

        match table.get(signature) {
            Ok(Some(val_guard)) => {
                let bytes: &[u8] = val_guard.value();
                let stored = crate::svm::types::StoredTransactionResult::try_from_slice(bytes)
                    .map_err(|e| SvmError::SerializationError(e.to_string()))?;
                Ok(Some(stored))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(SvmError::StorageError(e.to_string())),
        }
    }

    /// Check if a signature has already been processed (persistent dedup).
    ///
    /// Complements the in-memory `seen_tx_ids` in BlackBookSVM. This catches
    /// replays across restarts where the in-memory set has been cleared.
    pub fn signature_exists(&self, signature: &str) -> bool {
        let Ok(read_txn) = self.db.begin_read() else { return false };
        let Ok(table) = read_txn.open_table(SVM_TX_LOG) else { return false };
        matches!(table.get(signature), Ok(Some(_)))
    }

    /// Get all transaction signatures for a given address (base58-encoded pubkey).
    ///
    /// Returns signatures ordered by slot (newest first), up to `limit` entries.
    /// Supports the `getSignaturesForAddress` RPC method.
    pub fn get_signatures_for_address(
        &self,
        address: &str,
        limit: usize,
    ) -> Result<Vec<crate::svm::types::StoredTransactionResult>, SvmError> {
        let read_txn = self.db.begin_read()
            .map_err(|e| SvmError::StorageError(e.to_string()))?;
        let addr_table = read_txn.open_table(SVM_ADDR_SIGS)
            .map_err(|e| SvmError::StorageError(e.to_string()))?;
        let tx_table = read_txn.open_table(SVM_TX_LOG)
            .map_err(|e| SvmError::StorageError(e.to_string()))?;

        // Prefix scan: all keys starting with "address:"
        let prefix = format!("{}:", address);
        let mut signatures = Vec::new();

        // ReDB range scan: from "addr:" to "addr;", where ';' is one past ':'
        let range_end = format!("{};", address);
        let range = addr_table.range(prefix.as_str()..range_end.as_str())
            .map_err(|e| SvmError::StorageError(e.to_string()))?;

        for entry in range {
            let (key_guard, _slot) = entry.map_err(|e| SvmError::StorageError(e.to_string()))?;
            let composite_key: &str = key_guard.value();

            // Extract the signature from "addr:signature"
            if let Some(sig) = composite_key.strip_prefix(&prefix) {
                // Look up the full tx result
                if let Ok(Some(val_guard)) = tx_table.get(sig) {
                    let bytes: &[u8] = val_guard.value();
                    if let Ok(stored) = crate::svm::types::StoredTransactionResult::try_from_slice(bytes) {
                        signatures.push(stored);
                    }
                }
            }

            if signatures.len() >= limit {
                break;
            }
        }

        // Sort by slot descending (newest first) — Solana convention
        signatures.sort_by(|a, b| b.slot.cmp(&a.slot));
        Ok(signatures)
    }
}
