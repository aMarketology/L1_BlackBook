//! Strictly read-only ReDB snapshot auditor for BlackBook L1 (`dev.redb`).
//!
//! Copies the source `.redb` file to a temporary snapshot path FIRST so it
//! NEVER acquires a lock on or mutates the live `BlackBookL1` database, then
//! opens only the snapshot in a `begin_read()` transaction, measures every
//! table's row count, key/value byte totals, B-tree page stats, and `blocks`
//! `tx_count == 0` vs `tx_count > 0` breakdown, and deletes the temporary copy.

use redb::{
    Database, MultimapTableHandle, ReadableTable, ReadableTableMetadata, TableDefinition,
    TableHandle,
};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Deserialize)]
struct BlockProbe {
    #[allow(dead_code)]
    slot: u64,
    tx_count: u32,
}

#[derive(Debug)]
struct AuditRow {
    name: String,
    rows: u64,
    key_bytes: u64,
    val_bytes: u64,
    stored_bytes: u64,
    metadata_bytes: u64,
    fragmented_bytes: u64,
    leaf_pages: u64,
    branch_pages: u64,
    tree_height: u32,
}

impl AuditRow {
    fn total_btree_bytes(&self) -> u64 {
        self.stored_bytes + self.metadata_bytes + self.fragmented_bytes
    }
}

fn stats_tuple(stats: &redb::TableStats) -> (u64, u64, u64, u64, u64, u32) {
    (
        stats.stored_bytes() as u64,
        stats.metadata_bytes() as u64,
        stats.fragmented_bytes() as u64,
        stats.leaf_pages() as u64,
        stats.branch_pages() as u64,
        stats.tree_height(),
    )
}

fn audit_u64_bytes(rtxn: &redb::ReadTransaction, name: &'static str) -> Option<AuditRow> {
    let def: TableDefinition<u64, &[u8]> = TableDefinition::new(name);
    let tbl = rtxn.open_table(def).ok()?;
    let rows = tbl.len().unwrap_or(0);
    let (stored_bytes, metadata_bytes, fragmented_bytes, leaf_pages, branch_pages, tree_height) =
        tbl.stats().map(|s| stats_tuple(&s)).unwrap_or_default();
    let mut key_bytes = 0u64;
    let mut val_bytes = 0u64;
    if let Ok(iter) = tbl.iter() {
        for item in iter.flatten() {
            key_bytes += 8;
            val_bytes += item.1.value().len() as u64;
        }
    }
    Some(AuditRow {
        name: name.to_string(),
        rows,
        key_bytes,
        val_bytes,
        stored_bytes,
        metadata_bytes,
        fragmented_bytes,
        leaf_pages,
        branch_pages,
        tree_height,
    })
}

fn audit_str_bytes(rtxn: &redb::ReadTransaction, name: &'static str) -> Option<AuditRow> {
    let def: TableDefinition<&str, &[u8]> = TableDefinition::new(name);
    let tbl = rtxn.open_table(def).ok()?;
    let rows = tbl.len().unwrap_or(0);
    let (stored_bytes, metadata_bytes, fragmented_bytes, leaf_pages, branch_pages, tree_height) =
        tbl.stats().map(|s| stats_tuple(&s)).unwrap_or_default();
    let mut key_bytes = 0u64;
    let mut val_bytes = 0u64;
    if let Ok(iter) = tbl.iter() {
        for item in iter.flatten() {
            key_bytes += item.0.value().len() as u64;
            val_bytes += item.1.value().len() as u64;
        }
    }
    Some(AuditRow {
        name: name.to_string(),
        rows,
        key_bytes,
        val_bytes,
        stored_bytes,
        metadata_bytes,
        fragmented_bytes,
        leaf_pages,
        branch_pages,
        tree_height,
    })
}

fn audit_str_str(rtxn: &redb::ReadTransaction, name: &'static str) -> Option<AuditRow> {
    let def: TableDefinition<&str, &str> = TableDefinition::new(name);
    let tbl = rtxn.open_table(def).ok()?;
    let rows = tbl.len().unwrap_or(0);
    let (stored_bytes, metadata_bytes, fragmented_bytes, leaf_pages, branch_pages, tree_height) =
        tbl.stats().map(|s| stats_tuple(&s)).unwrap_or_default();
    let mut key_bytes = 0u64;
    let mut val_bytes = 0u64;
    if let Ok(iter) = tbl.iter() {
        for item in iter.flatten() {
            key_bytes += item.0.value().len() as u64;
            val_bytes += item.1.value().len() as u64;
        }
    }
    Some(AuditRow {
        name: name.to_string(),
        rows,
        key_bytes,
        val_bytes,
        stored_bytes,
        metadata_bytes,
        fragmented_bytes,
        leaf_pages,
        branch_pages,
        tree_height,
    })
}

fn audit_str_u64(rtxn: &redb::ReadTransaction, name: &'static str) -> Option<AuditRow> {
    let def: TableDefinition<&str, u64> = TableDefinition::new(name);
    let tbl = rtxn.open_table(def).ok()?;
    let rows = tbl.len().unwrap_or(0);
    let (stored_bytes, metadata_bytes, fragmented_bytes, leaf_pages, branch_pages, tree_height) =
        tbl.stats().map(|s| stats_tuple(&s)).unwrap_or_default();
    let mut key_bytes = 0u64;
    let mut val_bytes = 0u64;
    if let Ok(iter) = tbl.iter() {
        for item in iter.flatten() {
            key_bytes += item.0.value().len() as u64;
            val_bytes += 8;
        }
    }
    Some(AuditRow {
        name: name.to_string(),
        rows,
        key_bytes,
        val_bytes,
        stored_bytes,
        metadata_bytes,
        fragmented_bytes,
        leaf_pages,
        branch_pages,
        tree_height,
    })
}

fn audit_str_f64(rtxn: &redb::ReadTransaction, name: &'static str) -> Option<AuditRow> {
    let def: TableDefinition<&str, f64> = TableDefinition::new(name);
    let tbl = rtxn.open_table(def).ok()?;
    let rows = tbl.len().unwrap_or(0);
    let (stored_bytes, metadata_bytes, fragmented_bytes, leaf_pages, branch_pages, tree_height) =
        tbl.stats().map(|s| stats_tuple(&s)).unwrap_or_default();
    let mut key_bytes = 0u64;
    let mut val_bytes = 0u64;
    if let Ok(iter) = tbl.iter() {
        for item in iter.flatten() {
            key_bytes += item.0.value().len() as u64;
            val_bytes += 8;
        }
    }
    Some(AuditRow {
        name: name.to_string(),
        rows,
        key_bytes,
        val_bytes,
        stored_bytes,
        metadata_bytes,
        fragmented_bytes,
        leaf_pages,
        branch_pages,
        tree_height,
    })
}

fn audit_bytes_bytes(rtxn: &redb::ReadTransaction, name: &'static str) -> Option<AuditRow> {
    let def: TableDefinition<&[u8], &[u8]> = TableDefinition::new(name);
    let tbl = rtxn.open_table(def).ok()?;
    let rows = tbl.len().unwrap_or(0);
    let (stored_bytes, metadata_bytes, fragmented_bytes, leaf_pages, branch_pages, tree_height) =
        tbl.stats().map(|s| stats_tuple(&s)).unwrap_or_default();
    let mut key_bytes = 0u64;
    let mut val_bytes = 0u64;
    if let Ok(iter) = tbl.iter() {
        for item in iter.flatten() {
            key_bytes += item.0.value().len() as u64;
            val_bytes += item.1.value().len() as u64;
        }
    }
    Some(AuditRow {
        name: name.to_string(),
        rows,
        key_bytes,
        val_bytes,
        stored_bytes,
        metadata_bytes,
        fragmented_bytes,
        leaf_pages,
        branch_pages,
        tree_height,
    })
}

fn audit_bytes_u64(rtxn: &redb::ReadTransaction, name: &'static str) -> Option<AuditRow> {
    let def: TableDefinition<&[u8], u64> = TableDefinition::new(name);
    let tbl = rtxn.open_table(def).ok()?;
    let rows = tbl.len().unwrap_or(0);
    let (stored_bytes, metadata_bytes, fragmented_bytes, leaf_pages, branch_pages, tree_height) =
        tbl.stats().map(|s| stats_tuple(&s)).unwrap_or_default();
    let mut key_bytes = 0u64;
    let mut val_bytes = 0u64;
    if let Ok(iter) = tbl.iter() {
        for item in iter.flatten() {
            key_bytes += item.0.value().len() as u64;
            val_bytes += 8;
        }
    }
    Some(AuditRow {
        name: name.to_string(),
        rows,
        key_bytes,
        val_bytes,
        stored_bytes,
        metadata_bytes,
        fragmented_bytes,
        leaf_pages,
        branch_pages,
        tree_height,
    })
}

fn audit_merkle_nodes(rtxn: &redb::ReadTransaction) -> Option<AuditRow> {
    let def: TableDefinition<(u64, &[u8]), &[u8]> = TableDefinition::new("merkle_nodes");
    let tbl = rtxn.open_table(def).ok()?;
    let rows = tbl.len().unwrap_or(0);
    let (stored_bytes, metadata_bytes, fragmented_bytes, leaf_pages, branch_pages, tree_height) =
        tbl.stats().map(|s| stats_tuple(&s)).unwrap_or_default();
    let mut key_bytes = 0u64;
    let mut val_bytes = 0u64;
    if let Ok(iter) = tbl.iter() {
        for item in iter.flatten() {
            let (_, path) = item.0.value();
            key_bytes += 8 + path.len() as u64;
            val_bytes += item.1.value().len() as u64;
        }
    }
    Some(AuditRow {
        name: "merkle_nodes".to_string(),
        rows,
        key_bytes,
        val_bytes,
        stored_bytes,
        metadata_bytes,
        fragmented_bytes,
        leaf_pages,
        branch_pages,
        tree_height,
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let src_path = PathBuf::from(
        args.get(1)
            .cloned()
            .unwrap_or_else(|| "blockchain_data/dev.redb".to_string()),
    );
    let tmp_path = PathBuf::from(
        args.get(2).cloned().unwrap_or_else(|| {
            std::env::temp_dir()
                .join("blackbook_dev_audit_readonly_snapshot.redb")
                .to_string_lossy()
                .into_owned()
        }),
    );

    if src_path == tmp_path {
        return Err("Refusing to open source DB directly; temp snapshot path must differ".into());
    }

    let src_meta_before = std::fs::metadata(&src_path)?;
    println!(
        "SOURCE_FILE: {} ({} bytes / {:.4} GiB / {:.4} GB)",
        src_path.display(),
        src_meta_before.len(),
        src_meta_before.len() as f64 / (1024.0 * 1024.0 * 1024.0),
        src_meta_before.len() as f64 / 1_000_000_000.0
    );

    let t0 = Instant::now();
    println!("Copying read-only snapshot -> {} ...", tmp_path.display());
    if let Some(parent) = tmp_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let copied_bytes = std::fs::copy(&src_path, &tmp_path)?;
    println!(
        "Snapshot copied ({} bytes in {:.2}s). Opening snapshot read-only...",
        copied_bytes,
        t0.elapsed().as_secs_f64()
    );

    let audit_res = (|| -> Result<(), Box<dyn std::error::Error>> {
        let db = Database::open(&tmp_path)?;
        let rtxn = db.begin_read()?;

        let mut catalog_tables: Vec<String> = Vec::new();
        for th in rtxn.list_tables()? {
            catalog_tables.push(th.name().to_string());
        }
        catalog_tables.sort();
        let mut multimap_tables: Vec<String> = Vec::new();
        for th in rtxn.list_multimap_tables()? {
            multimap_tables.push(th.name().to_string());
        }
        println!("CATALOG_TABLES ({}): {:?}", catalog_tables.len(), catalog_tables);
        println!("MULTIMAP_TABLES ({}): {:?}", multimap_tables.len(), multimap_tables);

        // Audit blocks with empty vs non-empty breakdown in a single pass
        let mut rows: Vec<AuditRow> = Vec::new();
        let mut audited_names: HashSet<String> = HashSet::new();

        // 1. Detailed `blocks` pass
        {
            let def: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks");
            if let Ok(tbl) = rtxn.open_table(def) {
                let len = tbl.len().unwrap_or(0);
                let (
                    stored_bytes,
                    metadata_bytes,
                    fragmented_bytes,
                    leaf_pages,
                    branch_pages,
                    tree_height,
                ) = tbl.stats().map(|s| stats_tuple(&s)).unwrap_or_default();

                let mut key_bytes = 0u64;
                let mut val_bytes = 0u64;
                let mut empty_count = 0u64;
                let mut empty_val_bytes = 0u64;
                let mut nonempty_count = 0u64;
                let mut nonempty_val_bytes = 0u64;
                let mut total_embedded_txs = 0u64;
                let mut parse_err_count = 0u64;
                let mut min_slot: Option<u64> = None;
                let mut max_slot: Option<u64> = None;

                for item in tbl.iter()? {
                    let (k, v) = item?;
                    let slot = k.value();
                    let bytes = v.value();
                    key_bytes += 8;
                    val_bytes += bytes.len() as u64;
                    min_slot = Some(min_slot.map_or(slot, |m| m.min(slot)));
                    max_slot = Some(max_slot.map_or(slot, |m| m.max(slot)));

                    match serde_json::from_slice::<BlockProbe>(bytes) {
                        Ok(bp) => {
                            if bp.tx_count == 0 {
                                empty_count += 1;
                                empty_val_bytes += bytes.len() as u64;
                            } else {
                                nonempty_count += 1;
                                nonempty_val_bytes += bytes.len() as u64;
                                total_embedded_txs += bp.tx_count as u64;
                            }
                        }
                        Err(_) => {
                            parse_err_count += 1;
                        }
                    }
                }

                println!(
                    "BLOCKS_BREAKDOWN: total_rows={} min_slot={:?} max_slot={:?} empty_rows={} empty_val_bytes={} nonempty_rows={} nonempty_val_bytes={} embedded_txs={} parse_errs={}",
                    len, min_slot, max_slot, empty_count, empty_val_bytes, nonempty_count, nonempty_val_bytes, total_embedded_txs, parse_err_count
                );

                audited_names.insert("blocks".to_string());
                rows.push(AuditRow {
                    name: "blocks".to_string(),
                    rows: len,
                    key_bytes,
                    val_bytes,
                    stored_bytes,
                    metadata_bytes,
                    fragmented_bytes,
                    leaf_pages,
                    branch_pages,
                    tree_height,
                });
            }
        }

        // 2. Other u64 -> &[u8] tables
        for name in ["slot_meta", "blockhash_queue", "l5_state_roots"] {
            if let Some(r) = audit_u64_bytes(&rtxn, name) {
                audited_names.insert(r.name.clone());
                rows.push(r);
            }
        }

        // 3. (u64, &[u8]) -> &[u8]
        if let Some(r) = audit_merkle_nodes(&rtxn) {
            audited_names.insert(r.name.clone());
            rows.push(r);
        }

        // 4. &str -> &[u8] tables
        for name in [
            "metadata",
            "transactions",
            "deposit_requests",
            "unattributed_deposits",
            "withdrawals",
            "nft_anchors",
            "rollup_liquidity_locks",
            "oracle_nodes",
            "pending_roots",
            "rollup_state_roots",
            "svm_tx_log",
            "escrow_depositors",
            "escrow_depositors_by_contest",
        ] {
            if let Some(r) = audit_str_bytes(&rtxn, name) {
                audited_names.insert(r.name.clone());
                rows.push(r);
            }
        }

        // 5. &str -> &str tables
        for name in ["processed_bridge_txs"] {
            if let Some(r) = audit_str_str(&rtxn, name) {
                audited_names.insert(r.name.clone());
                rows.push(r);
            }
        }

        // 6. &str -> u64 tables
        for name in [
            "faucet_claims",
            "withdrawal_seq_counter",
            "rollup_total_locked",
            "used_nonces",
            "rollup_consumed_exits",
            "svm_addr_sigs",
        ] {
            if let Some(r) = audit_str_u64(&rtxn, name) {
                audited_names.insert(r.name.clone());
                rows.push(r);
            }
        }

        // 7. &[u8] -> &[u8] tables
        for name in ["svm_accounts", "svm_programs"] {
            if let Some(r) = audit_bytes_bytes(&rtxn, name) {
                audited_names.insert(r.name.clone());
                rows.push(r);
            }
        }

        // 8. &[u8] -> u64 tables
        for name in ["svm_signatures"] {
            if let Some(r) = audit_bytes_u64(&rtxn, name) {
                audited_names.insert(r.name.clone());
                rows.push(r);
            }
        }

        // 9. Possible legacy `accounts` (&str -> f64 or &str -> &[u8])
        if catalog_tables.iter().any(|t| t == "accounts") && !audited_names.contains("accounts") {
            if let Some(r) = audit_str_f64(&rtxn, "accounts") {
                audited_names.insert(r.name.clone());
                rows.push(r);
            } else if let Some(r) = audit_str_bytes(&rtxn, "accounts") {
                audited_names.insert(r.name.clone());
                rows.push(r);
            }
        }

        // Report any untyped catalog tables if any exist
        for t in &catalog_tables {
            if !audited_names.contains(t) {
                println!("UNHANDLED_CATALOG_TABLE: {}", t);
            }
        }

        rows.sort_by(|a, b| b.total_btree_bytes().cmp(&a.total_btree_bytes()));

        let mut sum_rows = 0u64;
        let mut sum_key = 0u64;
        let mut sum_val = 0u64;
        let mut sum_stored = 0u64;
        let mut sum_meta = 0u64;
        let mut sum_frag = 0u64;
        let mut sum_leaf_pages = 0u64;
        let mut sum_branch_pages = 0u64;

        println!("\n=== PER_TABLE_AUDIT ===");
        for r in &rows {
            sum_rows += r.rows;
            sum_key += r.key_bytes;
            sum_val += r.val_bytes;
            sum_stored += r.stored_bytes;
            sum_meta += r.metadata_bytes;
            sum_frag += r.fragmented_bytes;
            sum_leaf_pages += r.leaf_pages;
            sum_branch_pages += r.branch_pages;
            let btree = r.total_btree_bytes();
            let pct = (btree as f64 / copied_bytes as f64) * 100.0;
            println!(
                "TABLE|{}|rows={}|key_B={}|val_B={}|stored_B={}|meta_B={}|frag_B={}|btree_B={}|pct_file={:.4}%|leaf_pages={}|branch_pages={}|height={}",
                r.name,
                r.rows,
                r.key_bytes,
                r.val_bytes,
                r.stored_bytes,
                r.metadata_bytes,
                r.fragmented_bytes,
                btree,
                pct,
                r.leaf_pages,
                r.branch_pages,
                r.tree_height
            );
        }

        let total_table_btree = sum_stored + sum_meta + sum_frag;
        let unallocated_free_region_bytes = copied_bytes.saturating_sub(total_table_btree);
        println!(
            "\nTOTALS|file_B={}|sum_rows={}|sum_key_B={}|sum_val_B={}|sum_stored_B={}|sum_meta_B={}|sum_frag_B={}|sum_table_btree_B={}|leaf_pages={}|branch_pages={}|unallocated_or_freed_region_B={}|unallocated_pct={:.4}%",
            copied_bytes,
            sum_rows,
            sum_key,
            sum_val,
            sum_stored,
            sum_meta,
            sum_frag,
            total_table_btree,
            sum_leaf_pages,
            sum_branch_pages,
            unallocated_free_region_bytes,
            (unallocated_free_region_bytes as f64 / copied_bytes as f64) * 100.0
        );

        Ok(())
    })();

    // Always delete temporary snapshot copy
    if tmp_path.exists() {
        std::fs::remove_file(&tmp_path)?;
        println!("CLEANUP: Deleted temporary snapshot {}", tmp_path.display());
    }

    audit_res
}
