#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use duckdb_forensics::verify::{VerifyLimits, verify_path_with_limits};
use duckdb_format::{BLOCK_START, duckdb_checksum};
use duckdb_report::verify::{MetaChainStatus, VerifyReport, VerifyStatus};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const NORMAL: &[u8] = include_bytes!("fixtures/normal.duckdb");
const SCHEMA: &str = include_str!("../../../schemas/verify-report.schema.json");
const MANIFEST: &str = include_str!("fixtures/normal.manifest.json");
const ALLOC: usize = 262_144;

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_duckdb-forensics")
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn fixture(directory: &TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = directory.path().join(name);
    fs::write(&path, bytes).expect("write fixture");
    path
}

fn run(path: &Path, extra: &[&str]) -> Output {
    let before = sha256(&fs::read(path).expect("read evidence"));
    let output = Command::new(binary())
        .arg("verify")
        .arg(path)
        .args(extra)
        .output()
        .expect("run verify");
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("panicked"),
        "verify panicked"
    );
    assert_eq!(before, sha256(&fs::read(path).expect("reread evidence")));
    output
}

fn run_json(path: &Path, blocks: bool) -> (VerifyReport, String) {
    let mut args = vec!["--format", "json"];
    if blocks {
        args.push("--blocks");
    }
    let output = run(path, &args);
    assert!(
        output.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 JSON");
    let report = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("invalid verify JSON: {error}\n{stdout}"));
    (report, stdout)
}

fn repair_block_checksum(bytes: &mut [u8], block_id: usize) {
    let offset = BLOCK_START as usize + block_id * ALLOC;
    let checksum = duckdb_checksum(&bytes[offset + 8..offset + ALLOC]);
    bytes[offset..offset + 8].copy_from_slice(&checksum.to_le_bytes());
}

fn repair_header_checksum(bytes: &mut [u8], page_offset: usize) {
    let checksum = duckdb_checksum(&bytes[page_offset + 8..page_offset + 4096]);
    bytes[page_offset..page_offset + 8].copy_from_slice(&checksum.to_le_bytes());
}

#[test]
fn official_fixture_full_scan_verifies_blocks_and_meta_chains() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = fixture(&directory, "normal.duckdb", NORMAL);
    let (report, json) = run_json(&path, true);
    assert_eq!(report.status, VerifyStatus::Complete);
    assert_eq!(report.selected_header.expect("selected").block_count, 2);
    assert_eq!(report.blocks.physical_blocks_scanned, 2);
    assert_eq!(report.blocks.valid_checksums, 2);
    assert_eq!(report.blocks.checksum_mismatches, 0);
    assert_eq!(report.meta_chains.len(), 2);
    assert!(
        report
            .meta_chains
            .iter()
            .all(|chain| chain.status == MetaChainStatus::Terminated)
    );
    let manifest: Value = serde_json::from_str(MANIFEST).expect("fixture manifest");
    let expected_blocks = manifest["block_stored_checksums"]
        .as_array()
        .expect("block checksums")
        .len() as u64;
    assert_eq!(report.blocks.valid_checksums, expected_blocks);
    let metadata_size = manifest["metadata_block_size"].as_u64().expect("meta size");
    assert_eq!(report.meta_chains[0].payload_capacity, metadata_size - 8);
    assert_eq!(manifest["metadata_next_pointers"]["meta_block"], u64::MAX);
    assert_eq!(manifest["metadata_next_pointers"]["free_list"], u64::MAX);
    assert!(report.findings.is_empty());
    assert!(!json.to_lowercase().contains("orphan"));
    let schema: Value = serde_json::from_str(SCHEMA).expect("schema JSON");
    assert_eq!(schema["properties"]["schema_version"]["const"], "1");
}

#[test]
fn default_scope_marks_unvisited_blocks_not_checked() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = fixture(&directory, "normal.duckdb", NORMAL);
    let (report, _) = run_json(&path, false);
    assert_eq!(report.blocks.physical_blocks_scanned, 0);
    assert_eq!(report.blocks.metadata_blocks_checked, 1);
    assert!(
        report
            .coverage
            .not_checked
            .iter()
            .any(|area| area.contains("--blocks"))
    );
}

#[test]
fn block_damage_does_not_stop_later_blocks_or_panic() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut bytes = NORMAL.to_vec();
    bytes[BLOCK_START as usize + ALLOC + 100] ^= 1;
    let path = fixture(&directory, "block-damage.duckdb", &bytes);
    let (report, json) = run_json(&path, true);
    assert_eq!(report.status, VerifyStatus::Incomplete);
    assert_eq!(report.blocks.physical_blocks_scanned, 2);
    assert_eq!(report.blocks.checksum_mismatches, 1);
    assert_eq!(report.blocks.valid_checksums, 1);
    assert_eq!(report.meta_chains[0].status, MetaChainStatus::Terminated);
    assert!(!json.to_lowercase().contains("orphan"));
}

#[test]
fn partial_recorded_block_is_truncated_not_checksummed() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = fixture(&directory, "truncated.duckdb", &NORMAL[..NORMAL.len() - 1]);
    let (report, _) = run_json(&path, true);
    assert_eq!(report.blocks.physical_blocks_scanned, 1);
    assert_eq!(report.blocks.truncated_blocks, 1);
    assert!(
        report
            .blocks
            .issues
            .iter()
            .any(|issue| issue.kind == duckdb_report::verify::BlockIssueKind::TruncatedBlock)
    );
}

#[test]
fn extra_data_is_classified_without_orphan_or_corruption_verdict() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut bytes = NORMAL.to_vec();
    bytes.extend([7; 17]);
    let path = fixture(&directory, "tail.duckdb", &bytes);
    let (report, _) = run_json(&path, false);
    assert_eq!(report.trailing_data.residual_bytes, 17);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == "trailing_data")
    );
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.code != "checksum_mismatch")
    );
}

#[test]
fn self_cycle_and_multi_node_cycle_are_bounded() {
    for multi_node in [false, true] {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut bytes = NORMAL.to_vec();
        let root = BLOCK_START as usize + 8;
        let next = if multi_node { 1_u64 << 56 } else { 0 };
        bytes[root..root + 8].copy_from_slice(&next.to_le_bytes());
        if multi_node {
            let second = root + 4088;
            bytes[second..second + 8].copy_from_slice(&0_u64.to_le_bytes());
        }
        repair_block_checksum(&mut bytes, 0);
        let path = fixture(&directory, "cycle.duckdb", &bytes);
        let (report, _) = run_json(&path, false);
        assert_eq!(report.meta_chains[0].status, MetaChainStatus::Cycle);
        assert_eq!(
            report.meta_chains[0].visited_nodes,
            if multi_node { 2 } else { 1 }
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "meta_block_cycle")
        );
    }
}

#[test]
fn out_of_bounds_meta_pointer_is_an_isolated_finding() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut bytes = NORMAL.to_vec();
    bytes[4096 + 16..4096 + 24].copy_from_slice(&99_u64.to_le_bytes());
    repair_header_checksum(&mut bytes, 4096);
    let path = fixture(&directory, "bad-root.duckdb", &bytes);
    let (report, _) = run_json(&path, false);
    assert_eq!(
        report.meta_chains[0].status,
        MetaChainStatus::InvalidPointer
    );
    assert_eq!(report.blocks.out_of_bounds_references, 1);
    assert_eq!(report.meta_chains[1].status, MetaChainStatus::Terminated);
}

#[test]
fn shared_blocks_across_chains_are_not_cycles_or_corruption() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut bytes = NORMAL.to_vec();
    bytes[4096 + 24..4096 + 32].copy_from_slice(&0_u64.to_le_bytes());
    repair_header_checksum(&mut bytes, 4096);
    let path = fixture(&directory, "shared.duckdb", &bytes);
    let (report, _) = run_json(&path, false);
    assert!(
        report
            .meta_chains
            .iter()
            .all(|chain| chain.status == MetaChainStatus::Terminated)
    );
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.code != "meta_block_cycle")
    );
}

#[test]
fn encrypted_regions_are_unsupported_not_plaintext_mismatches() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut bytes = NORMAL.to_vec();
    bytes[20..28].copy_from_slice(&1_u64.to_le_bytes());
    repair_header_checksum(&mut bytes, 0);
    let path = fixture(&directory, "encrypted.duckdb", &bytes);
    let (report, _) = run_json(&path, true);
    assert_eq!(report.status, VerifyStatus::Unsupported);
    assert!(report.selected_header.is_none());
    assert_eq!(report.blocks.checksum_mismatches, 0);
    assert!(!report.coverage.unsupported.is_empty());
}

#[test]
fn meta_node_budget_is_not_a_corruption_verdict() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = fixture(&directory, "normal.duckdb", NORMAL);
    let report = verify_path_with_limits(
        &path,
        false,
        VerifyLimits {
            max_meta_nodes: 0,
            ..VerifyLimits::default()
        },
    )
    .expect("limited verification");
    assert_eq!(report.status, VerifyStatus::ResourceLimitReached);
    assert!(
        report
            .meta_chains
            .iter()
            .all(|chain| chain.status == MetaChainStatus::ResourceLimitReached)
    );
}

#[test]
fn complete_blocks_beyond_count_are_not_orphans() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut bytes = NORMAL.to_vec();
    bytes.extend(vec![0; ALLOC]);
    let path = fixture(&directory, "extra-block.duckdb", &bytes);
    let (report, json) = run_json(&path, false);
    assert_eq!(report.blocks.complete_blocks_beyond_header_count, 1);
    assert_eq!(report.blocks.trailing_bytes, 0);
    assert_eq!(report.blocks.checksum_mismatches, 0);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.code == "beyond_header_block_count")
    );
    assert!(!json.to_lowercase().contains("orphan"));
}

#[test]
fn failed_meta_block_checksum_prevents_trusting_next_pointer() {
    let directory = tempfile::tempdir().expect("tempdir");
    let mut bytes = NORMAL.to_vec();
    bytes[BLOCK_START as usize + 100] ^= 1;
    let path = fixture(&directory, "bad-meta-block.duckdb", &bytes);
    let (report, _) = run_json(&path, false);
    assert!(
        report
            .meta_chains
            .iter()
            .all(|chain| chain.status == MetaChainStatus::ChecksumUnavailable)
    );
    assert!(
        report
            .meta_chains
            .iter()
            .all(|chain| chain.verified_nodes == 0)
    );
}

#[test]
fn text_output_contains_coverage_and_no_health_claim() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = fixture(&directory, "normal.duckdb", NORMAL);
    let output = run(&path, &["--format", "text"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("UTF-8 text");
    for required in [
        "Block Verification",
        "Meta Block Chains",
        "Not checked",
        "Unsupported",
        "Unavailable",
    ] {
        assert!(text.contains(required), "missing {required}");
    }
    assert!(!text.to_lowercase().contains("healthy"));
}

#[test]
fn coverage_only_counts_checks_that_ran() {
    let directory = tempfile::tempdir().unwrap();
    for size in [3, 103, 4096, 4100] {
        let path = fixture(&directory, "short.duckdb", &NORMAL[..size]);
        let (report, _) = run_json(&path, false);
        assert_eq!(
            report.coverage.integrity_checked_bytes,
            if size < 4096 { 0 } else { 4088 }
        );
        assert_eq!(
            report
                .coverage
                .checked
                .iter()
                .any(|v| v == "main_header.checksum"),
            size >= 4096
        );
        assert!(
            !report
                .coverage
                .checked
                .iter()
                .any(|v| v.contains("geometry")
                    || (v.contains("database_header") && v.contains("checksum")))
        );
    }
}

#[test]
fn corruption_exit_is_opt_in_and_preserves_json() {
    let directory = tempfile::tempdir().unwrap();
    for (input, code) in [(NORMAL, 0), (&NORMAL[..103], 1)] {
        let path = fixture(&directory, "exit.duckdb", input);
        let default = run(&path, &["--format", "json"]);
        let strict = run(&path, &["--format", "json", "--fail-on", "corruption"]);
        assert!(default.status.success());
        assert_eq!(strict.status.code(), Some(code));
        assert_eq!(default.stdout, strict.stdout);
    }
}

#[test]
fn diagnose_writes_a_new_offline_report_only() {
    let dir = tempfile::tempdir().unwrap();
    let db = fixture(&dir, "data.duckdb", NORMAL);
    let wal = dir.path().join("data.duckdb.wal");
    let html = dir.path().join("report.html");
    let run = |output: &Path| {
        Command::new(binary())
            .arg("diagnose")
            .arg(&db)
            .args(["--format", "html", "--output"])
            .arg(output)
            .output()
            .unwrap()
    };
    assert!(!run(&wal).status.success());
    assert!(!wal.exists());
    assert!(run(&html).status.success());
    let bytes = fs::read_to_string(&html).unwrap();
    assert!(bytes.starts_with("<!doctype html>") && bytes.contains("Database diagnostics"));
    assert!(!run(&html).status.success());
    assert_eq!(fs::read_to_string(&html).unwrap(), bytes);
    assert_eq!(fs::read(db).unwrap(), NORMAL);
}

#[test]
fn native_catalog_is_opt_in_and_requires_valid_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let path = fixture(&dir, "data.duckdb", NORMAL);
    let inspect = |extra: &[&str]| {
        let before = fs::read(&path).unwrap();
        let out = Command::new(binary())
            .arg("diagnose")
            .arg(&path)
            .args(["--format", "json"])
            .args(extra)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(fs::read(&path).unwrap(), before);
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    assert!(inspect(&[]).get("catalog").is_none());
    let catalog = &inspect(&["--catalog"])["catalog"];
    assert_eq!(catalog["status"], "decoded");
    let table = &catalog["objects"][1];
    assert_eq!(table["name"], "fixture");
    assert_eq!(table["offset"], 12336);
    assert_eq!(table["columns"][1]["name"], "label");
    assert_eq!(table["declared_rows"], 2);
    let mut bytes = NORMAL.to_vec();
    bytes[12338] = 3;
    fs::write(&path, &bytes).unwrap();
    let unavailable = &inspect(&["--catalog"])["catalog"];
    assert_eq!(unavailable["status"], "unavailable");
    assert_eq!(unavailable["objects"].as_array().unwrap().len(), 0);
    repair_block_checksum(&mut bytes, 0);
    fs::write(&path, &bytes).unwrap();
    let partial = &inspect(&["--catalog"])["catalog"];
    assert_eq!(partial["status"], "unsupported_shape");
    assert_eq!(partial["objects"].as_array().unwrap().len(), 1);
    assert_eq!(partial["stop_offset"], 12339);
}

#[test]
fn native_mapping_locates_shared_damage_without_engine_or_writes() {
    let dir = tempfile::tempdir().unwrap();
    let mut bytes = NORMAL.to_vec();
    bytes[BLOCK_START as usize + ALLOC + 90] ^= 1;
    let path = fixture(&dir, "shared.duckdb", &bytes);
    let output = Command::new(binary())
        .arg("diagnose")
        .arg(&path)
        .args([
            "--native-blocks",
            "--format",
            "json",
            "--fail-on",
            "corruption",
        ])
        .env("PATH", "")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["mapping"], "native_checkpoint");
    let segments = report["segments"].as_array().unwrap();
    assert_eq!(segments.len(), 2);
    for (i, s) in segments.iter().enumerate() {
        assert_eq!(s["block_id"], 1);
        assert_eq!(s["column_name"], ["id", "label"][i]);
        assert_eq!(s["file_offset"], 274440 + i * 8);
        assert_eq!(s["block_offset"], i * 8);
        assert_eq!(s["row_group_start"], 0);
        assert_eq!(s["issue_observed"], true);
    }
    assert!(!String::from_utf8(output.stdout).unwrap().contains("alpha"));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    let conflict = Command::new(binary())
        .arg("diagnose")
        .arg(path)
        .args(["--native-blocks", "--map-blocks", "absent"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
}

#[test]
fn malformed_storage_with_repaired_checksum_never_publishes_half_a_table() {
    use duckdb_forensics::diagnose::diagnose_native;
    let dir = tempfile::tempdir().unwrap();
    // Second column: block beyond EOF, row count mismatch, unsupported codec.
    // Then an invalid column sub-block offset and an inflated group count.
    for (at, value) in [(16507, 2), (16502, 3), (16515, 99), (16952, 1), (16922, 3)] {
        let mut bytes = NORMAL.to_vec();
        bytes[at] = value;
        repair_block_checksum(&mut bytes, 0);
        let path = fixture(&dir, "bad.duckdb", &bytes);
        let report = diagnose_native(&path).unwrap();
        assert_eq!(report.mapping, "native_partial", "offset {at}");
        assert!(report.segments.is_empty());
        assert_eq!(report.catalog.unwrap().status, "decoded");
        assert!(
            report
                .unknowns
                .iter()
                .any(|u| u.code.starts_with("native_"))
        );
    }
    let mut bytes = NORMAL.to_vec();
    bytes[16507] ^= 1;
    let report = diagnose_native(&fixture(&dir, "checksum.duckdb", &bytes)).unwrap();
    assert_eq!(report.mapping, "unavailable");
    assert!(report.segments.is_empty());
}

#[test]
fn native_html_marks_shared_damage_and_escapes_identifiers() {
    let dir = tempfile::tempdir().unwrap();
    let mut data = NORMAL.to_vec();
    data[12304 + 141..12304 + 146].copy_from_slice(b"<img>");
    repair_block_checksum(&mut data, 0);
    data.truncate(BLOCK_START as usize + ALLOC);
    let path = fixture(&dir, "short.duckdb", &data);
    let diagnosis = duckdb_forensics::diagnose::diagnose_native(&path).unwrap();
    assert_eq!(diagnosis.segments.len(), 2);
    assert!(diagnosis.segments.iter().all(|s| s.issue_observed));
    let html = diagnosis.html();
    assert!(html.contains("2 of 2 mapped segments"));
    assert!(html.contains("&lt;img&gt;"));
    assert!(!html.contains("<img>"));
}
