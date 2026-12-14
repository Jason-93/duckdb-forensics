#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use duckdb_report::recovery::{RecoveryPlanReport, RecoveryPlanStatus, WalPairing};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const NORMAL_DB: &[u8] = include_bytes!("fixtures/normal.duckdb");
const NORMAL_WAL: &[u8] = include_bytes!("fixtures/normal.wal");
const SCHEMA: &str = include_str!("../../../schemas/recovery-plan.schema.json");

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_duckdb-forensics")
}

fn paired_wal(iteration: u8) -> Vec<u8> {
    // Field 102 contains sixteen unsigned LEB128 values, including high bytes.
    let mut bytes = NORMAL_WAL[..9].to_vec();
    for &byte in &NORMAL_DB[124..140] {
        bytes.push(byte);
        if byte >= 128 {
            bytes.push(1);
        }
    }
    bytes.extend([103, 0, iteration]);
    bytes.extend(&NORMAL_WAL[28..]);
    bytes
}

fn evidence(directory: &TempDir) -> PathBuf {
    let root = directory.path().join("evidence");
    fs::create_dir(&root).expect("evidence dir");
    fs::write(root.join("evidence.duckdb"), NORMAL_DB).expect("database");
    fs::write(root.join("evidence.duckdb.wal"), paired_wal(1)).expect("WAL");
    root
}

fn snapshot(root: &Path) -> BTreeMap<String, String> {
    fn walk(directory: &Path, root: &Path, output: &mut BTreeMap<String, String>) {
        for entry in fs::read_dir(directory).expect("read evidence dir") {
            let entry = entry.expect("directory entry");
            let path = entry.path();
            if entry.file_type().expect("file type").is_dir() {
                walk(&path, root, output);
            } else {
                let bytes = fs::read(&path).expect("read evidence");
                output.insert(
                    path.strip_prefix(root)
                        .expect("relative")
                        .to_string_lossy()
                        .into_owned(),
                    format!("{:x}", Sha256::digest(bytes)),
                );
            }
        }
    }
    let mut output = BTreeMap::new();
    walk(root, root, &mut output);
    output
}

fn run_json(root: &Path) -> (RecoveryPlanReport, String) {
    let before = snapshot(root);
    let output = Command::new(binary())
        .arg("recover-plan")
        .arg(root)
        .arg("--format")
        .arg("json")
        .output()
        .expect("run recover-plan");
    assert!(
        output.status.success(),
        "recover-plan failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
    assert_eq!(before, snapshot(root), "original evidence changed");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 JSON");
    let report = serde_json::from_str(&stdout)
        .unwrap_or_else(|error| panic!("invalid recovery JSON: {error}\n{stdout}"));
    (report, stdout)
}

#[test]
fn normal_evidence_has_six_sections_and_no_noop_truncation() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = evidence(&directory);
    let (report, _) = run_json(&root);
    assert_eq!(report.observed_facts.wal_pairing, Some(WalPairing::Matched));
    assert_eq!(report.status, RecoveryPlanStatus::Complete);
    assert!(report.observed_facts.evidence_unchanged);
    assert_eq!(report.observed_facts.files.len(), 2);
    assert!(report.observed_facts.database.is_some());
    assert!(report.observed_facts.wal.is_some());
    assert!(report.candidate_actions.is_empty());
    assert!(!report.risks.is_empty());
    let schema: Value = serde_json::from_str(SCHEMA).expect("schema");
    for section in [
        "observed_facts",
        "findings",
        "inferences",
        "unknowns",
        "candidate_actions",
        "risks",
    ] {
        assert!(
            schema["required"]
                .as_array()
                .expect("required")
                .contains(&Value::from(section))
        );
        assert!(
            serde_json::to_value(&report)
                .expect("report value")
                .get(section)
                .is_some()
        );
    }
}

#[test]
fn damaged_frame_after_verified_flush_has_bounded_possible_loss() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = evidence(&directory);
    fs::create_dir(root.join("nested")).expect("nested");
    fs::write(root.join("nested/note.bin"), [9, 8, 7]).expect("extra evidence");
    let mut wal = paired_wal(1);
    let end = wal.len() as u64;
    wal.extend(&NORMAL_WAL[51..80]);
    fs::write(root.join("evidence.duckdb.wal"), &wal).expect("tail WAL");
    let (report, _) = run_json(&root);
    assert_eq!(report.observed_facts.files.len(), 3);
    assert_eq!(report.candidate_actions.len(), 1);
    let action = &report.candidate_actions[0];
    assert_eq!(action.action, "candidate_wal_truncation");
    assert_eq!(action.target_offset, end);
    assert_eq!(action.possible_data_loss.start_offset, end);
    assert_eq!(action.possible_data_loss.end_offset, wal.len() as u64);
    assert_eq!(action.possible_data_loss.byte_length, 29);
    assert!(
        report
            .observed_facts
            .wal
            .as_ref()
            .is_some_and(|wal| wal.summary.successfully_parsed_entries == 3)
    );
    assert!(action.must_execute_on_copy);
    assert!(action.must_reverify_result);
    assert!(
        action
            .evidence
            .iter()
            .any(|evidence| evidence.name == "wal_sha256")
    );
    assert!(
        report
            .risks
            .iter()
            .any(|risk| risk.code == "possible_post_flush_data_loss")
    );
}

#[test]
fn missing_or_ambiguous_database_does_not_produce_unique_action() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("evidence");
    fs::create_dir(&root).expect("evidence");
    fs::write(root.join("a.duckdb"), NORMAL_DB).expect("first DB");
    fs::write(root.join("b.duckdb"), NORMAL_DB).expect("second DB");
    let (report, _) = run_json(&root);
    assert!(report.observed_facts.database.is_none());
    assert!(report.candidate_actions.is_empty());
    assert!(
        report
            .unknowns
            .iter()
            .any(|unknown| unknown.code == "database_selection")
    );

    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("evidence");
    fs::create_dir(&root).expect("evidence");
    fs::write(root.join("single.duckdb"), NORMAL_DB).expect("DB");
    let (report, _) = run_json(&root);
    assert!(report.candidate_actions.is_empty());
    assert!(
        report
            .unknowns
            .iter()
            .any(|unknown| unknown.code == "wal_missing")
    );
}

#[test]
fn wal_without_verified_flush_has_no_candidate_action() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = evidence(&directory);
    fs::write(
        root.join("evidence.duckdb.wal"),
        [100, 0, 98, 101, 0, 2, 255, 255],
    )
    .expect("version-only WAL");
    let (report, _) = run_json(&root);
    assert!(report.candidate_actions.is_empty());
    assert!(
        report
            .observed_facts
            .wal
            .as_ref()
            .is_some_and(|wal| wal.last_good_flush.is_none())
    );
}

#[test]
fn text_report_is_explicitly_advisory() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = evidence(&directory);
    let before = snapshot(&root);
    let output = Command::new(binary())
        .arg("recover-plan")
        .arg(&root)
        .arg("--format")
        .arg("text")
        .output()
        .expect("run text");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    assert!(text.contains("advisory only; nothing executed"));
    for section in [
        "Observed Facts",
        "Findings",
        "Inferences",
        "Unknowns",
        "Candidate Actions",
        "Risks",
    ] {
        assert!(text.contains(section));
    }
    assert_eq!(before, snapshot(&root));
}

#[test]
fn untrusted_pairs_and_complete_suffixes_never_get_truncation_advice() {
    let directory = tempfile::tempdir().unwrap();
    let root = evidence(&directory);
    let mut complete = paired_wal(1);
    complete.extend(&NORMAL_WAL[51..82]);
    let mut missing = NORMAL_WAL[..6].to_vec();
    missing.extend(&NORMAL_WAL[28..]);
    for (mut bytes, expected) in [
        (NORMAL_WAL.to_vec(), WalPairing::Mismatched),
        (paired_wal(2), WalPairing::CheckpointInconsistent),
        (missing, WalPairing::Unknown),
        (complete, WalPairing::Matched),
    ] {
        if expected != WalPairing::Matched {
            bytes.extend([1, 2, 3]);
        }
        fs::write(root.join("evidence.duckdb.wal"), bytes).unwrap();
        let (report, _) = run_json(&root);
        assert!(report.candidate_actions.is_empty());
        assert_eq!(
            report.status,
            if expected == WalPairing::Matched {
                RecoveryPlanStatus::Complete
            } else {
                RecoveryPlanStatus::Incomplete
            }
        );
        assert_eq!(report.observed_facts.wal_pairing, Some(expected));
        assert!(report.observed_facts.wal.unwrap().last_good_flush.is_some());
    }
}

#[test]
fn invalid_main_file_blocks_advice_even_with_damaged_wal() {
    let directory = tempfile::tempdir().unwrap();
    let root = evidence(&directory);
    let mut bytes = paired_wal(1);
    bytes.extend([1, 2, 3]);
    fs::write(root.join("evidence.duckdb.wal"), bytes).unwrap();
    for length in [3, NORMAL_DB.len() - 1] {
        fs::write(root.join("evidence.duckdb"), &NORMAL_DB[..length]).unwrap();
        let (report, _) = run_json(&root);
        assert_eq!(report.status, RecoveryPlanStatus::Incomplete);
        assert!(report.candidate_actions.is_empty());
    }
}

#[test]
fn only_a_terminal_checksum_error_directly_after_flush_is_eligible() {
    let directory = tempfile::tempdir().unwrap();
    let root = evidence(&directory);
    let mut wal = paired_wal(1);
    let offset = wal.len();
    wal.extend(&NORMAL_WAL[51..82]);
    wal[offset + 8] ^= 1;
    let file = root.join("evidence.duckdb.wal");
    fs::write(&file, &wal).unwrap();
    let (report, _) = run_json(&root);
    assert_eq!(report.candidate_actions.len(), 1);
    assert_eq!(report.candidate_actions[0].target_offset, offset as u64);
    wal.extend(&NORMAL_WAL[82..]);
    fs::write(file, wal).unwrap();
    let (report, _) = run_json(&root);
    assert!(report.candidate_actions.is_empty());
}

#[cfg(unix)]
#[test]
fn successful_or_inconclusive_oracle_suppresses_advice() {
    use duckdb_forensics::recover::{RecoveryLimits, recover_plan_with_options};
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let root = evidence(&directory);
    let mut bytes = paired_wal(1);
    bytes.extend([1, 2, 3]);
    let path = root.join("evidence.duckdb.wal");
    fs::write(&path, &bytes).unwrap();
    let (baseline, _) = run_json(&root);
    assert_eq!(baseline.candidate_actions.len(), 1);
    assert_eq!(
        baseline.observed_facts.wal.unwrap().input.sha256,
        Some(format!("{:x}", Sha256::digest(&bytes)))
    );
    for version in ["v2.0.0", "v1.0.0"] {
        let executable = directory.path().join(version);
        fs::write(&executable, format!("#!/bin/sh\necho {version}\n")).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let plan =
            recover_plan_with_options(&root, Some(&executable), RecoveryLimits::default()).unwrap();
        assert!(plan.candidate_actions.is_empty());
        assert_eq!(
            plan.observed_facts.oracle.unwrap().runs.len(),
            if version == "v2.0.0" { 2 } else { 1 }
        );
        assert_eq!(plan.risks.len(), 1);
    }
}

#[test]
fn recovery_trials_refuse_evidence_workspace_and_oversized_copies() {
    use duckdb_forensics::recover::recover_test;
    let directory = tempfile::tempdir().unwrap();
    let root = evidence(&directory);
    let before = snapshot(&root);
    for workspace in [root.clone(), root.join("work")] {
        assert!(recover_test(&root, Path::new("absent"), &workspace, u64::MAX).is_err());
    }
    assert!(!root.join("work").exists());
    assert!(recover_test(&root, Path::new("absent"), directory.path(), 1).is_err());
    assert_eq!(before, snapshot(&root));
}
