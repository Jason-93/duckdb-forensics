#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

const DB: &[u8] = include_bytes!("fixtures/normal.duckdb");
const WAL: &[u8] = include_bytes!("fixtures/normal.wal");
const BIN: &str = env!("CARGO_BIN_EXE_duckdb-forensics");

fn cli(db: &Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .arg("salvage")
        .arg(db)
        .args(["--format", "json"])
        .env("PATH", "");
    command
}

#[test]
fn offline_plan_excludes_wal_and_never_exports_values() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("db");
    let wal = tmp.path().join("db.wal");
    fs::write(&db, DB).unwrap();
    fs::write(&wal, WAL).unwrap();
    let output = cli(&db).output().unwrap();
    assert!(output.status.success());
    let v: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(v["status"], "plan");
    assert_eq!(v["wal_present"], true);
    assert!(!v.to_string().contains("alpha"));
    let range = &v["tables"][0]["ranges"][0];
    assert_eq!(range["start"], 0);
    assert_eq!(range["end"], 2);
    assert_eq!(range["results"][0]["status"], "candidate");
    assert_eq!(range["results"][0]["columns"], json!([0, 1]));
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 2);
    assert_eq!(fs::read(db).unwrap(), DB);
    assert_eq!(fs::read(wal).unwrap(), WAL);
}

#[test]
fn shared_damage_excludes_both_columns_and_bad_metadata_blocks_planning() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("db");
    let mut bytes = DB.to_vec();
    bytes[274440] ^= 1;
    fs::write(&db, &bytes).unwrap();
    let output = cli(&db).args(["--fail-on", "corruption"]).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&output.stdout).unwrap();
    let range = &v["tables"][0]["ranges"][0];
    assert_eq!(range["excluded"], json!([0, 1]));
    assert_eq!(range["affected_blocks"], json!([1]));
    assert_eq!(range["results"], json!([]));
    bytes[12296] ^= 1;
    fs::write(&db, &bytes).unwrap();
    let v: Value = serde_json::from_slice(&cli(&db).output().unwrap().stdout).unwrap();
    assert_eq!(v["tables"], json!([]));
    assert_eq!(v["mapping"], "unavailable");
}

#[test]
fn export_requires_both_flags_a_fresh_directory_and_a_supported_engine() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("db");
    fs::write(&db, DB).unwrap();
    let out = tmp.path().join("parts");
    for cmd in [
        cli(&db).arg("--duckdb").arg(BIN),
        cli(&db).arg("--output-dir").arg(&out),
        cli(&db).args(["--duckdb", BIN, "--output-dir"]).arg(&out),
    ] {
        assert_eq!(cmd.output().unwrap().status.code(), Some(2));
    }
    assert!(!out.exists());
    fs::create_dir(&out).unwrap();
    let result = cli(&db)
        .args(["--duckdb", BIN, "--output-dir"])
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("new output directory"));
    assert_eq!(fs::read_dir(out).unwrap().count(), 0);
    assert_eq!(fs::read(db).unwrap(), DB);
}

#[test]
fn native_csv_and_reassembled_strings_need_no_executable() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("db");
    let out = tmp.path().join("csv");
    fs::write(&db, DB).unwrap();
    for cmd in [
        cli(&db).arg("--native"),
        cli(&db)
            .args(["--native", "--duckdb", BIN, "--output-dir"])
            .arg(&out),
    ] {
        assert_eq!(cmd.output().unwrap().status.code(), Some(2));
    }
    let result = cli(&db)
        .args(["--native", "--output-dir"])
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(v["backend"], "native_csv");
    assert_eq!(v["status"], "decoded_checkpoint");
    let parts = &v["tables"][0]["ranges"][0]["results"];
    assert_eq!(parts[0]["status"], "decoded");
    assert_eq!(parts[1]["status"], "decoded");
    let rows = fs::read_to_string(out.join("rows-0000.jsonl")).unwrap();
    let first: Value = serde_json::from_str(rows.lines().next().unwrap()).unwrap();
    assert_eq!(first, json!({"rowid":0,"values":{"0":1,"1":"alpha"}}));
    assert_eq!(v["tables"][0]["rows"]["row_count"], 2);
    assert!(!v.to_string().contains("alpha"));
    assert_eq!(
        fs::read_to_string(out.join("part-0001.csv")).unwrap(),
        "__salvage_rowid,value\n0,1\n1,2\n"
    );
    assert_eq!(fs::read_dir(out).unwrap().count(), 4);
    assert_eq!(fs::read(db).unwrap(), DB);
}

#[test]
fn replay_requires_matching_wal_and_engine_before_writing() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("database");
    let out = tmp.path().join("output");
    fs::write(&db, DB).unwrap();
    for args in [
        vec!["--include-wal"],
        vec!["--include-wal", "--native"],
        vec!["--include-wal", "--duckdb", BIN],
    ] {
        let result = cli(&db)
            .args(args)
            .arg("--output-dir")
            .arg(&out)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(!out.exists());
    }
    fs::write(tmp.path().join("database.wal"), &WAL[..WAL.len() - 1]).unwrap();
    let result = cli(&db)
        .args(["--include-wal", "--duckdb", BIN, "--output-dir"])
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("final Flush"));
    assert!(!out.exists());
}

#[test]
fn auto_strategy_requires_a_checkpoint_engine_and_fresh_output() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("db");
    fs::write(&db, DB).unwrap();
    let out = tmp.path().join("out");
    for args in [
        vec!["--strategy", "auto"],
        vec!["--strategy", "auto", "--native"],
        vec!["--strategy", "auto", "--include-wal", "--duckdb", BIN],
        vec!["--strategy", "invalid", "--duckdb", BIN],
    ] {
        let result = cli(&db)
            .args(args)
            .arg("--output-dir")
            .arg(&out)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(!out.exists());
    }
}
