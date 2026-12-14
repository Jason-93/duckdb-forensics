#![cfg(unix)]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use duckdb_forensics::oracle::{OracleLimits, run_oracle_with_limits};
use duckdb_forensics::verify_path;
use duckdb_report::oracle::OracleComparison;
use duckdb_report::recovery::RecoveryPlanReport;
use duckdb_report::verify::VerifyReport;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const NORMAL_DB: &[u8] = include_bytes!("fixtures/normal.duckdb");
const NORMAL_WAL: &[u8] = include_bytes!("fixtures/normal.wal");

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_duckdb-forensics")
}

fn sha256(path: &Path) -> String {
    format!(
        "{:x}",
        Sha256::digest(fs::read(path).expect("read hash input"))
    )
}

fn mock_oracle(directory: &TempDir, version: &str, actual: &str) -> (PathBuf, PathBuf) {
    let path = directory.path().join("mock-duckdb");
    let log = directory.path().join("oracle-args.log");
    let script = format!(
        r#"#!/bin/sh
printf 'CALL' >> '{log}'
for arg in "$@"; do printf ' <%s>' "$arg" >> '{log}'; done
printf '\n' >> '{log}'
last=
for arg in "$@"; do last="$arg"; done
if [ "$last" = 'SELECT version();' ]; then
  printf '%s\n' '{version}'
  exit 0
fi
{actual}
"#,
        log = log.display(),
        version = version,
        actual = actual
    );
    fs::write(&path, script).expect("write mock Oracle");
    let mut permissions = fs::metadata(&path).expect("metadata").permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&path, permissions).expect("executable permission");
    (path, log)
}

fn run_verify(path: &Path, oracle: &Path) -> VerifyReport {
    let before = sha256(path);
    let output = Command::new(binary())
        .arg("verify")
        .arg(path)
        .arg("--format")
        .arg("json")
        .arg("--duckdb")
        .arg(oracle)
        .output()
        .expect("run verify Oracle");
    assert!(
        output.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(before, sha256(path));
    serde_json::from_slice(&output.stdout).expect("verify JSON")
}

#[test]
fn successful_oracle_uses_only_a_copy_and_can_modify_that_copy() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("evidence.duckdb");
    fs::write(&database, NORMAL_DB).expect("database");
    let (oracle, log) = mock_oracle(
        &directory,
        "v2.0.0",
        "printf 'copy-only-change' >> \"$PWD/copies/evidence.duckdb\"\nprintf '1\\n'\nprintf 'oracle diagnostic\\n' >&2\nexit 0",
    );
    let report = run_verify(&database, &oracle);
    let oracle_report = report.oracle.expect("Oracle report");
    assert_eq!(oracle_report.comparison, OracleComparison::Agreement);
    assert_eq!(oracle_report.copy_hashes_match, Some(true));
    assert_eq!(oracle_report.runs.len(), 2);
    assert_eq!(oracle_report.runs[1].exit_code, Some(0));
    assert!(oracle_report.runs[1].stderr.contains("oracle diagnostic"));
    let args = fs::read_to_string(log).expect("args log");
    assert!(args.contains(":memory:"));
    assert!(args.contains("READ_ONLY"));
    assert!(args.contains("/copies/evidence.duckdb"));
    assert!(args.contains("-init"));
    assert!(!args.contains(&format!("ATTACH '{}'", database.display())));
    assert_eq!(
        sha256(&database),
        format!("{:x}", Sha256::digest(NORMAL_DB))
    );
}

#[test]
fn oracle_open_failure_preserves_exit_stderr_and_disagreement() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("evidence.duckdb");
    fs::write(&database, NORMAL_DB).expect("database");
    let (oracle, _) = mock_oracle(
        &directory,
        "v2.0.0",
        "printf 'simulated open failure\\n' >&2\nexit 7",
    );
    let report = run_verify(&database, &oracle);
    let oracle_report = report.oracle.expect("Oracle report");
    assert_eq!(oracle_report.comparison, OracleComparison::Disagreement);
    let run = &oracle_report.runs[1];
    assert_eq!(run.exit_code, Some(7));
    assert!(run.stderr.contains("simulated open failure"));
}

#[test]
fn wrong_version_never_copies_or_opens_evidence() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("evidence.duckdb");
    fs::write(&database, NORMAL_DB).expect("database");
    let (oracle, _) = mock_oracle(&directory, "v1.9.9", "exit 99");
    let report = run_verify(&database, &oracle);
    let oracle_report = report.oracle.expect("Oracle report");
    assert_eq!(oracle_report.version.as_deref(), Some("v1.9.9"));
    assert_eq!(oracle_report.runs.len(), 1);
    assert_eq!(oracle_report.copy_hashes_match, None);
    assert_eq!(oracle_report.comparison, OracleComparison::NotComparable);
}

#[test]
fn oracle_output_is_bounded_and_marked_truncated() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("evidence.duckdb");
    fs::write(&database, NORMAL_DB).expect("database");
    let actual = "i=0\nwhile [ \"$i\" -lt 700 ]; do printf '%0100d' 0; i=$((i+1)); done\nexit 0";
    let (oracle, _) = mock_oracle(&directory, "v2.0.0", actual);
    let report = run_verify(&database, &oracle);
    let run = &report.oracle.expect("Oracle report").runs[1];
    assert!(run.stdout_truncated);
    assert_eq!(run.stdout.len(), 64 * 1024);
}

#[test]
fn oracle_timeout_kills_and_reaps_the_process() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("evidence.duckdb");
    fs::write(&database, NORMAL_DB).expect("database");
    let (oracle, _) = mock_oracle(
        &directory,
        "v2.0.0",
        "printf 'before timeout\\n' >&2\nsleep 5\nexit 0",
    );
    let verification = verify_path(&database, false).expect("verification");
    let report = run_oracle_with_limits(
        &oracle,
        &database,
        None,
        &verification,
        OracleLimits {
            timeout: Duration::from_millis(500),
            output_limit_bytes: 1024,
        },
    )
    .expect("Oracle timeout report");
    let run = &report.runs[1];
    assert!(run.timed_out);
    assert!(run.killed);
    assert!(run.stderr.contains("before timeout"));
    assert_eq!(report.comparison, OracleComparison::NotComparable);
}

#[test]
fn recover_plan_oracle_preserves_every_original_evidence_hash() {
    let directory = tempfile::tempdir().expect("tempdir");
    let root = directory.path().join("evidence");
    fs::create_dir(&root).expect("evidence");
    fs::write(root.join("evidence.duckdb"), NORMAL_DB).expect("database");
    fs::write(root.join("evidence.duckdb.wal"), NORMAL_WAL).expect("WAL");
    fs::write(root.join("notes.txt"), b"preserve me").expect("notes");
    let (oracle, _) = mock_oracle(
        &directory,
        "v2.0.0",
        "printf 'copy-only-change' >> \"$PWD/copies/evidence.duckdb\"\nprintf '1\\n'\nexit 0",
    );
    let paths = [
        root.join("evidence.duckdb"),
        root.join("evidence.duckdb.wal"),
        root.join("notes.txt"),
    ];
    let before: BTreeMap<_, _> = paths.iter().map(|path| (path, sha256(path))).collect();
    let output = Command::new(binary())
        .arg("recover-plan")
        .arg(&root)
        .arg("--format")
        .arg("json")
        .arg("--duckdb")
        .arg(&oracle)
        .output()
        .expect("run recover-plan Oracle");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: RecoveryPlanReport = serde_json::from_slice(&output.stdout).expect("plan JSON");
    assert!(report.observed_facts.oracle.is_some());
    assert!(report.observed_facts.evidence_unchanged);
    for (path, hash) in before {
        assert_eq!(hash, sha256(path));
    }
    assert_eq!(fs::read_dir(&root).expect("evidence entries").count(), 3);
}

#[test]
fn oracle_invalid_utf8_is_preserved_as_hex() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("evidence.duckdb");
    fs::write(&database, NORMAL_DB).expect("database");
    let (oracle, _) = mock_oracle(
        &directory,
        "v2.0.0",
        "printf '\\377'\nprintf '1\\n'\nexit 0",
    );
    let report = run_verify(&database, &oracle);
    let oracle = report.oracle.expect("Oracle report");
    let run = &oracle.runs[1];
    assert!(!run.stdout_utf8_valid);
    assert_eq!(run.stdout_hex.as_deref(), Some("ff310a"));
    assert!(run.stdout.is_empty());
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn explicitly_provided_real_duckdb_v2_is_supported() {
    let executable = std::env::var_os("DUCKDB_V2_0_0").expect("set DUCKDB_V2_0_0");
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("evidence.duckdb");
    fs::write(&database, NORMAL_DB).expect("database");
    let report = run_verify(&database, Path::new(&executable));
    let oracle = report.oracle.expect("real Oracle");
    assert_eq!(oracle.version.as_deref(), Some("v2.0.0"));
    assert_eq!(oracle.runs.len(), 2);
    assert_eq!(oracle.comparison, OracleComparison::Agreement);
    let mut bytes = NORMAL_DB.to_vec();
    bytes[12288 + 262144 + 90] ^= 1;
    fs::write(&database, &bytes).unwrap();
    let report =
        duckdb_forensics::diagnose::diagnose(&database, Some(Path::new(&executable))).unwrap();
    assert_eq!(report.mapping, "checkpoint_only");
    assert_eq!(report.segments.len(), 2);
    assert!(
        report
            .segments
            .iter()
            .all(|s| s.table_name == "fixture" && s.block_id == 1 && s.issue_observed)
    );
    assert_eq!(fs::read(database).unwrap(), bytes);
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn real_crash_wal_matches_checkpoint_and_preserves_transaction_boundaries() {
    use duckdb_report::recovery::WalPairing;
    use std::io::Write;
    use std::process::Stdio;
    use std::time::Instant;
    let executable =
        fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").expect("set DUCKDB_V2_0_0")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(&executable)
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .args([
            "-no-agent",
            "-batch",
            "-bail",
            "-init",
            "/dev/null",
            "test.duckdb",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    // Keep stdin open to prevent a clean close and checkpoint before the simulated crash.
    let sql = "CREATE TABLE t(i INT); CHECKPOINT; INSERT INTO t VALUES (1),(2); UPDATE t SET i=3 WHERE i=2; DELETE FROM t WHERE i=1; COPY (SELECT count(*) FROM t) TO 'done.csv';";
    let sent = writeln!(child.stdin.as_mut().unwrap(), "{sql}");
    let ready = dir.path().join("done.csv");
    let start = Instant::now();
    while sent.is_ok()
        && !ready.exists()
        && start.elapsed() < Duration::from_secs(15)
        && child.try_wait().unwrap().is_none()
    {
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    child.wait().unwrap();
    sent.unwrap();
    assert!(ready.exists(), "DuckDB did not finish all three commits");
    let plan = duckdb_forensics::recover_plan_path(dir.path()).unwrap();
    assert_eq!(plan.observed_facts.wal_pairing, Some(WalPairing::Matched));
    assert!(plan.candidate_actions.is_empty());
    let wal = plan.observed_facts.wal.unwrap();
    assert_eq!(wal.status, duckdb_report::wal::WalStatus::Complete);
    assert_eq!(wal.confirmed_flushes.len(), 3);
    assert_eq!(wal.last_good_flush.unwrap().end_offset, wal.input.file_size);
    for kind in ["insert_tuple", "update_tuple", "delete_tuple"] {
        assert!(wal.entries.iter().any(|entry| entry.entry_type == kind));
    }
    let path = dir.path().join("test.duckdb.wal");
    let second = wal.confirmed_flushes[1].end_offset;
    let changes = Command::new(binary())
        .arg("wal")
        .arg(&path)
        .args(["--changes", "--format", "json"])
        .output()
        .unwrap();
    let decoded: serde_json::Value = serde_json::from_slice(&changes.stdout).unwrap();
    let events = &decoded["changes"];
    assert_eq!(events[0]["vectors"], serde_json::json!([["1", "2"]]));
    assert_eq!(events[1]["column_path"], serde_json::json!([0]));
    assert_eq!(events[1]["vectors"], serde_json::json!([["3"], ["1"]]));
    assert_eq!(events[2]["vectors"], serde_json::json!([["0"]]));
    assert_eq!(events[1]["flush_end"], second);
    let workspace = tempfile::tempdir().unwrap();
    let experiment = || {
        duckdb_forensics::recover::recover_test(
            dir.path(),
            &executable,
            workspace.path(),
            1024 * 1024,
        )
        .unwrap()
    };
    let initial = experiment();
    assert!(initial.evidence_unchanged);
    assert_eq!(initial.trials.len(), 2);
    assert_eq!(initial.trials[0].rows_scanned, Some(1));
    assert_eq!(initial.trials[1].rows_scanned, Some(0));
    assert!(
        initial
            .trials
            .iter()
            .all(|trial| trial.tables_scanned == Some(1))
    );

    let bytes = fs::read(&path).unwrap();
    let db = dir.path().join("test.duckdb");
    let main_hash = sha256(&db);
    let results = TempDir::new().unwrap();
    let out = results.path().join("replay");
    let replay = Command::new(binary())
        .arg("salvage")
        .arg(&db)
        .args(["--include-wal", "--duckdb"])
        .arg(&executable)
        .arg("--output-dir")
        .arg(&out)
        .output()
        .unwrap();
    assert!(replay.status.success(), "{replay:?}");
    let v: serde_json::Value =
        serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(v["status"], "verified_replay");
    assert_eq!(v["replay"]["wal_sha256"], sha256(&path));
    assert_eq!(v["replay"]["flush_end"], bytes.len());
    assert_eq!(v["input_sha256"], main_hash);
    assert_eq!(
        salvage_sql(
            &executable,
            &out,
            ":memory:",
            "SELECT i FROM 'part-0001.parquet'"
        ),
        "3"
    );
    assert_eq!(sha256(&db), main_hash);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    let through = |boundary: &str, out: &Path| {
        Command::new(binary())
            .arg("salvage")
            .arg(&db)
            .args(["--include-wal", "--through-flush", boundary, "--duckdb"])
            .arg(&executable)
            .arg("--output-dir")
            .arg(out)
            .arg("--rebuild")
            .output()
            .unwrap()
    };
    let first = results.path().join("first");
    assert!(
        through(&wal.confirmed_flushes[0].end_offset.to_string(), &first)
            .status
            .success()
    );
    assert_eq!(
        salvage_sql(
            &executable,
            &first,
            "recovered.duckdb",
            "SELECT sum(i) FROM t"
        ),
        "3"
    );
    let invalid = results.path().join("bad");
    assert_eq!(
        through(&(second - 1).to_string(), &invalid).status.code(),
        Some(2)
    );
    assert!(!invalid.exists());
    fs::write(&path, &bytes[..second as usize + 8]).unwrap();
    let prefix = results.path().join("prefix");
    let recovered = through("last", &prefix);
    assert!(recovered.status.success(), "{recovered:?}");
    assert_eq!(
        salvage_sql(
            &executable,
            &prefix,
            "recovered.duckdb",
            "SELECT sum(i) FROM t"
        ),
        "4"
    );
    let v: serde_json::Value =
        serde_json::from_slice(&fs::read(prefix.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(v["replay"]["omitted_bytes"], 8);
    assert_eq!(v["replay"]["flush_end"], second);
    assert_eq!(fs::read(&path).unwrap(), bytes[..second as usize + 8]);
    let blocked = results.path().join("damaged");
    assert!(duckdb_forensics::salvage::salvage_wal(&db, &executable, &blocked).is_err());
    assert!(!blocked.exists());
    let damaged = duckdb_forensics::recover_plan_path(dir.path()).unwrap();
    assert_eq!(damaged.candidate_actions.len(), 1);
    assert_eq!(damaged.candidate_actions[0].target_offset, second);
    let before = sha256(&path);
    let tested = experiment();
    assert!(tested.evidence_unchanged);
    assert_eq!(tested.trials.len(), 3);
    assert_eq!(tested.trials[2].target_offset, Some(second));
    assert_eq!(tested.trials[2].rows_scanned, Some(2));
    assert_eq!(before, sha256(&path));
    assert_eq!(fs::read_dir(workspace.path()).unwrap().count(), 0);
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn real_storage_targets_and_multiblock_catalog() {
    use duckdb_forensics::diagnose::diagnose_with_catalog;
    use duckdb_report::diagnostic::CatalogObject;
    use duckdb_report::verify::VerifyStatus;
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let run = |sql: &str| {
        let output = Command::new(&exe)
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .args([
                "-no-agent",
                "-init",
                "/dev/null",
                "-batch",
                "-bail",
                ":memory:",
                sql,
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    for (version, marker) in [
        ("v1.2.0", 65),
        ("v1.3.0", 66),
        ("v1.4.0", 67),
        ("v1.5.0", 68),
        ("v2.0.0", 999),
    ] {
        let name = format!("{version}.duckdb");
        run(&format!(
            "ATTACH '{name}' AS data (STORAGE_VERSION '{version}'); USE data; CREATE TABLE t(i INTEGER); INSERT INTO t VALUES (1),(2); CHECKPOINT;"
        ));
        let path = dir.path().join(name);
        let bytes = fs::read(&path).unwrap();
        assert_eq!(
            u64::from_le_bytes(bytes[12..20].try_into().unwrap()),
            marker
        );
        let report = diagnose_with_catalog(&path, None, true).unwrap();
        let catalog = report.catalog.unwrap();
        if marker == 999 {
            assert_eq!(report.database.status, VerifyStatus::Complete);
            assert_eq!(catalog.status, "decoded");
        } else {
            assert_eq!(report.database.status, VerifyStatus::Unsupported);
            assert!(catalog.objects.is_empty());
            assert_eq!(catalog.status, "unavailable");
            let out = dir.path().join(format!("engine-{marker}"));
            let export = export_manifest(&path, &exe, &out, 0);
            assert_eq!(export["mapping"], "unavailable");
            assert_eq!(export["tables"][0]["engine_planned"], true);
            assert_eq!(
                salvage_sql(
                    &exe,
                    &out,
                    ":memory:",
                    "SELECT sum(i) FROM 'part-0001.parquet'"
                ),
                "3"
            );
        }
    }
    let mut sql = String::from(
        "ATTACH 'many.duckdb' AS data; USE data; CREATE SCHEMA sales; CREATE TABLE sales.订单(id BIGINT, label VARCHAR); INSERT INTO sales.订单 VALUES (1,'x');",
    );
    for i in 0..80 {
        sql.push_str(&format!("CREATE TABLE t{i}(a INT,b VARCHAR);"));
    }
    sql.push_str("CHECKPOINT;");
    run(&sql);
    let path = dir.path().join("many.duckdb");
    let bytes = fs::read(&path).unwrap();
    let report = diagnose_with_catalog(&path, None, true).unwrap();
    assert!(report.database.meta_chains[0].verified_nodes > 1);
    let catalog = report.catalog.unwrap();
    assert_eq!(catalog.status, "decoded");
    assert_eq!(catalog.objects.len(), 83);
    assert!(catalog.objects.iter().any(|entry|matches!(entry,CatalogObject::Table{schema,name,declared_rows:1,..} if schema=="sales" && name=="订单")));
    for obj in catalog.objects {
        let offset = match obj {
            CatalogObject::Table { offset, .. } | CatalogObject::Schema { offset, .. } => {
                offset as usize
            }
        };
        assert_eq!(&bytes[offset..offset + 2], &[99, 0]);
    }
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn real_native_physical_segments_match_engine() {
    use duckdb_forensics::diagnose::{diagnose, diagnose_native};
    use duckdb_report::diagnostic::Segment;
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("segments.duckdb");
    let projections = (0..90)
        .map(|i| format!("i::INTEGER c{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let sql=format!("SET threads=1;
        CREATE TABLE groups_data AS SELECT (i%4)::INT a, ('abc'||(i%7))::VARCHAR b FROM range(130000) t(i);
        CREATE TABLE wide_data AS SELECT hash(i)::UBIGINT h FROM range(100000) t(i);
        CREATE TABLE nullable_data AS SELECT CASE WHEN i%2=0 THEN i::INT END a FROM range(10000) t(i);
        CREATE TABLE runs AS SELECT (i//100)::INT a FROM range(10000) t(i);
        CREATE TABLE constants AS SELECT 1::INT a FROM range(8);
        CREATE TABLE empty_table(id INTEGER);
        CREATE TABLE many_columns AS SELECT {projections} FROM range(1000) t(i);
        CHECKPOINT;");
    let sql = sql.as_str();
    let output = Command::new(&exe)
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .args([
            "-no-agent",
            "-init",
            "/dev/null",
            "-batch",
            "-bail",
            "segments.duckdb",
            sql,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let before = sha256(&path);
    let native = diagnose_native(&path).unwrap();
    let engine = diagnose(&path, Some(&exe)).unwrap();
    assert_eq!(native.mapping, "native_checkpoint", "{:?}", native.unknowns);
    assert_eq!(engine.mapping, "checkpoint_only");
    assert!(
        native
            .segments
            .iter()
            .any(|s| s.row_group_start == Some(122880))
    );
    assert!(native.segments.iter().any(|s| s.validity));
    assert!(native.segments.iter().any(|s| s.start > 0));
    assert!(
        native
            .segments
            .iter()
            .all(|s| s.table_name != "constants" && s.table_name != "empty_table")
    );
    let signature = |segments: &[Segment]| {
        let mut result = segments
            .iter()
            .map(|s| {
                (
                    s.schema_name.clone(),
                    s.table_name.clone(),
                    s.column_name.clone(),
                    s.row_group_id,
                    s.start,
                    s.count,
                    s.block_id,
                    s.block_offset,
                    s.compression.clone(),
                    s.validity,
                )
            })
            .collect::<Vec<_>>();
        result.sort();
        result
    };
    assert_eq!(signature(&native.segments), signature(&engine.segments));
    assert_eq!(before, sha256(&path));
}

fn export_manifest(db: &Path, exe: &Path, out: &Path, code: i32) -> serde_json::Value {
    let before = sha256(db);
    let result = Command::new(binary())
        .arg("salvage")
        .arg(db)
        .arg("--duckdb")
        .arg(exe)
        .arg("--output-dir")
        .arg(out)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(code), "{result:?}");
    assert_eq!(sha256(db), before);
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        report,
        serde_json::from_slice::<serde_json::Value>(&fs::read(out.join("manifest.json")).unwrap())
            .unwrap()
    );
    assert_eq!(report["input_sha256"], before);
    assert_eq!(fs::metadata(out).unwrap().permissions().mode() & 0o077, 0);
    report
}

#[test]
fn salvage_discards_parts_when_readback_differs() {
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db");
    let out = tmp.path().join("parts");
    fs::write(&db, NORMAL_DB).unwrap();
    let (exe, _) = mock_oracle(
        &tmp,
        "v2.0.0",
        r#"
case "$last" in
    ATTACH*) touch part-0001.parquet part-0002.parquet part-0003.parquet; echo 2,2,0,1,111 ;;
    *) echo 2,2,0,1,222 ;;
esac"#,
    );
    let report = export_manifest(&db, &exe, &out, 1);
    let t = &report["tables"][0];
    assert_eq!(t["incomplete_rows"], 2);
    let parts = t["ranges"][0]["results"].as_array().unwrap();
    assert_eq!(parts.len(), 2);
    assert!(
        parts
            .iter()
            .all(|p| p["reason"] == "readback_mismatch" && p["file"].is_null())
    );
    assert_eq!(fs::read_dir(out).unwrap().count(), 1);
    let dest = tmp.path().join("auto");
    let report = duckdb_forensics::salvage::salvage_auto(&db, &exe, &dest).unwrap();
    assert_eq!(report.status, "partial");
    assert_eq!(report.tables[0].ranges[0].missing, Some(vec![0, 1]));
    assert_eq!(fs::read_dir(dest).unwrap().count(), 1);
}

fn salvage_sql(exe: &Path, dir: &Path, db: &str, sql: &str) -> String {
    let result = Command::new(exe)
        .current_dir(dir)
        .args([
            "-no-agent",
            "-init",
            "/dev/null",
            "-csv",
            "-noheader",
            db,
            sql,
        ])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    String::from_utf8(result.stdout).unwrap().trim().to_owned()
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn salvage_real_checkpoint_quotes_names_and_excludes_wal() {
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db.duckdb");
    salvage_sql(
        &exe,
        tmp.path(),
        "db.duckdb",
        r#"CREATE TABLE "we""ird" AS SELECT i AS "select", 42 AS c FROM range(5) r(i); CHECKPOINT;"#,
    );
    let wal = tmp.path().join("db.duckdb.wal");
    fs::write(&wal, NORMAL_WAL).unwrap();
    let out = tmp.path().join("parts");
    let report = export_manifest(&db, &exe, &out, 0);
    assert_eq!(report["wal_present"], true);
    assert_eq!(fs::read(wal).unwrap(), NORMAL_WAL);
    assert_eq!(report["status"], "verified_checkpoint");
    let part = &report["tables"][0]["ranges"][0]["results"][0];
    assert_eq!(part["sha256"], sha256(&out.join("part-0001.parquet")));
    assert_eq!(
        salvage_sql(
            &exe,
            &out,
            ":memory:",
            r#"SELECT count(*) FROM 'part-0001.parquet' WHERE "select"=__salvage_rowid AND c=42"#
        ),
        "5"
    );
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn salvage_real_damaged_column_keeps_intact_ids() {
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db.duckdb");
    salvage_sql(
        &exe,
        tmp.path(),
        "db.duckdb",
        "SET threads=1; CREATE TABLE data AS SELECT hash(i)::UBIGINT h, i::INTEGER id FROM range(100000) t(i); CHECKPOINT;",
    );
    let diagnosis = duckdb_forensics::diagnose::diagnose_native(&db).unwrap();
    let first = diagnosis
        .segments
        .iter()
        .find(|s| s.column_name == "h" && s.start == 0)
        .unwrap();
    let mut bytes = fs::read(&db).unwrap();
    bytes[first.file_offset.unwrap() as usize] ^= 1;
    fs::write(&db, bytes).unwrap();
    let out = tmp.path().join("parts");
    let report = export_manifest(&db, &exe, &out, 1);
    assert_eq!(report["status"], "partial");
    let t = &report["tables"][0];
    assert!(t["incomplete_rows"].as_u64().unwrap() >= first.count);
    let range = &t["ranges"][0];
    assert_eq!(range["excluded"], serde_json::json!([0]));
    assert_eq!(range["end"], first.count);
    assert_eq!(range["results"][0]["status"], "verified");
    assert_eq!(
        salvage_sql(
            &exe,
            &out,
            ":memory:",
            "SELECT count(distinct id) FROM read_parquet('part-*.parquet',union_by_name=true) WHERE id=__salvage_rowid"
        ),
        "100000"
    );

    let mixed = tmp.path().join("auto");
    let auto = duckdb_forensics::salvage::run(
        &db,
        Some((Some(&exe), &mixed)),
        false,
        true,
        &duckdb_forensics::salvage::Options {
            rebuild: true,
            html: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(auto.rebuilt.as_ref().unwrap().row_count, 100000);
    let expected = 100000 - first.count;
    assert_eq!(
        salvage_sql(
            &exe,
            &mixed,
            "recovered.duckdb",
            "SELECT count(distinct id),count(h),countif(h!=hash(id::BIGINT)),countif(id!=__salvage_rowid) FROM data"
        ),
        format!("100000,{expected},0,0")
    );
    assert_eq!(auto.coverage.as_ref().unwrap().missing, first.count);
    assert!(
        fs::read_to_string(mixed.join("report.html"))
            .unwrap()
            .contains("Affected blocks [1]")
    );
    let t = &auto.tables[0];
    assert_eq!(auto.status, "partial");
    assert_eq!(t.incomplete_rows, Some(first.count));
    assert_eq!(t.ranges[0].missing, Some(vec![0]));
    assert_eq!(t.ranges[1].missing, Some(vec![]));
    let recovered = t.ranges[1]
        .results
        .iter()
        .find(|p| p.columns == [0])
        .unwrap();
    assert_eq!(recovered.engine_failure.as_deref(), Some("copy_failed"));
    assert_eq!(recovered.status, duckdb_report::salvage::State::Decoded);
    let csv = recovered.file.as_ref().unwrap();
    assert_eq!(
        salvage_sql(
            &exe,
            &mixed,
            ":memory:",
            &format!(
                "SELECT count(*),countif(value IS DISTINCT FROM hash(__salvage_rowid)) FROM read_csv('{csv}',columns={{'__salvage_rowid':'BIGINT','value':'UBIGINT'}},header=true)"
            )
        ),
        format!("{},0", 100000 - first.count)
    );
    assert_eq!(
        salvage_sql(
            &exe,
            &mixed,
            ":memory:",
            "SELECT count(distinct id) FROM 'part-*.parquet' WHERE id=__salvage_rowid"
        ),
        "100000"
    );

    let native = tmp.path().join("native");
    let report = duckdb_forensics::salvage::salvage_native(&db, &native).unwrap();
    assert_eq!(report.status, "partial");
    let table = &report.tables[0];
    assert_eq!(table.incomplete_rows, Some(first.count));
    assert_eq!(table.ranges[0].excluded, vec![0]);
    assert_eq!(table.ranges[0].missing, Some(vec![0]));
    let rows = table.rows.as_ref().unwrap();
    assert_eq!(rows.row_count, 100000);
    assert_eq!(sha256(&native.join(&rows.file)), rows.sha256);
    let content = fs::read_to_string(native.join(&rows.file)).unwrap();
    let first_row: serde_json::Value =
        serde_json::from_str(content.lines().next().unwrap()).unwrap();
    assert_eq!(first_row, serde_json::json!({"rowid":0,"values":{"1":0}}));
    for range in &table.ranges {
        for part in &range.results {
            let name = part.file.as_ref().unwrap();
            assert_eq!(part.sha256.as_ref().unwrap(), &sha256(&native.join(name)));
            let expr = if part.columns == [0] {
                "hash(__salvage_rowid)"
            } else {
                "__salvage_rowid"
            };
            let sql = format!(
                "SELECT count(*),count(distinct __salvage_rowid),min(__salvage_rowid),max(__salvage_rowid),countif(value IS DISTINCT FROM {expr}) FROM read_csv('{name}',columns={{'__salvage_rowid':'BIGINT','value':'UBIGINT'}},header=true)"
            );
            let n = range.end - range.start;
            assert_eq!(
                salvage_sql(&exe, &native, ":memory:", &sql),
                format!("{n},{n},{},{},0", range.start, range.end - 1)
            );
        }
    }
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn native_integer_values_match_duckdb_with_nulls_and_extremes() {
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db.duckdb");
    salvage_sql(
        &exe,
        tmp.path(),
        "db.duckdb",
        "SET threads=1; CREATE TABLE t AS SELECT -42::INT a, 18446744073709551615::UBIGINT b, null::INTEGER c, (i*3-12)::INTEGER d, (i//1000)::INT e, (case when i%3>0 then hash(i) end)::UBIGINT f, -2::SMALLINT g, 80::TINYINT h FROM range(10000) t(i); CHECKPOINT;",
    );
    let before = sha256(&db);
    let report = duckdb_forensics::salvage::salvage_native(&db, &tmp.path().join("parts")).unwrap();
    assert_eq!(report.status, "decoded_checkpoint", "{report:?}");
    assert_eq!(sha256(&db), before);
    let t = &report.tables[0];
    assert_eq!(t.incomplete_rows, Some(0));
    assert_eq!(t.ranges[0].results.len(), 8);
    for part in &t.ranges[0].results {
        let file = part.file.as_ref().unwrap();
        let col = &t.columns[part.columns[0]];
        let sql = format!(
            "SELECT count(*),countif(value IS DISTINCT FROM {col}::VARCHAR) FROM read_csv('parts/{file}',all_varchar=true) JOIN t ON __salvage_rowid::BIGINT=t.rowid"
        );
        assert_eq!(
            salvage_sql(&exe, tmp.path(), "db.duckdb", &sql),
            "10000,0",
            "{col}"
        );
    }
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn native_packed_and_string_rows_match_live_data() {
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    for (case, sql, n) in [
        (
            "mixed",
            "CREATE TABLE t AS SELECT (i%8-3)::int a,(i%2000)::bigint b,(i%256)::uinteger c,'text-'||(i%500) d FROM range(5000) t(i)",
            5000,
        ),
        (
            "direct",
            "CREATE TABLE t AS SELECT 'example-data-'||i||'-long-suffix' a FROM range(10000) t(i)",
            10000,
        ),
        (
            "dictionary",
            "CREATE TABLE t AS SELECT CASE WHEN i=1 THEN NULL WHEN i=2 THEN '' ELSE 'example-data-'||i||'-long-suffix' END a FROM range(10000) t(i)",
            10000,
        ),
        (
            "inline",
            r#"SET force_compression='uncompressed'; CREATE TABLE t AS SELECT CASE WHEN i%3=0 THEN NULL ELSE '中文,"'||chr(10)||i END a FROM range(10) t(i)"#,
            10,
        ),
    ] {
        let tmp = TempDir::new().unwrap();
        salvage_sql(
            &exe,
            tmp.path(),
            "db.duckdb",
            &format!("SET threads=1; {sql}; CHECKPOINT;"),
        );
        let db = tmp.path().join("db.duckdb");
        let dest = tmp.path().join("out");
        let report = duckdb_forensics::salvage::salvage_native(&db, &dest).unwrap();
        assert_eq!(report.status, "decoded_checkpoint", "{case}: {report:?}");
        let table = &report.tables[0];
        let rows = table.rows.as_ref().unwrap();
        assert_eq!(rows.row_count, n);
        let content = fs::read_to_string(dest.join(&rows.file)).unwrap();
        assert_eq!(content.lines().count(), n as usize);
        for (i, line) in content.lines().enumerate() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["rowid"], i);
            let values = match case {
                "mixed" => {
                    serde_json::json!({"0":(i%8) as i32-3,"1":i%2000,"2":i%256,"3":format!("text-{}",i%500)})
                }
                "dictionary" if i == 1 => serde_json::json!({"0":null}),
                "dictionary" if i == 2 => serde_json::json!({"0":""}),
                "inline" if i % 3 == 0 => serde_json::json!({"0":null}),
                "inline" => serde_json::json!({"0":format!("中文,\"\n{i}")}),
                _ => serde_json::json!({"0":format!("example-data-{i}-long-suffix")}),
            };
            assert_eq!(v["values"], values, "{case} row {i}");
        }
        for part in &table.ranges[0].results {
            let file = part.file.as_ref().unwrap();
            let col = &table.columns[part.columns[0]];
            let sql = format!(
                "SELECT count(*),countif(value IS DISTINCT FROM {col}::VARCHAR) FROM read_csv('out/{file}',all_varchar=true,allow_quoted_nulls=false) JOIN t ON __salvage_rowid::BIGINT=t.rowid"
            );
            assert_eq!(
                salvage_sql(&exe, tmp.path(), "db.duckdb", &sql),
                format!("{n},0"),
                "{case} {col}"
            );
        }
    }
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn auto_exports_business_tables_with_exact_multiset_readback() {
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    for (case, column) in [
        ("base", ""),
        ("date", ",DATE '2024-01-01' + i::INT d"),
        (
            "timestamp",
            ",timestamp '2024-01-01' + i * interval 1 second ts",
        ),
        ("decimal", ",(i/10)::decimal(12,2) price"),
        ("double", ",(i/10)::double price"),
        ("boolean", ",i%2=0 flag"),
        ("primary_key", ""),
        ("long_text", ",repeat('ab',40000)||i s"),
    ] {
        let tmp = TempDir::new().unwrap();
        let db = tmp.path().join("db.duckdb");
        let dest = tmp.path().join("parts");
        let sql = if case == "primary_key" {
            "CREATE TABLE orders(id INT PRIMARY KEY,label VARCHAR); INSERT INTO orders SELECT i, 'abc'||i FROM range(100)t(i); CHECKPOINT;".into()
        } else {
            format!(
                "CREATE TABLE orders AS SELECT i::int id, 'abc'||i label {column} FROM range(100)t(i); CHECKPOINT;"
            )
        };
        salvage_sql(&exe, tmp.path(), "db.duckdb", &sql);
        let before = sha256(&db);
        let result = Command::new(binary())
            .arg("salvage")
            .arg(&db)
            .args(["--strategy", "auto", "--duckdb"])
            .arg(&exe)
            .arg("--output-dir")
            .arg(&dest)
            .output()
            .unwrap();
        assert!(result.status.success(), "{case}: {result:?}");
        assert_eq!(sha256(&db), before);
        let v: serde_json::Value =
            serde_json::from_slice(&fs::read(dest.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(v["status"], "verified_checkpoint", "{case}");
        assert_eq!(v["tables"][0]["incomplete_rows"], 0);
        if case == "primary_key" {
            assert_eq!(v["engine_catalog"], "complete");
            assert_eq!(v["tables"][0]["engine_planned"], true);
        }
        let diff = salvage_sql(
            &exe,
            tmp.path(),
            "db.duckdb",
            "WITH recovered AS (SELECT * EXCLUDE(__salvage_rowid) FROM 'parts/part-*.parquet') SELECT count(*) FROM ((SELECT * FROM orders EXCEPT ALL SELECT * FROM recovered) UNION ALL (SELECT * FROM recovered EXCEPT ALL SELECT * FROM orders));",
        );
        assert_eq!(diff, "0", "{case}");
        if case == "long_text" {
            let native =
                duckdb_forensics::salvage::salvage_native(&db, &tmp.path().join("native")).unwrap();
            assert_eq!(native.tables[0].ranges[0].missing, Some(vec![2]));
            assert_eq!(native.tables[0].rows.as_ref().unwrap().row_count, 100);
        }
    }
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn native_scalar_types_preserve_scale_epoch_and_nulls() {
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db.duckdb");
    salvage_sql(
        &exe,
        tmp.path(),
        "db.duckdb",
        "SET force_compression='uncompressed'; CREATE TABLE t AS SELECT i%2=0 flag, DATE '2000-02-28'+i::int d,TIMESTAMP '1969-12-31 23:59:59.999999'+i*INTERVAL 1 MICROSECOND ts, ((i-2)/10)::DECIMAL(12,2) price, (i/2)::FLOAT f, CASE WHEN i>0 THEN (i/4)::DOUBLE END x FROM range(100)t(i); CHECKPOINT;",
    );
    let dest = tmp.path().join("native");
    let report = duckdb_forensics::salvage::salvage_native(&db, &dest).unwrap();
    assert_eq!(report.status, "decoded_checkpoint", "{report:?}");
    let text = fs::read_to_string(dest.join("rows-0000.jsonl")).unwrap();
    let rows = text
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 100);
    assert_eq!(
        rows[0]["values"],
        serde_json::json!({"0":true,"1":"2000-02-28","2":"1969-12-31 23:59:59.999999","3":"-0.20","4":0.0,"5":null})
    );
    assert_eq!(
        rows[1]["values"],
        serde_json::json!({"0":false,"1":"2000-02-29","2":"1970-01-01 00:00:00.000000","3":"-0.10","4":0.5,"5":0.25})
    );
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn engine_discovers_quoted_table_and_excludes_views() {
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db.duckdb");
    salvage_sql(
        &exe,
        tmp.path(),
        "db.duckdb",
        r#"CREATE TABLE "订,单"("q""id" INT UNIQUE); INSERT INTO "订,单" VALUES (1),(2),(3); CHECKPOINT; DELETE FROM "订,单" WHERE "q""id"=2; CREATE VIEW v AS SELECT * FROM "订,单"; CHECKPOINT;"#,
    );
    let out = tmp.path().join("out");
    let result = export_manifest(&db, &exe, &out, 0);
    assert_eq!(result["tables"].as_array().unwrap().len(), 1);
    assert_eq!(result["tables"][0]["name"], "订,单");
    assert_eq!(result["tables"][0]["declared_rows"], 2);
    assert_eq!(
        salvage_sql(
            &exe,
            &out,
            ":memory:",
            r#"SELECT sum("q""id") FROM 'part-0001.parquet'"#
        ),
        "4"
    );
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn resumable_batches_revalidate_cached_parts_and_respect_selection() {
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    let tmp = TempDir::new().unwrap();
    let db = tmp.path().join("db.duckdb");
    salvage_sql(
        &exe,
        tmp.path(),
        "db.duckdb",
        r#"CREATE SCHEMA sales; CREATE TABLE sales."t<em>" AS SELECT i::INT id,'secret'||i s FROM range(100)t(i); CHECKPOINT;"#,
    );
    let cache = tmp.path().join("cache");
    let before = sha256(&db);
    let run = |name: &str, limit: &str, exit: i32| {
        let out = tmp.path().join(name);
        let result = Command::new(binary())
            .arg("salvage")
            .arg(&db)
            .args([
                "--schema",
                "sales",
                "--table",
                "t<em>",
                "--column",
                "id",
                "--row-group",
                "0",
                "--batch-rows",
                "40",
                "--max-parts",
                limit,
                "--resume-dir",
            ])
            .arg(&cache)
            .arg("--output-dir")
            .arg(&out)
            .arg("--duckdb")
            .arg(&exe)
            .args(["--rebuild", "--html", "--format", "json"])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(exit), "{result:?}");
        let v: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(v["coverage"]["cells"], 100);
        let html = fs::read_to_string(out.join("report.html")).unwrap();
        assert!(html.contains("t&lt;em&gt;"));
        assert!(!html.contains("t<em>") && !html.contains("secret0"));
        assert_eq!(before, sha256(&db));
        v
    };
    let first = run("initial", "1", 1);
    assert_eq!(first["coverage"]["missing"], 60);
    let second = run("continued", "2", 0);
    assert_eq!(second["coverage"]["resumed_parts"], 1);
    assert_eq!(second["coverage"]["verified"], 100);
    assert_eq!(second["rebuilt"]["row_count"], 100);
    assert_eq!(
        salvage_sql(
            &exe,
            &tmp.path().join("continued"),
            "recovered.duckdb",
            r#"SELECT count(*),sum(id) FROM sales."t<em>""#
        ),
        "100,4950"
    );
    let full = run("cached", "1", 0);
    assert_eq!(full["coverage"]["resumed_parts"], 3);
    let entry = fs::read_dir(&cache)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(entry.join("data.parquet"), b"damaged").unwrap();
    let tampered = run("tampered", "3", 1);
    assert!(tampered.to_string().contains("resume_integrity_failed"));
    assert_eq!(tampered["coverage"]["resumed_parts"], 2);
}

#[test]
#[ignore = "requires DUCKDB_V2_0_0"]
fn native_batches_exceed_legacy_part_limit_and_preserve_row_ids() {
    let exe = fs::canonicalize(std::env::var_os("DUCKDB_V2_0_0").unwrap()).unwrap();
    let tmp = TempDir::new().unwrap();
    salvage_sql(
        &exe,
        tmp.path(),
        "db.duckdb",
        "SET threads=1; CREATE TABLE t AS SELECT i::BIGINT id FROM range(130000)t(i); CHECKPOINT;",
    );
    let out = tmp.path().join("native");
    let options = duckdb_forensics::salvage::Options {
        table: Some("t".into()),
        row_group: Some(1),
        batch_rows: Some(25),
        max_parts: Some(500),
        ..Default::default()
    };
    let report = duckdb_forensics::salvage::run(
        &tmp.path().join("db.duckdb"),
        Some((None, &out)),
        false,
        false,
        &options,
    )
    .unwrap();
    assert_eq!(report.status, "decoded_checkpoint");
    assert!(report.tables[0].ranges.len() > 256);
    let rows = fs::read_to_string(out.join("rows-0000.jsonl")).unwrap();
    for line in rows.lines() {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(row["rowid"], row["values"]["0"]);
    }
    assert_eq!(
        report.coverage.unwrap().decoded,
        rows.lines().count() as u64
    );
}
