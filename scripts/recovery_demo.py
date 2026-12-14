"""Generate and verify an isolated, synthetic DuckDB recovery example."""
import argparse
import hashlib
import json
import shutil
import subprocess
from pathlib import Path


def run(*args, expected=0):
    process = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if process.returncode != expected:
        raise RuntimeError(process.stderr + process.stdout)
    return process.stdout.strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).digest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duckdb", type=Path, required=True)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="New directory")
    args = parser.parse_args()
    engine = args.duckdb.resolve(strict=True)
    tool = args.tool.resolve(strict=True)
    work = args.output.resolve()
    work.mkdir(parents=True, exist_ok=False)
    clean = work / "clean.duckdb"
    damaged = work / "damaged.duckdb"
    result = work / "result"
    cli = [engine, "-init", work / "empty.sql", "-csv", "-noheader"]
    (work / "empty.sql").touch(exist_ok=False)
    if run(*cli, ":memory:", "-c", "SELECT version()") != "v2.0.0":
        raise RuntimeError("Use DuckDB v2.0.0")
    run(*cli, clean, "-c", """
        SET threads=1;
        CREATE TABLE data AS SELECT hash(i)::UBIGINT h, i::INTEGER id
        FROM range(100000) t(i);
        CHECKPOINT;
    """)
    original = digest(clean)
    layout = json.loads(run(tool, "diagnose", clean, "--native-blocks", "--format", "json"))
    segment = next(s for s in layout["segments"] if s["column_name"] == "h"
                   and s["start"] == 0 and not s["validity"])
    offset = segment["file_offset"]
    shutil.copyfile(clean, damaged)
    with damaged.open("r+b") as stream:
        stream.seek(offset)
        byte = stream.read(1)[0]
        stream.seek(offset)
        stream.write(bytes([byte ^ 1]))
    before = digest(damaged)
    print(f"Flipped one bit at byte {offset} in block {segment['block_id']}")
    print(run(tool, "salvage", damaged, "--strategy", "auto", "--duckdb", engine,
              "--output-dir", result, "--html", "--rebuild", expected=1))
    manifest = json.loads((result / "manifest.json").read_text())
    missing = segment["count"]
    coverage = manifest["coverage"]
    counts = run(*cli, "-readonly", result / "recovered.duckdb", "-c", f"""
        SELECT count(*), count(distinct id), count(h),
               countif(h != hash(id::BIGINT)), countif(id != __salvage_rowid),
               countif((h IS NULL) != (id < {missing})), min(id), max(id)
        FROM data
    """)
    if (manifest["status"] != "partial" or coverage["missing"] != missing
            or coverage["verified"] != 100000 or coverage["decoded"] != 100000 - missing
            or counts != f"100000,100000,{100000-missing},0,0,0,0,99999"
            or before != digest(damaged) or original != digest(clean)
            or not (result / "report.html").is_file()):
        raise RuntimeError(f"Unexpected recovery result: {coverage}, {counts}")
    print("Reopen checks passed. Both input hashes unchanged.")
    print(result / "report.html")


if __name__ == "__main__":
    main()
