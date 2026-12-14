# Contributing

Reproducible synthetic failures and new storage layouts are particularly useful. Start with the [recovery experiment](scripts/recovery_demo.py) or the deterministic fixtures under `corpus/`.

## Reporting a problem

Use the issue templates. Include tool and engine versions, OS, storage version if known, a minimal command with placeholders, and expected versus actual behavior. Distinguish native decoding from engine readback. Report what remains unknown.

Never attach a production database, WAL, exported rows, cache or unreviewed report. Even schema names and paths may be sensitive. Prefer SQL using `range()` and deterministic values. Reproduce on a disposable copy with a stopped writer. For security-sensitive findings, use GitHub private vulnerability reporting if available. Keep details out of public issues.

## Testing a change

Run from the repository root with stable Rust and Python 3.

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

On Unix, use a trusted DuckDB v2.0.0 executable for the engine tests.

```sh
DUCKDB_V2_0_0=/absolute/path/to/duckdb cargo test --locked --test oracle_cli -- --ignored
```

Include regression tests for parser bounds, unsupported layouts and unchanged inputs as appropriate. Update JSON schemas with report changes. Keep the English and Chinese guides in sync. Pages serves `docs/` directly. Only publish reviewed, synthetic demo files. Do not commit the generated databases or exports.
