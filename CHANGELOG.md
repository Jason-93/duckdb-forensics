# 0.6.0

This release brings the 0.3–0.6 development milestones together.

- **Recovery coverage** — Engine inventory on isolated copies, automatic per-column retries and native scalar decoding. Reported physical mappings remain distinct from engine-only scans.
- **Larger cases** — Table, column and physical row group selection, bounded row batches, explicit budgets and a reusable Parquet cache. The manifest includes per-column, table and overall counts.
- **WAL investigation** — Opt-in native changes for supported flat v2 DML chunks. Explicit trusted Flush boundaries can materialize earlier snapshots or recover a confirmed prefix despite trailing damage.
- **Delivery** — Standalone interactive HTML, data-only DuckDB rebuild with reopen checks, and per-platform binary packaging. The trusted DuckDB CLI is supplied separately.

Keep evidence static. Recovery outputs and resume caches contain sensitive data. Read the limitations in the README before using partial results. A successful readback does not establish business correctness or transaction acknowledgement.
