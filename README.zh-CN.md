# <img src="docs/assets/mark.svg" width="42" alt=""> duckdb-forensics

[English](README.md) | **简体中文**

**定位 DuckDB 坏块、追踪 WAL 变更，抢救仍可读取的数据。**

独立开源的 Rust 命令行工具，采用 MIT 许可。离线检查无需安装 DuckDB。引擎辅助恢复使用隔离副本，需另行提供可信的 DuckDB v2.0.0 CLI。请保留静止原件并保护报告隐私。

**[下载](https://github.com/Jason-93/duckdb-forensics/releases/latest)** · [项目主页](https://jason-93.github.io/duckdb-forensics/zh.html) · [交互报告](https://jason-93.github.io/duckdb-forensics/demo/report.html) · [复现实验](https://jason-93.github.io/duckdb-forensics/case-zh.html) · [参与贡献](https://github.com/Jason-93/duckdb-forensics/blob/main/CONTRIBUTING.md)

![合成数据恢复实验终端输出节选](docs/assets/demo.gif)

**一次受控实验**中，哈希列发生单比特翻转。重建库保留了全部 100,000 个 ID，其中 67,233 行完整，32,767 个哈希值标记为缺失。83.62% 的单元格覆盖率仅适用于该样本。

## 用合成数据试运行

在源码根目录执行，需要 Rust 和 Python 3。输出目录必须是新路径。脚本自行生成输入，复核原件与损坏副本的哈希，并重新打开重建库验证。

```sh
cargo build --release --locked
python3 scripts/recovery_demo.py --tool target/release/duckdb-forensics \
  --duckdb /path/to/duckdb --output target/demo
```

打开 `target/demo/result/report.html` 并对照 `manifest.json`。

## 数据恢复流程

请在隔离环境中使用静止的证据副本，另行提供可信的 DuckDB v2.0.0 CLI。缓存、报告和导出文件可能包含敏感业务数据。

```sh
duckdb-forensics salvage evidence.duckdb --strategy auto --duckdb /path/to/duckdb \
  --table orders --column id --column label --batch-rows 50000 \
  --resume-dir ./private-cache --output-dir ./attempt-01 --rebuild --html

duckdb-forensics wal evidence.duckdb.wal --changes --format json
duckdb-forensics salvage evidence.duckdb --include-wal --through-flush last \
  --duckdb /path/to/duckdb --output-dir ./snapshot --html --rebuild
```

- **筛选与续传**。用 `--table` 精确指定表，`--schema` 默认为 `main`，可重复传入 `--column`。按 `--row-group` 筛选需要物理映射，编号从 0 开始。分批切分要求行号连续。中断后沿用同一缓存目录，把第一条命令的输出目录换成新路径即可续传。只缓存验证通过的 Parquet 分片，复用前核验文件哈希并重新对比源查询和回读结果。每种后端默认尝试 256 次，`--max-parts` 上限为 4096。可用 `--max-cells` 调整原生解码预算，用 `--max-copy-bytes` 调整主库副本预算。
- **查看变更**。`--changes` 同时启用时间线，显示表名和业务值。只解析保留在连续可信 Flush 前缀内且布局受支持的 INSERT、UPDATE、DELETE。未解码或超出保留上限的记录可能导致变更清单不完整。
- **选择快照**。主库与 WAL 匹配时，`--through-flush` 可指定可信 Flush 结束后的首个字节偏移，或用 `last` 选择最后一个可信边界。仅对临时副本取前缀。请核对 `replay.omitted_bytes` 了解排除的字节数。省略该参数时，重放要求最后一个可信 Flush 正好结束于文件末尾。
- **核对结果**。离线打开 `report.html`，可搜索表名、筛选有缺失的表并展开受影响区间。覆盖率只统计已发现表中选定的单元格。`--rebuild` 需要能读取源表类型，生成仅含数据的 `recovered.duckdb` 并重新打开验证。部分恢复的表保留 `__salvage_rowid`，整行缺失时跳过该行。缺失单元格填入 NULL，需结合 `manifest.json` 的 `ranges[].missing` 区分原始空值。约束、索引、默认值和视图不随数据重建。

## 诊断与恢复实验

```sh
duckdb-forensics wal evidence.duckdb.wal --timeline --show-names
duckdb-forensics wal evidence.duckdb.wal --timeline --resync --format json
duckdb-forensics diagnose evidence.duckdb --format html --output report.html
duckdb-forensics diagnose evidence.duckdb --catalog --format json
duckdb-forensics diagnose evidence.duckdb --native-blocks --format html --output blocks.html
duckdb-forensics diagnose evidence.duckdb --map-blocks /path/to/duckdb
duckdb-forensics recover-test ./evidence --duckdb /path/to/duckdb --workspace ./trials
```

- `--timeline` 按精确 Flush 边界对保留的记录分组，区间左闭右开。操作统计覆盖主扫描中逐帧通过检查的记录，包括断点后的记录。断点后的 Flush 仍不可信。行列数来自数据块声明，可能含内部列，不能据此认定提交行数。添加 `--show-names` 或 `--changes` 可显示可信前缀中的 schema 与表名。
- 实验性 `--resync` 在首次中断后搜索最多 8 MiB，校验工作量上限为 32 MiB，最多保留 256 个候选帧。结果不改变主扫描统计、可信 Flush 或恢复建议。
- `diagnose --catalog` 直接用 Rust 读取存储版本 69 的简单 schema 和表定义，无需安装 DuckDB。显式启用后可看到名称、列类型编号、检查点声明行数和对象文件偏移。视图、约束或未知结构可能中止解析，请核对 `catalog.status`、`stop_offset` 和声明对象数。数据块损坏时仍可能读到目录。目录链未通过校验时不输出对象。声明行数不包含后续 WAL 变化。
- `diagnose --native-blocks` 自动启用目录解析并显示对象名称，直接从校验通过的元数据映射检查点中的 Row Group、列段和物理块，无需启动 DuckDB。与 `--map-blocks` 互斥。支持部分整数、VARCHAR 和空值位图布局。常量段没有物理块，故不列出。最多保留 256 个物理段，单表无法完整解析时会省略该表的段，其他表可继续分析。
- 查看 `mapping` 判断覆盖范围。`native_checkpoint` 表示已完成支持范围内的映射，`native_partial` 表示存在未解码部分，`unavailable` 表示缺少可信目录。请同时检查 `catalog.status`、`unknowns` 和 `database.blocks.issues_omitted`。`start` 相对组起点，检查点行区间从 `row_group_start + start` 开始，长度为 `count`。物理位置由 `file_offset` 和 `stored_bytes` 给出。共享块异常只能提示潜在影响，不能据此确定具体损坏的行。
- [统一诊断](schemas/diagnostic.schema.json) 检查完整物理块及同名 WAL。HTML 可离线查看，输出只创建新文件，拒绝 .wal 和 .duckdb 后缀。可选 `--map-blocks` 通过官方引擎查询仅含主库的副本，会显示对象名称。映射仅覆盖检查点中的段，共享块异常表示相关列可能受影响。限制为主库 16 GiB、256 张表、256 个段及每个输出流 64 KiB。请检查 mapping 状态。
- [恢复实验](schemas/recovery-experiment.schema.json) 要求证据目录顶层仅有一个主库，工作目录位于证据目录外。提供可信的 v2.0.0 CLI 后，分别测试主库带 WAL、仅主库、按合格候选位置截断临时 WAL 的独立副本。跳过存在标识或迭代冲突的组合。标识未知时允许测试完整组合，请核对 `wal_pairing`。扫描通过列哈希读取基表并统计行数，空值表示无法确认。行数更多不代表更正确。结束时重新核验原件并清理临时副本。JSON 进程日志可能包含敏感元数据。
- 每种方案的副本预算默认 16 GiB，可用 `--max-copy-bytes` 调整。单次进程超时 30 秒。扫描最多 256 张基表，设置 DuckDB 内存 512 MB、临时文件 256 MB 和两个线程。这些设置不提供原生进程沙箱。

## 实验性检查点数据抢救

```sh
duckdb-forensics salvage evidence.duckdb --format json
duckdb-forensics salvage evidence.duckdb --duckdb /path/to/duckdb --output-dir ./rescued
```

第一条命令只生成计划，默认不调用 DuckDB，也不写文件。它会显示表名和列名。每个行组按受影响的数据段和有效性位图边界切分，区间为左闭右开。清单中的列编号从 0 开始，对应表的 `columns`。多个列共用坏块时，相关范围都列入 `excluded`。无法完整映射的表会记录跳过原因。

第二条命令需要可信的 DuckDB v2.0.0 和一个尚不存在的目录。请使用静止的证据副本，在隔离环境中运行，并保护输出目录中的敏感数据。只复制主库，**不重放 WAL**，因此可能遗漏后续插入和更新，也可能导出后来已删除的行。副本上限为 16 GiB，每次进程调用限时 30 秒，默认最多尝试 256 次导出。多列一起读取失败后逐列重试。DuckDB 扫描时可能访问选定范围外的坏块。

查看 [manifest.json 的格式](schemas/salvage.schema.json)。只有 `verified` 分片才会保留 Parquet 文件和 SHA-256。分片含原检查点的 `__salvage_rowid`，同表同快照内可用它对齐各列。工具对比源查询与回读的行数、行号唯一性和边界、整行哈希异或值。验证无法证明业务数据正确。`incomplete_rows` 在计划中为 null，导出后统计至少缺一列的声明行数，不能据此认定永久丢失。目录不完整时，清单可能遗漏整张表。

计划或完整检查点导出成功返回 0。部分导出返回 1，仍可使用清单中已验证的分片。`--fail-on corruption` 检出损坏也返回 1。参数或操作错误返回 2，缺少清单的输出应视为未完成。

### 自动抢救检查点数据

```sh
duckdb-forensics salvage evidence.duckdb --strategy auto --duckdb /path/to/duckdb --output-dir ./rescued-auto
```

提供 `--duckdb` 后，默认策略为 `engine`。当原生目录或物理映射不完整时，两种引擎策略都会从只读副本补查基表，覆盖带主键、唯一约束或未知存储布局的表。只处理基表。程序会核对表数、列数和列顺序。补查上限为 256 张表、16,384 列和 64 KiB 的目录响应。遇到冲突的表会被跳过。已知坏块的排除范围保持不变。

`--strategy auto` 先尝试 Parquet 导出。单列读取失败且 Rust 有对应的检查点映射时，再尝试原生 CSV 解码。不会用原生结果覆盖回读不一致、超时或已排除的范围。该模式需要可信的 DuckDB v2.0.0，不能与 `--include-wal` 或 `--native` 组合。自动模式只输出分片和清单，可按同表的 `__salvage_rowid` 对齐 Parquet 和 CSV。

- `engine_catalog` 表示补查结果，`engine_planned` 表示范围来自引擎扫描。此时 `group: 0` 是逻辑区间编号，`visible_rows` 是实际可见行数，删除后的行号间隙不算数据损失。若扫描失败，`incomplete_rows` 为 null，行数未知。
- `verified` 指通过引擎回读的 Parquet，`decoded` 指只经过原生解码的 CSV。`engine_failure` 保留触发回退的原因。只要使用了原生补救，即使全部覆盖，整体状态也只标为 `decoded_checkpoint`。有缺失时返回 `partial` 和退出码 1。

### 包含已提交的 WAL 变化

```sh
duckdb-forensics salvage evidence.duckdb --include-wal --duckdb /path/to/duckdb --output-dir ./replayed
```

未指定 `--through-flush` 时，此选项要求同名伴随 WAL 与主库的标识和检查点迭代匹配，WAL v2 扫描完整，最后一条可信 Flush 恰好结束于文件末尾。校验失败时停止，不自动截断或退回旧检查点。每个输入文件上限 16 GiB。请在隔离环境中使用可信的 DuckDB v2.0.0，并预留主库、WAL、重建库和导出文件所需的空间。

DuckDB 只读打开临时副本对，应用 WAL 中的变化，将可见数据复制到新库后重新映射并导出 Parquet。得到的是应用变化后的快照，包含插入、更新和删除的结果。行号只在新快照内有效。清单的 `replay` 记录 WAL 哈希、Flush 末尾偏移和重建库哈希。`verified_replay` 表示支持范围内的重建数据通过导出回读。若完整复制失败，请另行尝试默认检查点模式。该选项无法与 `--native` 组合。

### 跳过坏块，原生导出并重组行

```sh
duckdb-forensics salvage evidence.duckdb --native --output-dir ./rescued-csv
```

当 DuckDB 扫描整组数据遇到坏块时，可独立尝试此模式。它从主库副本直接读取健康区间，无需安装 DuckDB。输出目录必须是新路径，包含敏感数据。仅处理检查点，不包含 WAL 变化。支持 8、16、32、64 位有符号和无符号整数，覆盖未压缩、常量、部分 RLE 和 BitPacking 模式 3、4、5。VARCHAR 支持未压缩内联字符串和部分 DICT_FSST 字典及压缩符号表。外部溢出块、未知编码和未识别的有效性布局会被跳过或标记失败。

原生模式还支持 BOOLEAN、DATE、微秒 TIMESTAMP、精度不超过 18 位的 DECIMAL，以及常量或未压缩的有限 FLOAT 和 DOUBLE。日期限定为公元 0001 到 9999 年。JSONL 中日期、时间戳和定点数使用字符串保留精度。ALP 浮点压缩和 ZSTD 长文本请使用引擎导出。行组边界及列指针可独立验证时，未知编码只影响相应列。

每个 CSV 对应一列的一个区间。按 `manifest.json` 中的表、列编号和 `__salvage_rowid` 对齐，`value` 空字段表示数据库中的 NULL。缺失的分片代表未知值，请勿自动填成 NULL。大整数建议按文本导入，避免精度损失。状态 `decoded` 表示已完成原生解码，未经过引擎回读。全部覆盖时为 `decoded_checkpoint`，部分覆盖时为 `partial`，退出码为 1。

每张有可恢复数据的表还会生成 `rows-*.jsonl`，每行包含 `rowid` 和以列编号为键的 `values`。例如 `{"rowid":7,"values":{"0":42,"2":null}}` 中，第 1 列未知，第 2 列为 SQL NULL。完全缺失的行不生成记录。按清单的 `ranges[].missing` 核对每个区间的缺失列。CSV 中带引号的空字符串与无引号的 NULL 不同。导入电子表格时请按文本读取，避免将不可信字符串当成公式。

单次原生导出最多保留 64 MiB 解码文本，每个区间最多同时重组 200 万个单元格。每次默认最多尝试 256 个分片，读取 4,096 次物理块，尝试解码 1,600 万个单元格，每个区间最多 1,048,576 行。原生映射最多保留 16,384 个数据段和有效性段，含常量段。

## 支持范围与验证状态

| 能力 | 状态 | 验证方式与边界 |
|---|---|---|
| Main Header、Database Header、文件长度与 Block 布局 | 支持 DuckDB v2.0.0 / storage compatibility 69 | 官方 fixture、公开故障样本、proptest、校验和测试 |
| 明文 Block 校验和、`meta_block` / `free_list` 链 | 支持默认 8 字节 Block Header | 全量与按需扫描、短读、循环、越界、稀疏文件和资源限制测试 |
| 未加密 WAL v2 的帧、Flush、Checkpoint 外层结构 | 支持 | 独立 manifest、随机字节和极端长度测试、精确 JSON 往返 |
| `recover-plan` 恢复建议 | **实验性** | 只生成建议数据，不执行，不承诺无损恢复 |
| 官方 DuckDB 对照检查（Oracle） | **实验性** | 模拟进程测试为必选项；真实引擎测试需显式提供 `DUCKDB_V2_0_0` |
| 其他 DuckDB 版本、加密内容、大端或其他 Block Header 布局 | 不支持 | 报告 `unsupported` 或 `unknown`，不按已知布局猜测 |

CI 配置会在 Linux、macOS 和 Windows 上构建并运行测试。某个平台的本机结果不能替代其余平台的 CI 结果。

### 明确不支持的功能

离线 Rust 解析器不解析 DuckDB v1.x 主文件、WAL v1/v3、加密内容、完整 Catalog、free-list 业务内容、完整 Row Group 语义或任意压缩格式。显式使用 `salvage --native` 或 `--strategy auto` 时，Rust 可导出支持的标量数据。原生模式不会重放 WAL、触发 checkpoint、截断文件或生成替代数据库。DuckLake、Parquet 和 MotherDuck 同样不在支持范围内。

**检查通过只表示已覆盖的项目未发现问题，不代表数据库一定健康，也不代表 DuckDB 一定能打开它。** 格式依据和未覆盖范围见 [FORMAT_NOTES.md](FORMAT_NOTES.md)。

## 构建

需要稳定版 Rust 和 Cargo：

```sh
cargo build --workspace
```

可执行文件位于 `target/debug/duckdb-forensics`。

## 命令用法

### 检查数据库文件头

```sh
duckdb-forensics inspect <DB_PATH> [--format text|json] [--output PATH] [--hide-path]
```

```sh
# 在终端查看文本报告
duckdb-forensics inspect evidence.duckdb

# 输出 JSON，但不记录规范化后的输入路径
duckdb-forensics inspect evidence.duckdb --format json --hide-path

# 将文本报告写入另一个文件
duckdb-forensics inspect evidence.duckdb --output inspection.txt
```

JSON 字段约束见 [`schemas/inspection-report.schema.json`](schemas/inspection-report.schema.json)。

### 检查 WAL，不重放 Entry

```sh
duckdb-forensics wal <WAL_PATH> [--timeline [--show-names]] [--changes] [--resync] [--format text|json] [--output PATH]
```

```sh
duckdb-forensics wal evidence.duckdb.wal
duckdb-forensics wal evidence.duckdb.wal --format json --output wal-report.json
```

该命令只读取指定 WAL，不会写入或截断它，也不会打开对应的数据库。支持 WAL v2 的版本对象、`length + checksum + Payload` 帧、WALType 外层结构、精确的 WAL_FLUSH 和 Checkpoint Marker。默认帧扫描中，普通 Insert、Update、Catalog 等业务 Payload 保持 `not_decoded`。

WAL v1、加密 WAL v3 和未知版本返回 `unsupported_wal_version`，不会强行套用 v2 解析规则。JSON 字段约束见 [`schemas/wal-report.schema.json`](schemas/wal-report.schema.json)。

### 校验主文件和 Meta Block 链

```sh
duckdb-forensics verify <DB_PATH> [--blocks] [--format text|json] [--duckdb PATH]
```

默认检查文件头、所选 Database Header 描述的文件布局，以及它引用的 `meta_block` 和 `free_list` 链。链访问到的 Block 也会校验 checksum。加上 `--blocks` 后，还会逐个校验文件中的所有完整物理 Block。

单个 Block 损坏不会中止其他独立检查。`block_count` 之后的完整 Block 单独列出，因为 DuckDB 可能把它们视为隐式 free list；未被访问的 Block 不会被判为健康或空闲。每条链独立检测循环，跨链共享节点不直接视为损坏。

`complete` 只表示本次检查已完成，不是数据库健康证明。JSON 字段约束见 [`schemas/verify-report.schema.json`](schemas/verify-report.schema.json)。

### 生成恢复建议

```sh
duckdb-forensics recover-plan <EVIDENCE_DIR> [--format text|json] [--duckdb PATH]
```

命令先递归清点并哈希目录中的普通文件，再分析顶层唯一的 `.duckdb` 及其同名 `.wal`，最后重新核对文件集合和哈希。缺少数据库、存在多个候选数据库、清单不完整或文件在分析期间发生变化时，都不会给出恢复动作。

WAL 版本头的 `db_identifier_hex` 用于与主文件标识比对，Checkpoint 迭代号与选中的 Database Header 比对。`observed_facts.wal_pairing` 可为 `matched`（一致）、`mismatched`（标识冲突）、`checkpoint_inconsistent`（迭代号不同）或 `unknown`（证据不足）。未检查配对时为 `null`。迭代号不同需要进一步核实检查点历史，不能据此认定文件损坏。分析复用首次清单的哈希，结束后独立重新计算并核对。

只有主库默认检查通过、标识与迭代号均匹配、证据未变化，且连续验证的 `last_good_flush` 后面仅有一个截断或校验失败的末帧时，才考虑 `candidate_wal_truncation`。完整但尚未 Flush 的记录不会触发建议。启用 Oracle 时，副本打开成功或结果无法判定也会阻止建议。手动截断可能丢失 `[target_offset, wal_file_size)` 内的全部数据，必须仅在副本上操作并重新验证。

`recover-plan` 不会执行截断、删除、改名或覆盖。JSON 字段约束见 [`schemas/recovery-plan.schema.json`](schemas/recovery-plan.schema.json)。

## 官方 DuckDB 对照检查（实验性）

`verify` 和 `recover-plan` 都接受 `--duckdb PATH`，但只使用用户明确提供的官方 DuckDB v2.0.0 可执行文件，不会自动搜索或下载。

执行流程如下：

1. 在 `:memory:` 中运行 `SELECT version()`，确认版本严格为 v2.0.0。
2. 将数据库及关联 WAL 复制到临时工作目录。
3. 通过初始化配置禁用 known-extension 的自动安装和加载。
4. 仅对副本执行 `ATTACH ... (READ_ONLY)` 和最小只读查询。原始文件路径不会传给 DuckDB。

每次调用记录参数、退出状态、stdout/stderr、超时和截断状态。每个输出流最多保留 64 KiB；非法 UTF-8 会记录有效性标志和原始 hex。默认超时为 30 秒，超时进程会被终止并回收。

对照结果分为 `agreement`、`disagreement` 和 `not_comparable`。DuckDB 能打开副本不代表所有 Block 都健康，也不能推翻已发现的 checksum 问题。临时目录和外部进程输出可能随运行变化，做 JSON 逐字节比较时需要考虑这一点。

## 报告格式与诊断分类

各类报告都使用 schema version `1`，各自的必填字段见 schemas 目录。

- `input`：输入路径及其编码、文件大小、SHA-256。无法取得哈希时使用 `null`。
- `observations`：直接观察到的值，包含 `name`、`structure_path` 和可选的 `file_offset`。
- `findings`：问题代码、分类、严重程度、位置、证据、处理建议和置信度。
- `inferences`：与直接观察分开的推断，例如可能有效的 Header、可能过期的 Header 或可能的撕裂写入。
- `checks_passed`、`checks_failed`、`checks_skipped`：各项检查的结果。
- `coverage`：已检查和未检查的范围。
- `unknowns`：受证据、格式支持或资源预算限制而无法确认的内容。

`findings[].category` 的含义如下：

| 分类 | 含义 |
|---|---|
| `corruption` | 发现明确的结构或完整性违例；不代表已经确定物理原因 |
| `unsupported` | 文件使用的版本或功能不在支持范围内 |
| `limit` | 达到资源或报告保留上限；剩余范围未检查，不能据此判断损坏 |
| `unknown` | 当前证据不足，或结果无法与现有检查直接对应 |
| `informational` | 空 WAL、额外 Block、零填充尾部等观察信息 |

所有命令默认在分析完成后返回 0。加上 `--fail-on corruption` 后，报告中包含 `corruption` 分类时，命令会先输出报告再返回 1。参数、I/O、序列化和输出安全错误返回 2。

### 文本、路径与数字

- 文件头中的非法 UTF-8 不会被替换后冒充正常文本：文本字段为 `null`，并保留原始 hex 和 UTF-8 有效性标志。
- 非 Unicode 路径使用明确、可逆的编码，不做静默替换。
- JSON 整数覆盖完整 `u64` 范围。读取方必须使用 64 位整数；JavaScript 默认 Number 在 2^53 以上会丢精度。
- 百分比使用精确 JSON 浮点往返测试，避免序列化后再读取时出现最低位差异。
- `--hide-path` 只隐藏 `input.path`，不影响文件大小、哈希、偏移或诊断。

### WAL 特有字段

`actual_length` 是文件中实际存在、且不超过 `declared_length` 的 Payload 字节数。`last_good_flush` 只接受从版本对象开始、连续完整且 checksum 和类型检查均通过的前缀，并要求前缀以精确的 WAL_FLUSH 结束。它不一定是应用已确认的最后提交，也不自动构成安全截断点。

早期 Entry 出错后，仍可能观察到后续物理上有效的 Flush，但这些 Flush 不会恢复前缀连续性。checksum 不匹配不能单独证明撕裂写入，零填充尾部也只是现场证据。

## 只读与输出安全

- 所有输入都以只读方式打开；设备、FIFO、目录等非普通输入会被拒绝。
- 未指定 `--duckdb` 或 `--map-blocks` 时，不调用 DuckDB，不创建 WAL，不触发 checkpoint，也不修改输入。
- `inspect` 和 `wal` 只能通过 `--output` 写报告；`verify` 和 `recover-plan` 只写 stdout。
- 输出路径指向输入本身、其符号链接或硬链接时会被拒绝。实现同时检查已打开文件的身份，覆盖 Unix 和 Windows；截断输出前还会再检查一次。
- Oracle 的写入限制在临时副本目录。`recover-plan` 最后会重新核对原文件集合和哈希。
- 报告中的修复建议只是文本，工具不会执行。

### 威胁模型与免责声明

文件字节、声明长度、指针、目录深度和文本编码都按不可信输入处理。资源预算用于限制意外资源消耗，但不是 wall-clock 或内存沙箱；预算内的稀疏文件仍需线性 I/O 才能计算哈希。

文件在分析期间被外部进程修改时，工具只能尽力发现，不能抵御恶意本地进程。用户提供的 Oracle 可执行文件必须可信；副本隔离不等于原生代码沙箱。

任何报告都不保证数据库健康、提交持久性、完整损坏检测、可恢复性或无损恢复。请保留原始文件，并始终在副本上进行后续数据库操作。

## 资源限制

| 项目 | 默认限制与行为 |
|---|---|
| 主文件大小 | 1 TiB；超限在哈希和解析前停止，SHA-256 保持 `null` |
| Header 读取 | 最多三个固定 4096 字节页面 |
| 哈希与 WAL 分块读取 | 固定 1 MiB 缓冲区，不按声明长度分配内存 |
| WAL Entry 候选数 | 1,000,000 |
| 单个 WAL Payload | 256 MiB |
| WAL 报告保留量 | Entry 和已确认 Flush 各 10,000；Finding 和 Unknown 各 1,000 |
| Meta Block 链 | 每条链最多 1,000,000 个节点，使用独立 visited 集 |
| Block 缓冲区与异常 | 16–256 KiB 缓冲区；最多保留 1,000 条异常 |
| Recovery 清单 | 最多 100,000 个目录项、64 层目录、1 TiB 总哈希字节，迭代遍历并在超限时停止 |
| Oracle | 默认 30 秒超时，每个输出流最多保留 64 KiB |

WAL 的扫描总数、报告保留数、省略数和 `report_limits` 分开记录。未保留的 Entry 不会被当成不存在或健康。达到资源限制会产生 `limit` 诊断，并保留停止偏移和未覆盖范围，不会被归为 corruption。

## 测试、故障样本与 CI

常规检查命令：

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

默认测试离线运行，故障样本测试需要 Python 3。Unix 系统可运行 `DUCKDB_V2_0_0=/path/to/duckdb cargo test --locked --test oracle_cli -- --ignored`，检查官方引擎能否打开副本，并验证 INSERT、UPDATE、DELETE 后进程中断留下的 WAL。macOS CI 校验指定版本 CLI 压缩包的哈希后执行这两项测试。

### 属性测试与最小复现

proptest 覆盖任意字节、短输入、极端长度和偏移、Meta Block 损坏、JSON 往返以及输入只读性。测试不仅要求“不 Panic”，还检查实际偏移不越过 EOF、计数一致、百分比有限、Flush 不得伪造等不变量。

单独重跑一个属性：

```sh
cargo test -p duckdb-forensics --test parser_properties extreme_wal_lengths_never_panic -- --exact
```

失败时保留自动缩小的输入和 `*.proptest-regressions` 文件。诊断后应加入确定性回归或公开故障样本，不得删除、忽略或放宽无法解释的断言。

### 公开故障样本

```sh
python3 scripts/generate_fault_corpus.py --output target/fault-corpus

# 可选：额外生成 2 TiB 稀疏资源限制案例
python3 scripts/generate_fault_corpus.py --output target/fault-corpus-sparse --include-sparse
```

`corpus/manifest.json` 记录独立计算的源/输出哈希、字节 patch、预期分类和偏移。默认生成 15 个小型案例；稀疏案例只在显式指定 `--include-sparse` 时生成。输出目录与原始文件分离，不会覆盖证据。

正常 fixture 和 WAL 样本可分别重建：

```sh
python3 scripts/generate_fixture.py
python3 scripts/generate_wal_fixtures.py
```

已有官方 v2.0.0 可执行文件时，可运行 `python3 scripts/generate_fixture.py --duckdb /path/to/duckdb-v2.0.0`。数据库 fixture 包含随机标识符，因此重建后结构等价，但不要求逐字节一致；WAL 生成器只使用 Python 标准库，输出是确定性的。

### 持续集成

CI 在 Linux 上执行格式检查、clippy、全部测试、Corpus 可重复性检查和构建，并在 Linux、macOS、Windows 矩阵上分别构建和测试。真实 DuckDB 下载不是 CI 的必需步骤。

## Workspace 结构

- `crates/duckdb-format`：固定页与标量解析、DuckDB checksum、checked Block/Meta 布局计算、WAL v2 帧和外层结构。
- `crates/duckdb-report`：报告类型、诊断分类、JSON 序列化和文本渲染。
- `crates/duckdb-forensics`：只读分析流程、恢复建议、Oracle 隔离执行、CLI、流式读取和资源限制。
- `schemas/`：`inspect`、WAL、Verify、Recovery 四份 JSON Schema，以及共享定义 `report-common.schema.json`。
- `corpus/`：公开故障样本的独立 patch 与预期结果。
