# PostgreSQL 运行时接线：最小改造清单

状态：**仅清单，未实现。** 当前运行时仍然只使用单机 SQLite。设置 `BOXROUTER_DATABASE_URL` 时，`BoxRouter()`、`boxrouter serve`、`boxrouter doctor` 等入口会抛出 `RuntimeError` 并拒绝启动，不会静默退回 SQLite。本清单不改变这一行为。

本文行号基于本轮开发后的代码（见开发报告中的提交哈希），后续改动会让行号漂移，请以函数名为准。

## 1. 为什么不能只替换 `GovernanceStore`

`GovernanceStore` 自己持有一个 `sqlite3.Connection`，但多个模块绕过它的方法，直接拿 `store._conn` 执行 SQL。任何一个模块仍直接使用 SQLite 连接，PostgreSQL 模式下就会出现“一部分状态在 PG、一部分在 SQLite”的分裂。

| 位置 | 直接使用 SQLite 连接的方式 | 规模（本轮统计） |
|---|---|---|
| `boxrouter/governance.py` `GovernanceStore.__init__` (约 62 行) | `sqlite3.connect(db_path, check_same_thread=False, timeout=15.0, isolation_level=None)`，`row_factory = sqlite3.Row` | `_conn` 引用 102 处 |
| `boxrouter/security.py` `SQLiteAPIKeyStore.__init__` (约 314 行) | 自己再开一个 `sqlite3.connect` 到同一个文件，建 `api_keys` 表 | `_conn` 引用 10 处 |
| `boxrouter/finops.py` `FinOpsManager` | `self.store._conn.execute(...)` / `executescript`，含 `BEGIN IMMEDIATE` 预算事务 | `_conn` 引用 56 处 |
| `boxrouter/sessions.py` `SessionManager` | `self._router.store._conn` / `conn`，含 `BEGIN IMMEDIATE` 恢复抢占事务、`PRAGMA table_info` 迁移 | `_conn` 引用 33 处 |
| `boxrouter/vault.py` `SecretVault` | `self._router.store._conn`，建 `secrets`、`sandbox_secret_redactions` 表 | `_conn` 引用 9 处 |
| `boxrouter/pool.py` | `self._router.store._conn.execute` | 1 处 |
| `boxrouter/scheduler.py` | `store._conn.execute` | 1 处 |
| `boxrouter/diagnostics.py` | `router.store._conn.execute(... sqlite_master ...)` | 1 处 |
| `boxrouter/client.py` | 本轮新增：通过 `self.store._conn` 读写 `spawn_provider_intents` | 4 处 |
| `boxrouter/storage/migrator.py` | 只读导出 SQLite 快照（迁移工具，不是运行时） | 可保留 |
| `boxrouter/storage/postgres.py` `PostgresCoordinationStore` | 已有 psycopg 实现，但只覆盖协调子集（provider lease、pool checkout、claim_next_task、worker heartbeat、readiness），没有接入运行时 | 可复用其连接与迁移写法 |

运行时入口：

- `boxrouter/client.py` `BoxRouter.__init__`：读取 `BOXROUTER_DATABASE_URL`，非空即拒绝；否则 `GovernanceStore(db_path=db_path)`。
- `boxrouter/server.py` `create_app`：`BOXROUTER_DB_PATH`，并在文件库上创建 `SQLiteAPIKeyStore(store_path)`。
- `boxrouter/mcp_server.py` `persisted_key_db_path` / `build_mcp_key_manager`：stdio MCP 直接按 `BOXROUTER_DB_PATH` 打开 `SQLiteAPIKeyStore`。
- `boxrouter/cli.py`：`serve`、`worker`、`doctor` 等都以 `--db-path` / `BOXROUTER_DB_PATH` 传 SQLite 路径。

## 2. 需要抽象的接口

建议新增一个很薄的数据库访问层，而不是把每个模块改成各自判断后端：

1. **连接与方言接口 `Database`**
   - `execute(sql, params) -> Cursor`，`executemany`，`executescript(sql)`
   - 占位符：内部统一写 `?`，PG 实现转换为 `%s`（注意 SQL 字符串字面量中的 `?` 和 `||`）
   - 行对象：统一支持按列名和按位置访问（SQLite `Row` 与 psycopg `dict_row` 行为不同）
   - `rowcount` 语义一致（sessions 的条件 UPDATE 依赖 `cur.rowcount == 1` 判断抢占是否成功）
2. **事务接口**
   - `begin_write()`：SQLite 为 `BEGIN IMMEDIATE`；PG 为 `BEGIN` 加适当的行锁或 `pg_advisory_xact_lock`
   - `commit()` / `rollback()`；SQLite 在无事务时 `ROLLBACK` 会抛 `sqlite3.OperationalError`，当前代码吞掉它，PG 实现要等价处理
   - 进程内锁：现在所有写路径依赖 `store._lock`（`threading.RLock`）。多副本下进程内锁无效，必须由数据库事务/锁保证
3. **Schema 与迁移接口**
   - `table_exists(name)`：替代 `sqlite_master` 查询
   - `columns(table)`：替代 `PRAGMA table_info`
   - `list_triggers(table)`：替代审计触发器检查中的 `sqlite_master`
   - 版本化迁移表（可沿用 `PostgresCoordinationStore.run_migrations` 的 `schema_migrations`）
4. **键值存储接口 `APIKeyStore`**（协议）：`load_all()`、`save(rec)`、`close()`。`APIKeyManager.attach_store` 已按方法调用，不依赖 SQLite 类型，新增 `PostgresAPIKeyStore` 即可。
5. **配置解析**：统一决定后端。`BOXROUTER_DATABASE_URL` 为 `postgresql://` / `postgres://` 时选择 PG；为空时保持 SQLite 默认；无法识别的 scheme、缺少 psycopg、连接失败都必须报错退出，**不得退回 SQLite**。

## 3. SQLite 方言差异清单（需要逐条翻译）

| 差异 | 出现位置 |
|---|---|
| `PRAGMA journal_mode/synchronous/busy_timeout` | `governance.py` 69–71，`security.py` 318–319 |
| `PRAGMA table_info(...)` | `governance.py` 345，`finops.py` 435、443，`sessions.py` 199 |
| `sqlite_master` | `governance.py` 75、81、1702，`diagnostics.py` 103 |
| `BEGIN IMMEDIATE` | `governance.py` 357，`finops.py` 1261、1382，`sessions.py` 802 |
| `INSERT OR REPLACE` | `governance.py` 661、1436、1544，`finops.py` 505、935，`sessions.py` 385，`client.py`（`spawn_provider_intents`） |
| `INSERT OR IGNORE` | `finops.py` 461 |
| `ON CONFLICT(...) DO UPDATE` | `governance.py` 382、414、624，`finops.py` 1509，`vault.py` 278，`security.py` 397（PG 支持，但需确认冲突目标有唯一约束） |
| 审计追加式触发器（`RAISE(ABORT, ...)`） | `governance.py` 256–275：需改写为 PL/pgSQL 触发器函数，并在完整性检查中查询 `pg_trigger` |
| 字符串拼接 `||` | `sessions.py` 1154（两边都支持，但 NULL 行为需核对） |
| 类型：`INTEGER` 布尔、`REAL`、ISO 文本时间戳 | 全库；PG 可用 `BOOLEAN`/`DOUBLE PRECISION`/`TIMESTAMPTZ`，或保持文本以减少行为差异 |
| `executescript` | `governance.py` 88，`finops.py` 307，`sessions.py` 107，`vault.py` 75（psycopg 可执行多语句，但参数规则不同） |

## 4. 建议的最小实施顺序

1. 引入 `Database` 抽象，SQLite 实现包装现有连接；把上表所有 `store._conn` 直接访问改为 `store.db`。**此步不引入 PG**，全量测试必须与现在完全一致。
2. 把方言相关语句（PRAGMA、sqlite_master、INSERT OR REPLACE/IGNORE、BEGIN IMMEDIATE、触发器）收敛到方言方法。
3. 实现 PG 版 `Database`，建表 DDL 与迁移；先跑 `GovernanceStore` 的单元测试。
4. 实现 `PostgresAPIKeyStore`，让 server 与 stdio MCP 在 PG 模式下使用它。
5. 放开 `BOXROUTER_DATABASE_URL`：仅当 PG 连接、迁移、密钥存储全部成功时启动；任何失败都报错退出，不退回 SQLite。
6. 多副本并发验证：多个 API/worker 进程连同一个 PG，复跑预算预留、任务领取、会话恢复抢占、密钥轮换/吊销跨进程可见性测试。
7. 数据迁移：扩展 `storage/migrator.py`，把 SQLite 全表（含 finops、sessions、vault、api_keys、spawn_provider_intents）导入 PG 并核对行数。

## 5. 验收条件（实现后）

- 未设置 `BOXROUTER_DATABASE_URL` 时，行为与当前 SQLite 默认完全一致，现有测试全部通过。
- 设置 PG 地址但 PG 不可用、psycopg 未安装或迁移失败时，启动失败并给出明确错误；检查没有新建或写入 SQLite 文件。
- PG 模式下，`api_keys`、审计、预算、会话等所有表都在 PG 中，SQLite 文件不被创建。
- 两个以上进程同时操作同一 PG 时，预算不超额、同一任务不被重复领取、同一会话恢复只成功一次。

## 6. 本轮为什么停在清单

接线涉及约 200 处直接连接访问、多个依赖 `rowcount` 与 `BEGIN IMMEDIATE` 的并发正确性路径，以及审计触发器改写。要做成“可运行、可测试、且不破坏 SQLite 默认行为”，至少需要完成第 4 节第 1–5 步并新增多进程 PG 测试。本轮同时要处理 CI、演练记录和 spawn 窗口，无法在保证不引入预算/恢复回归的前提下完成这些步骤，因此只交付清单，不交付部分接线。
