[English](../../DESIGN.md) | **简体中文**

# field-engine 架构设计规约（MVP v0.1）

> 当前状态：**MVP v0.1 核心内核与第 2 轮红队收口硬修阶段（v0.1.0-alpha，Stage 3 Hard-Fix Round 2）**。核心 C++20 `.cpp` 模块与 11 组单元/性质/并发/3 节点 E2E 回归测试已在 macOS `arm64`（Apple clang 21）与 Linux `x86_64`（GCC 11.4）上完成 Release 与 `ASan`/`UBSan` 实测验证（11/11 通过、零告警）；Bench 1–4 多进程故障基准尚未编写与执行，不含任何预填基准数据。

## 1. 系统定位与核心设计原则

`field-engine` 是一个基于 C++20 的去中心化因果任务调度与守恒并发控制引擎原型。它将即时因果流、有界时钟偏斜延迟桶、确定性 UTC 周期槽与跨通道守恒并发配额统一建模为可单调合并的场状态（Field State），面向对依赖极简、崩溃恢复路径清晰、并能明确区分“场内收敛”与“汇点互斥仲裁”的工程实验场景。

### 核心工程约束

1. **跨平台零外部依赖**：全部核心代码仅依赖 C++20 标准库与标准 POSIX 套接字/文件 API，原生同时支持 macOS（Apple clang 21、`arm64`、`F_FULLFSYNC`）与 Linux（GCC 11.4+、`x86_64`、`fdatasync`）。`CRC32C` 与 `HMAC-SHA256` 使用极简自包含 C++20 实现，不引入 OpenSSL、Boost 或任何第三方库；同时提供 `CMakeLists.txt` 与零依赖 `Makefile`（支持 `make CXX=g++` / `clang++`）。
2. **单一不可变状态原语**：内存快照、磁盘追加段文件与对端网络同步共享同一套 `FieldSlab` 二进制帧，状态吸收统一通过单调并半格算子 $\sqcup$ 完成。
3. **严格全序节点互斥选票（Node-Disjoint Ballots）**：`EpochGen` 与 `SlotGen` 统一编码为 `(round << 16) | owner_node_id`，合法节点号严格限定为 `1 <= owner_node_id <= 0xFFFF`（`kInvalidNodeId = 0` 严格保留为未认领/未分配哨兵，彻底消除与汇点空槽 `{owner_node_id = 0, slot_gen = 0}` 的碰撞，并确保任意合法节点即便在 `round = 0` 下生成的选票亦严格非零）；配置层与汇点层均必须拒绝 `kInvalidNodeId`。任意两个不同合法节点在同一轮次绝不会产生相等代际，彻底消除同代平局歧义。
4. **显式边界与诚实分层**：明确区分场内并半格收敛（最终一致、乱序幂等、交换结合）与下游线性一致汇点仲裁（按桶围栏、按槽认领、在途保护与互斥终态），不隐藏前置假设。

---

## 2. 核心原语：统一不可变场切片（Unified `FieldSlab`）

### 2.1 二进制帧布局

每一份 `FieldSlab` 均为不可变、带双层 `CRC32C` 校验的自包含二进制记录块；魔数采用与字节序无关的字面字节序列 `{'F','S','L','B'}`，所有多字节整型按规范小端序序列化：

```text
+-------------------------------------------------------------------+
| FieldSlabHeader (固定 64 字节，standard-layout、零隐式填充)          |
|  [0..3]   uint8_t  magic[4]       = {'F','S','L','B'} (零端序翻转) |
|  [4..5]   uint16_t version        = 2 (v2：60B 墓碑与强校验契约)   |
|  [6..7]   uint16_t flags          = 位标志（预留为 0）              |
|  [8..11]  uint32_t origin_node_id = 产生该切片的节点 ID             |
|  [12]     uint8_t  lane_id        = HorizonLane (0=Near, 1=Far)   |
|  [13..15] uint8_t  reserved0[3]   = {0, 0, 0}                     |
|  [16..23] uint64_t slab_seq       = 节点内单调递增切片序号          |
|  [24..31] uint64_t min_due_bucket = 切片涵盖的最早到期桶 ID         |
|  [32..39] uint64_t max_due_bucket = 切片涵盖的最晚到期桶 ID         |
|  [40..43] uint32_t record_count   = 记录条数                       |
|  [44..47] uint32_t payload_bytes  = 紧凑 TLV 记录区总字节数         |
|  [48..51] uint32_t header_crc32c  = 64B 头部将 [48..51] 填 0 后校验 |
|  [52..55] uint32_t payload_crc32c = 紧凑记录区的 CRC32C             |
|  [56..63] int64_t  created_utc_ms = UTC 毫秒创建时间戳              |
+-------------------------------------------------------------------+
| Packed TLV Record Array (长度 = payload_bytes)                    |
|  每条记录: uint8_t record_type | uint32_t body_len | body_bytes    |
+-------------------------------------------------------------------+
```

### 2.2 六类固定语义记录

| `SlabRecordType` | 语义 | 核心字段 | 单调并算子 $\sqcup$ 合并规则 |
| --- | --- | --- | --- |
| `Task (1)` | 因果/延迟/周期任务意图 | `entity_id`, `seq`, `task_id`, `coalescing_key`, `due_bucket`, `channel`, `coalesce_version`, `payload` | 主索引 `(entity_id, seq)`（`task_id` 为一对多二级索引）；非永久条目先经单调幂等闭包 $\Phi_{\text{WM}}$，再按严格全序 `(coalesce_version, task_id, due_bucket, coalescing_key, is_superseded, channel, payload)` 取唯一 $\max$；当 `coalescing_key != 0` 时同步投影 `CoalesceWatermarkRecord`，被覆盖旧序号确定性转为 `RevokeTombstone(SupersededByCoalesce, revoked_at_utc_ms = 0)` 并保留原 `superseded_coalesce_version` / `superseded_coalescing_key` |
| `RevokeTombstone (2)` | 单调撤销墓碑（固定 60B 体载荷） | `entity_id`, `target_seq`, `target_task_id`, `target_due_bucket`, `revoked_at_utc_ms`, `reason`, `superseded_coalesce_version`, `superseded_coalescing_key` | 永久撤销（`ExplicitCancel` / `Unspecified`）严格主导同 `(entity_id, target_seq)` 的非永久条目且零字段泄漏，永久撤销之间逐字段取 $\max$（`ExplicitCancel` 主导 `Unspecified`，且清零 `superseded_*`）；`SupersededByCoalesce` 强制 `revoked_at_utc_ms = 0` 并与 `Task` 在同一全序并半格下闭包合并，保证 `join_slabs` 满足严格交换律、结合律与幂等律；解码阶段检查 `record_count <= payload_bytes / kTlvPrefixBytes` 防止恶意头 OOM |
| `EntityCursor (3)` | 实体已结算游标与关闭态 | `entity_id`, `settled_seq`, `closed`, `closed_at_utc_ms`, `retire_after_utc_ms` | `settled_seq` 取 $\max$，`closed` 取逻辑或，`retire_after_utc_ms` 取 $\max$；`record_settlement` 与 `close_entity` 返回更新后的 `EntityCursorRecord` 供持久化与复制 |
| `OwnershipLease (4)` | 分片所有权租约与接管向量 | `bucket_id`, `owner_node_id`, `epoch_gen`, `known_seq_vector` | 所有权按严格全序选票 `max(epoch_gen)` 胜出（`1 <= owner_node_id <= 0xFFFF`）；`known_seq_vector` **跨全部代际无条件**逐实体取 $\max$（高代际租约绝不丢弃旧租约中更高的 `known_seq`） |
| `PermitFlux (5)` | 守恒配额单调通量账本 | `from_node_id`, `to_node_id`, `slot_id`, `slot_gen`, `slot_handoff_seq`, `local_permit_turn` | 逐槽位按 `(slot_gen, slot_handoff_seq)` 严格全序词典序取 $\max$ |
| `CoalesceWatermark (6)` | 实体热键合并单调水位 | `entity_id`, `coalescing_key`, `max_coalesce_version`, `max_seq`, `max_task_id` | 按 `(entity_id, coalescing_key)` 索引，按 `(max_coalesce_version, max_seq, max_task_id)` 词典序取 $\max$；直接吸收时覆盖同组内更低版本未决 `(entity_id, seq)` 并生成 `revoked_at_utc_ms = 0` 的 `SupersededByCoalesce` 墓碑，确保崩溃恢复、GC 重吸收与切片合并严格保持结合律 |

### 2.3 双存储后端切换（零算法变更）

上层 `StateField`、`PermitField` 与 `SyncCoordinator` 仅面向抽象接口 `StorageBackend` 编程（含 `append_slab`、`flush_and_sync`、`list_sealed_segments`、`scan_segment`、`recover`、`reabsorb_and_unlink` 与 `requires_cold_start_observer_guard`），支持两种后端无缝切换：

1. **`InMemoryBackend`（纯内存模式）**
   - 直接在内存中按段组织近期 `FieldSlab`，可配合对端复制实现多节点内存冗余。
   - **不可绕过的冷启动观察者保护（Cold-Start Observer Guard）**：无任何配置开关可跳过冷启动保护，`InMemoryBackend::requires_cold_start_observer_guard()` 恒返回 `true`。冷重启节点强制进入 `ColdStartObserver` 状态，必须通过 `complete_observer_bootstrap()` 以并算子 $\sqcup$ 完整吸收经集群与汇点校验的 **全部 7 项状态组件** 后方可切换为 `ActiveParticipant`：
     1. `unsettled_tasks`（全部未结算挂起任务）；
     2. `unsettled_revokes`（全部未结算撤销墓碑）；
     3. `active_coalesce_watermarks`（全部活跃 `CoalesceWatermarkRecord`）；
     4. `known_seq_vector`（各实体已知最大序号向量）；
     5. `active_cursors`（活跃与关闭中实体游标）；
     6. `bucket_leases`（桶所有权租约表，同步注入 `StateField` 与 `SyncCoordinator::bucket_leases_`）；
     7. `permit_flux_ledger`（逐槽守恒配额通量账本）。
   - 同时单调恢复 `local_epoch_gen_` 与 `confirmed_gc_watermark_`；全新空集群冷建表须显式调用 `bootstrap_initial_cluster()` 与冷重启重连路径严格隔离。

2. **`SlabFileBackend`（双地平线追加段模式）**
   - 仅划分 **2 条粗粒度地平线通道**：`Near`（近期活跃桶）与 `Far`（远期延迟桶），每条通道仅由顺序追加的段文件（Append-Only Segment Files）组成，内部维护 `active_segment_bytes_`、已封口段列表 `sealed_segments_` 与本地持久态标记 `has_durable_state_`。
   - **组提交落盘**：跨平台抽象单次批刷盘——macOS 使用 `fcntl(fd, F_FULLFSYNC)`，Linux 使用 `fdatasync(fd)`；并显式提供 `flush_and_sync()` 作为网络发包前的持久屏障。
   - **活跃段 vs 已封口段分离（`.active` / `.slab`）、32B `FSEL` 封口校验尾与写盘回滚**：活跃追加段以 `.active` 命名，封口轮转时向末尾追加 32 字节认证封口尾 `FSEL`（`magic="FSEL"`、`version=1`、`expected_slab_count`、`expected_data_bytes`、`reserved=0`、`footer_crc32c`），随后执行 `sync_file_fd` -> 检查目标 `.slab` 不存在（`ENOENT`）后原子 `rename` -> `sync_dir_fd`；打开已有目录即便未先调用 `recover()` 亦先扫描现有段推进 `next_segment_id_` 并以 `O_CREAT|O_EXCL` 创建新 `.active`，杜绝重开覆盖既有数据；任意 `write_all_fd` 失败（如 `EFBIG`/`ENOSPC`）立即回滚 `ftruncate(pre_write_bytes)` + `lseek` + `sync_file_fd` 并标记通道脏错直至恢复；macOS 开启 `use_full_fsync` 时若 `F_FULLFSYNC` 失败直接报错不静默降级；0 条记录的空切片不会清除 `requires_cold_start_observer_guard()`。
   - **尾部半帧 vs 段中损坏的严格区分**：
     - **尾部半帧（Torn-Tail Frame）**：**仅**允许出现在未封口 `.active` 段文件末尾且后续无任何有效字节的不完整帧头/帧体；恢复时先将文件截断至最后一个合法切片边界再允许继续追加，并计入 `torn_tail_bytes_truncated`。
     - **段中损坏（Mid-Segment Corruption）**：任意已封口 `.slab` 段（含 0 字节、帧边界截断丢失 `FSEL` 校验尾、切片计数/字节数不匹配或 CRC 损坏）或段中间位置出现魔数错误、长度越界或 `header_crc32c`/`payload_crc32c` 校验失败时，必须立即返回硬错误 `StatusCode::Corruption`，**严禁静默跳过**。
   - **任意序崩溃恢复与协调器状态注入路径**：
     1. 调用 `SlabFileBackend::recover(on_slab)` 扫描全部校验通过的完整 `FieldSlab`，以任意顺序通过 $\sqcup$ 重放吸收至 `StateField::join_slab` 与 `PermitField::absorb_flux`（无需 redo/undo 重放日志）；
     2. 查询线性一致汇点的权威 `sink_confirmed_gc_watermark`；
     3. `SyncCoordinator` 构造后**始终**处于 `ColdStartObserver` 状态（不因 `start_as_observer == false` 提前开放执行）；磁盘重启恢复路径调用 `SyncCoordinator::restore_recovered_state(state, permits, sink_confirmed_gc_watermark)`，严格校验本地持久状态非空（既不因 `sink_confirmed_gc_watermark > 0` 也不因默认初始化配额槽绕过），同步执行 `state.enforce_gc_watermark(sink_confirmed_gc_watermark)` 裁剪旧桶并注入租约与本地代际，方切换为 `ActiveParticipant`。
   - **崩溃安全重吸收与整文件回收**：上层通过 `list_sealed_segments()`、`scan_segment(segment_id)` 与 `StateField::export_snapshot_slab(...)` 检查旧段并组装可选残余 `FieldSlab`（完整保留未结算任务、未结算撤销、`CoalesceWatermarkRecord`、活跃游标、桶租约与未绑定 `kInvalidNodeId` 的独立 `known_seq` 载体），调用 `reabsorb_and_unlink(segment_id, std::optional<FieldSlab>)` 严格按以下顺序执行（拒绝未封口段，且 `unlink` 对 `ENOENT` 幂等）：
     1. 若存在残余切片，将其编码写入新段/活跃段；
     2. 无条件执行 `flush_and_sync()`（macOS `F_FULLFSYNC` / Linux `fdatasync`）与 `fsync(parent_dir_fd)`；
     3. 执行 `unlink(old_segment)` 删除旧段文件；
     4. 再次执行 `fsync(parent_dir_fd)` 确保删除操作落盘。

---

## 3. 状态场与调度语义（State Field & Scheduling Semantics）

### 3.1 三类原生时间通道（纯 UTC 单调语义）

1. **即时因果流（`ChannelKind::Immediate`）**：直接进入当前活跃 `Near` 桶（`due_bucket`），沿 `(entity_id, seq)` 因果链推进（`seq >= 1`，初始 `settled_seq = 0`）。
2. **有界时钟偏斜延迟桶（`ChannelKind::Delayed`）**：显式依赖集群有界时钟偏斜假设 $|\Delta t| < \Delta_{\text{seal}}$。每个延迟桶仅在本地 UTC 时钟越过封口边界 `bucket_end_utc_ms + clock_skew_seal_ms` 后才开放触发，避免节点间时钟差导致提前漏收同桶撤销墓碑。
3. **确定性 UTC 单调周期槽（`ChannelKind::PeriodicUtc`）**：
   - 仅支持无夏令时歧义的纯 UTC 整数毫秒步长，槽位幂等标识按固定格式 `sched:<job_id>:<utc_slot_ts>` 映射为确定性 `task_id` 与对应 `due_bucket`；
   - 严禁依赖本地时区规则或含夏令时跳变的本地墙钟；协议层不引入任意年份区间或固定天数硬编码预设。

### 3.2 结合律热键合并与防因果死锁

- `StateField` 与 `SinkInterface` 均以 `(EntityId, SeqNo)` 作为主索引（`TaskId` 仅作为二级索引），同一 `(entity_id, seq)` 下的并发写按 `(coalesce_version, task_id)` 词典序取 $\max$ 确定性打破平局。
- 对于启用了热键合并（`coalescing_key != 0`）的实体，单调水位以一级切片记录 `CoalesceWatermarkRecord`（`SlabRecordType::CoalesceWatermark = 6`）携带于 `FieldSlab` 中，包含 `{entity_id, coalescing_key, max_coalesce_version, max_seq, max_task_id}`：
  - 吸收 `coalescing_key != 0` 的 `TaskRecord` 时自动投影/更新对应 `CoalesceWatermarkRecord`；直接吸收 `CoalesceWatermarkRecord` 时按 `(max_coalesce_version, max_seq, max_task_id)` 词典序取 $\max$，并覆盖同组内更低版本的未决 `(entity_id, old_seq)`；
  - 所有被覆盖的旧任务确定性转化为 `RevokeTombstoneRecord{reason = RevokeReason::SupersededByCoalesce, target_due_bucket = old_task.due_bucket, revoked_at_utc_ms = 0}`（强制 `revoked_at_utc_ms = 0` 使不同节点独立执行合并时产出字节完全一致的并结果）；
  - **为何严格满足结合律 $(A \sqcup B) \sqcup C = A \sqcup (B \sqcup C)$**：设切片 $A$ 含低版本任务 $T_1$（`cv=1`），切片 $B$ 含同组高版本任务 $T_2$（`cv=2`），切片 $C$ 含针对 $T_2$ 的显式 `RevokeTombstone`。若切片不承载 `CoalesceWatermarkRecord`，$`(A \sqcup B) \sqcup C`$ 会先以 $T_2$ 覆盖 $T_1$ 再撤销 $T_2$（两者皆撤销），而 $A \sqcup (B \sqcup C)$ 在先算 $B \sqcup C$ 时撤销 $T_2$ 后会丢失 `cv=2` 水位导致 $T_1$ 仍存活，破坏结合律。由于 `FieldSlab` 显式携带并保留 `CoalesceWatermarkRecord(cv=2)`（显式撤销 $T_2$ 不抹除水位）且自动覆盖墓碑固定 `revoked_at_utc_ms = 0`，因此 $B \sqcup C$ 完整保留 `cv=2` 水位，$`A \sqcup (B \sqcup C)`$ 与 $(A \sqcup B) \sqcup C$ 对任意结合顺序均产生完全一致的终态；
  - 自动覆盖墓碑随双路径因果前驱屏障按 `seq - 1 -> seq` 顺序经由 `SinkInterface::try_revoke` 结算并推高 `settled_seq`，从而**彻底消除旧序号被直接删除导致的因果游标死锁**；
  - 活跃的 `CoalesceWatermarkRecord` 随 `EntityCursorRecord` 关闭并在实体全部任务结算及保护期满后一并退休，并由 `StateField::export_snapshot_slab` 与 `active_coalesce_watermarks()` 导出，保证崩溃恢复、GC 残余重吸收与冷启动观察者快照不丢失合并水位。

### 3.3 诚实分层：并半格传播 vs 线性一致汇点仲裁

- **场层职责（并半格）**：任务意图、撤销墓碑、实体游标、所有权租约、配额通量与热键合并水位在多节点间以乱序、重试、幂等方式通过 $\sqcup$ 单调汇聚。
- **汇点层职责（线性一致互斥仲裁）**：`Executed` 与 `Revoked` 之间的二选一互斥终态**无法由纯无协调并半格单独完成**，必须依赖下游 `SinkInterface` 以 `(EntityId, SeqNo)` 为主键执行条件原子状态转移：
  - **合法节点号门禁**：汇点所有入口（`try_claim_slot`、`try_execute`、`try_revoke`）强制校验 `is_valid_ballot_node_id(owner_node_id)`（`1 <= owner_node_id <= 0xFFFF`），严格拒绝 `kInvalidNodeId = 0`，确保任何合法选票均与汇点未认领空槽哨兵 `{owner_node_id = 0, slot_gen = 0}` 互不碰撞。
  - **按桶所有权围栏（Per-Bucket Fencing）**：汇点按桶维护 `sink_bucket_gen[bucket_id]`（在 `bucket_id <= sink_gc_watermark` 后回收）并返回逐桶 `observed_bucket_gen`，要求 `ballot_owner(owner_gen) == owner_node_id && owner_gen >= sink_bucket_gen[bucket_id]` 与 `bucket_id > sink_gc_watermark`；单桶故障接管或再均衡绝不拒绝对端上无关活跃桶的正常执行。
  - **按槽原子认领与执行校验（Per-Slot Claim & Execution Guard）**：汇点原子跟踪每槽位 `(owner_node_id, slot_gen, in_flight_task)`；新所有者/接管方必须先调用 `try_claim_slot(slot_id, new_slot_gen, new_owner)`，仅在该单一槽位存在在途执行/租约时返回 `InFlightConflict` 等待该槽位结束（绝不全局停顿排空）。`try_execute` 强制校验调用者 `owner_node_id` 同时匹配槽位已认领 `owner_node_id` 与 `ballot_owner(permit_slot_gen)`，且 `permit_slot_gen == slot.slot_gen`。
  - **撤销路径在途执行保护（In-Flight Protection on Revocation）**：`try_revoke` 必须原子校验：
    1. 前驱已结算（`sink_settled_seq[entity_id] >= target_seq - 1`）；
    2. 目标 `(entity_id, target_seq)` **不在当前在途执行集合中**（$`m \notin \text{sink\_active}`$）；
    3. 目标仍处于 `Pending` 态；
    4. `fence.bucket_id == revoke.target_due_bucket > sink_gc_watermark` 且 `owner_gen >= sink_bucket_gen[bucket_id]`。
  - **游标持久化闭环**：本地 `EntityCursor` 仅能依据 `SinkInterface::try_execute` / `try_revoke` 确认后的结果推进；`StateField::record_settlement` 与 `close_entity` 返回更新后的 `EntityCursorRecord`，由调用方封装进 `FieldSlab` 持久化并复制，避免跨桶或崩溃恢复后游标回退导致死锁。

### 3.4 双路径因果前驱屏障

同一 `entity_id` 下的序号 `seq`（1-based）必须严格满足因果前驱屏障：

- **执行路径**：仅当 `settled_seq(entity_id) == seq - 1` 时，才允许 `seq` 触发下游执行。
- **撤销结算路径**：即便 `seq` 已收到 `RevokeTombstone`（主动取消或 `SupersededByCoalesce`），在其前驱 `seq - 1` 完成结算之前，**同样禁止**提前将实体游标跨过未决前驱推高至 `seq`，防止乱序撤销静默跳过仍在途的前驱任务。

### 3.5 有界活跃实体游标生命周期

实体游标表占用内存严格按活跃实体数量增长，空间复杂度为 **$`O(|E_{\text{active}}|)`$**（不宣称无条件 $O(1)$）。当上层显式关闭某实体（写入 `EntityCursor::closed = true` 并持久化复制）并经过保护期 `retire_after_utc_ms`、且确认该实体在活跃桶中已无未决记录后，方可安全退休该实体游标条目及其关联的 `CoalesceWatermarkRecord` 条目，从而将常驻内存控制在有界活跃集内。

---

## 4. 去中心化多节点同步与所有权交接（Decentralized Sync & Ownership Handoff）

### 4.1 端序安全 UDP 帧、分片重组与 `sender_boot_id` 防重放

- 每帧携带固定 88 字节头部 `UdpFrameHeader`（`standard-layout`，带 `sizeof` 与关键字段 `offsetof` 静态断言）：

```text
+-------------------------------------------------------------------+
| UdpFrameHeader (固定 88 字节，零隐式填充)                            |
|  [0..3]   uint8_t  magic[4]          = {'F','E','U','1'}          |
|  [4..5]   uint16_t version           = 1                          |
|  [6]      uint8_t  kind              = UdpMessageKind             |
|  [7]      uint8_t  flags             = 位标志                      |
|  [8..11]  uint32_t sender_node_id    = 发送节点 ID                 |
|  [12..15] uint32_t payload_bytes     = 本分片载荷字节数             |
|  [16..23] uint64_t sender_boot_id    = 发送端单调重启代次 ID        |
|  [24..31] uint64_t packet_seq        = 单次启动内单调包序号         |
|  [32..39] uint64_t sender_epoch_gen  = 发送端当前代际选票           |
|  [40..47] uint64_t slab_id           = 切片传输唯一标识             |
|  [48..49] uint16_t frag_idx          = 分片下标 (0-based)          |
|  [50..51] uint16_t frag_count        = 分片总数 (>= 1)             |
|  [52..55] uint32_t total_payload_len = 完整 FieldSlab 总字节数     |
|  [56..87] uint8_t  hmac_sha256[32]   = 自包含 HMAC-SHA256          |
+-------------------------------------------------------------------+
```

- **HMAC 精确覆盖规则**：计算与校验 `hmac_sha256` 时，将规范序列化后的 88 字节头部中 `[56..87]`（`hmac_sha256` 字段本身）全部填零（`0x00 * 32`），紧接本分片 `payload_bytes` 字节载荷共同作为 MAC 输入，使用恒定时间比较校验。
- **`sender_boot_id` 防重放窗口（1024-bit）**：仅在 HMAC-SHA256 验签通过之后更新 `ReplayWindowState`（同时拒绝 `local_boot_id == 0` 与来自 `Fenced` 旧重启代次的数据报）：
  - 若 `sender_boot_id > peer_boot_id`：更新 `peer_boot_id` 并重置 1024 位滑动窗口，支持对端安全重启重入（并将 `Fenced` 对端重纳为 `Alive` 并清理旧界）；
  - 若 `sender_boot_id < peer_boot_id`：直接拒绝为 `ReplayDetected`（或 `Fenced` 同代旧包拒绝为 `StaleGeneration`）；
  - 若相等：执行标准 1024 包滑动位图（`uint64_t seen_words[16]`）防重放，适应高并发与多分片乱序到达。
- **MTU 分片与有界重组表**：`prepare_durable_outbound` 执行单次 `append_slab` + `flush_and_sync()` 后，按安全 MTU（默认单分片载荷 $\le 1112$ 字节，总数据报 $\le 1200$ 字节）切分为认证数据报列表 `Result<std::vector<std::vector<uint8_t>>>`。接收端 `FragmentReassemblyTable` 具备严格条目数/总字节数/超时上限，仅缓存已通过逐帧 HMAC 与防重放校验的分片；收齐后先通过 `decode_slab()` 校验完整 `FieldSlab` 双 `CRC32C`，校验通过后方交给状态场吸收。

### 4.2 不可绕过的多态 `fsync`-before-send 持久化红线

`SyncProtocolConfig` 不提供任何跳过落盘的开关。凡经由 `prepare_durable_outbound` 外发关键状态（所有权移交、配额转出、故障围栏接管或持久切片同步），均无条件按多态契约执行 **`storage.append_slab(slab)` -> `storage.flush_and_sync()` -> 分片签名外发**。在 `SlabFileBackend` 下强制完成 `F_FULLFSYNC`/`fdatasync` 后才返回待发数据报；在 `InMemoryBackend` 下多态执行空操作并由冷启动观察者保护兜底。

### 4.3 质量为 1（Mass-1）所有权、`+2` 迟滞再均衡与租约同步对齐

- 每个活跃时间桶在最高 `epoch_gen` 选票下仅有唯一逻辑所有者承载执行质量（Mass-1），状态场与同步协调器均维护 `bucket_leases_` 表并提供 `lease_for(BucketId)` 查询。
- 在线运行中，每当通过 `receive_authenticated_slab_datagram` 收到完整切片并经 `StateField::join_slab` 吸收时，同步调用 `SyncCoordinator::absorb_slab_leases(slab)` 将入站 `OwnershipLeaseRecord` 以同一规则（`max(epoch_gen)` + 跨代无条件逐实体 `max(known_seq_vector)`）吸收并单调推进 `local_epoch_gen_`，确保 `SyncCoordinator` 与 `StateField` 租约视图严格一致；磁盘重启恢复路径通过 `SyncCoordinator::restore_recovered_state(state, sink_confirmed_gc_watermark)` 注入恢复态租约、本地代际与水位。
- 负载再均衡仅在 `source_load >= target_load + 2`（`kRebalanceHysteresisDelta = 2`）时才触发主动移交，避免两节点负载仅差 1 时来回震荡。

### 4.4 Suspect-Probe-Fence 接管与连续全局 GC 水位门禁

- **故障检测与接管（`Alive -> Suspect -> TakingOver -> Fenced`）**：心跳超时进入 `Suspect` 后发起直连/间接复核探测（`ProbePing`/`ProbeAck`）；探测超时仅转入 `TakingOver`（暂扣 GC 推进，防止未确认围栏前过早推进全局水位），仅在下游汇点完成逐桶/逐槽围栏后显式调用 `confirm_peer_fenced(peer_id)` 方进入 `Fenced`。接管时经 `can_advance_ballot()` 校验无溢出后对受影响活跃桶（自动跳过 `bucket <= max(confirmed_gc_watermark_, state.confirmed_gc_watermark())`）生成严格递增选票 `next_ballot_above(cur.epoch_gen, local_node_id)`，并在 `OwnershipLeaseRecord` 中完整携带各活跃实体的 `known_seq` 向量。
- **连续全局 GC 门禁（Contiguous Global GC Gate）**：
  - `StateField::min_unsettled_bucket()` 返回本地全部未结算任务与未结算撤销中的最小 `due_bucket`（无未结算记录时为 `std::nullopt`）；`bucket_for_utc_ms` 采用 1-based 编号（`0..w-1 -> 1`，桶 $b$ 对应 $[(b-1)w, bw)$），彻底消除 `bucket 0` 与哨兵冲突。
  - `SyncCoordinator::compute_contiguous_gc_watermark()` 基于静态 `cluster_members_` 与动态 `peers_` 聚合本地及全部非 `Fenced` 成员上报的 `PeerUnsettledBoundReport{min_unsettled_bucket, peer_sealed_bucket}`；成员集为空或任一非 `Fenced` 成员未上报时返回 `std::nullopt`，并同时受本地封口桶与全部成员 `peer_sealed_bucket` 最小值约束，严禁跳过任何未结算桶或越过在途执行（`InMemoryLinearizableSink::advance_gc_watermark` 亦拒绝跨过含在途执行的桶并返回 `StatusCode::InFlightConflict`）。
- **安全恢复剪枝与 GC 地板（GC Floor）**：节点重连或吸收远端切片时，**严禁**直接使用无关对端的本地水位裁剪本地未结算记录；本地桶回收仅以线性一致汇点确认的 `sink_gc_watermark` 为准。推进 `confirmed_gc_watermark_` 后，`StateField` 自动拒绝/忽略 `bucket <= confirmed_gc_watermark_` 的迟到任务、撤销与已分配桶租约（保留 `kInvalidNodeId` 独立 `known_seq` 载体），防止已回收旧桶复活；同时 `prune_settled_buckets` 在实体退休时同步清理 `known_seq_[eid]`，并将 `max_active_entities` 设为硬上限。

---

## 5. 共享守恒配额场（Shared Conserved Permit Field）

### 5.1 跨通道统一守恒池与确定性初始划分

即时流、延迟桶与 UTC 周期槽三类执行器共享总量恒定为 `CMax` 的下游并发配额池。`PermitFieldConfig::initial_member_nodes` 对初始成员列表排序去重后，按 `slot_id % members.size()` 将 `[0, CMax)` 确定性分配给唯一初始所有者，从启动即严格守恒为 `CMax`（彻底杜绝 $N \times C_{\max}$ 膨胀）。

### 5.2 逐槽单调交接序号与局部轮次戳

- 节点间配额转移与接管通过 `PermitFluxRecord` 同步严格全序选票 `slot_gen = (round << 16) | to_node_id` 与逐槽全局单调递增的 `slot_handoff_seq`（由当前槽位持有者在 `fsync`-before-send 前严格自增），按 `(slot_gen, slot_handoff_seq)` 词典序取 $\max$ 合并，彻底消除多对端累计计数歧义并保持乱序幂等。
- 各节点上报配额需求时附带单调递增的局部轮次戳 `LocalPermitTurn`，接收端仅响应更新轮次的需求信号，防止并发需求上下波动引发配额乒乓活锁。

### 5.3 按槽位代际围栏与确定性单接管方

- 当节点 $f$ 被 `Suspect-Probe-Fence` 判定失效时，`PermitField::select_takeover_owner(slot_id, alive_nodes)` 从存活环中为节点 $f$ 名下的每个槽位确定性选出唯一接管方，仅递增被回收槽位的 `slot_gen` 与 `slot_handoff_seq`。
- 接管方（以及主动移交接收方）必须先调用 `SinkInterface::try_claim_slot(slot_id, new_slot_gen, new_owner)` 在汇点原子完成槽位认领（仅在该单槽在途时等待该单槽结束，**绝不触发全局停顿排空锁**；即便并发触发多次接管，汇点原子选票校验也能彻底防止双发配额），认领确认并通过 `fsync`-before-send 落盘广播后方可通过 `confirm_slot_claim()` 开放本地执行获取。

---

## 6. MVP v0.1 范围、验证基准规划与显式非目标

### 6.1 MVP v0.1 四大核心子系统

| 子系统 | 头文件接口 | 核心职责 |
| --- | --- | --- |
| 切片与双后端存储 | `types.hpp`, `crypto_crc.hpp`, `field_slab.hpp`, `storage_backend.hpp` | 节点互斥选票编码（`1 <= owner_node_id <= 0xFFFF`，`kInvalidNodeId = 0` 哨兵）、端序安全 v2 6 类记录 `FieldSlab`（含 `CoalesceWatermarkRecord` 与 `BucketId == 0` 统一拒收）、自包含 `CRC32C`/`HMAC-SHA256`、不可绕过观察者保护的 `InMemoryBackend` 与 `SlabFileBackend`（`Near`/`Far` 双段 + 32B `FSEL` 认证封口尾 + `O_EXCL` 目录预扫描 + `F_FULLFSYNC`/`fdatasync` + 目录 `fsync` + 尾部半帧截断/段中与帧边界截断损坏硬报错 + 残余重吸收 `unlink`） |
| 因果与时间状态场 | `state_field.hpp` | `(EntityId, SeqNo)` 主索引、即时/延迟桶/UTC 周期槽、切片级结合律热键合并（`CoalesceWatermarkRecord`、GC 裁剪下水位等价投影与 `revoked_at_utc_ms = 0` 的 `SupersededByCoalesce` 墓碑）、双路径因果前驱屏障、跨代 `known_seq` 无条件合并、全量状态导出（`unsettled_tasks`/`unsettled_revokes`/`active_coalesce_watermarks`/`export_snapshot_slab`）、连续未结算下界、`enforce_gc_watermark` 同步裁剪与退休实体租约清理 |
| 去中心化同步与所有权 | `sync_protocol.hpp` | 端序安全 88B UDP 帧、零填充 HMAC 鉴权与跨 UDP/重连/未结算上报统一联动的 `boot_id` 防重放、MTU 分片与有界重组表、不可绕过多态 `fsync`-before-send、全量原子 7 组件冷启动观察者快照、磁盘崩溃恢复注入（`restore_recovered_state` 严拒空节点并同步 GC 水位）与入站切片租约对齐（`absorb_slab_leases`）、Mass-1 所有权与 `+2` 迟滞再均衡、Suspect-Probe-Fence 与 `peer_sealed_bucket > 0` 连续全局 GC 水位门禁 |
| 守恒配额与汇点接口 | `permit_field.hpp`, `sink_interface.hpp` | `initial_member_nodes` 确定性划分、`(slot_gen, slot_handoff_seq)` 全序通量、`absorb_flux_batch` 原子吸收、仅保留 `lease_id` 校验释放、已围栏对端需求拒收与 `LocalPermitTurn` 递减调度、存活环确定性单接管、汇点合法节点号与 `BucketId == 0` 校验/`fence_bucket` 主动按桶围栏/按槽认领/异常安全 RAII 回滚/撤销在途保护接口 |

### 6.2 四项多进程故障验证基准（状态：规划中，尚未执行）

> 以下 4 项基准均**尚未编写与执行**，当前无任何实测数据。

1. **Bench 1 — `SIGKILL` 崩溃恢复与 `fsync`-before-send 一致性**：多进程随机注入 `SIGKILL`，验证 `SlabFileBackend` 尾部半帧截断与段中损坏硬报错、目录 `fsync` 保护的残余重吸收 `unlink`、任意序 $\sqcup$ 重建、`fsync`-before-send 无脑裂无双执行。
2. **Bench 2 — 网络分区与单节点失效按桶/按槽围栏接管**：隔离单节点触发 `Suspect-Probe-Fence`，验证仅死节点槽位经 `try_claim_slot` 递增回收、单桶接管不误拒无关活跃桶、存活节点在途执行零停顿、跨代无条件 `known_seq` 合并与连续全局 GC 门禁无死锁。
3. **Bench 3 — 热键突发与跨通道拥塞下的守恒配额与结合律热键合并**：混合即时流、延迟桶与 UTC 周期槽高压写入，验证下游并发严格 $\le C_{\max}$、无需求抖动活锁、乱序热键合并自动生成 `SupersededByCoalesce` 墓碑且因果游标零死锁。
4. **Bench 4 — 有界时钟偏斜封口边界与在途执行/撤销竞态仲裁**：在 $|\Delta t| < \Delta_{\text{seal}}$ 条件下并发注入执行、显式撤销与热键覆盖撤销，验证 `Executed` / `Revoked` 严格互斥、撤销在途执行保护（$`m \notin \text{sink\_active}`$）生效、双路径因果前驱屏障零越序。

### 6.3 显式非目标（Explicit Non-Goals）

- 不定位为通用消息队列集群、通用日志总线、分布式 SQL/时序数据库或跨广域网强一致存储；
- MVP v0.1 不包含 Web 控制台、第三方协议代理层、本地时区/夏令时 Cron 解析器或外部脚本插件运行时；
- 在下游缺乏线性一致原子条件转移能力的环境中，不宣称端到端精确一次（Exactly-Once）外部副作用；
- 不对超出 $|\Delta t| < \Delta_{\text{seal}}$ 的无界时钟漂移、多节点同时超预算失效或拜占庭恶意节点提供安全承诺。
