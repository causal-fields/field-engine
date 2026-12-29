[English](../../DESIGN.md) | **简体中文**

# field-engine 架构设计规约（已封口 Stage 2.4 原型）

> 状态：已封口 Stage 2.4 C++20 原型。运行时实测记录见 [results/benchmarks.md](results/benchmarks.md)；工程规范见 [AGENTS.md](AGENTS.md)。关联形式化规约位于 [causal-queue-field](https://github.com/causal-fields/causal-queue-field)，配额实验位于 [conservation-field](https://github.com/causal-fields/conservation-field)。上述形式化模型与本 C++20 实现之间**不存在机器校验的精化证明**；统计指标一致仅代表统计指标一致，不构成状态图同构或逐边等价。

## 1. 系统定位与核心设计原则

`field-engine` 是一个基于 C++20 的去中心化因果任务调度与守恒并发控制原型。它将即时因果流、有界时钟偏斜延迟桶、确定性 UTC 周期槽与跨通道守恒并发配额统一建模为可单调合并的场状态，并明确区分场内并半格收敛与下游线性一致汇点仲裁。

### 核心工程约束

1. **跨平台、零外部依赖**：仅使用 C++20 标准库与标准 POSIX 文件/套接字 API；`macOS ARM64 (Apple Clang)` 使用 `F_FULLFSYNC`，`Linux x86_64 (GCC 11.4)` 使用 `fdatasync`；自包含 `CRC32C` 与 `HMAC-SHA256`；提供 `CMakeLists.txt` 与零依赖 `Makefile`（`CXX=g++` / `clang++`）。
2. **单一不可变状态原语**：内存快照、磁盘追加段与对端传输共享同一 `FieldSlab` 帧格式，所有状态吸收统一通过单调并半格算子 $\sqcup$ 完成。
3. **严格全序节点互斥选票**：`EpochGen` 与 `SlotGen` 编码为 `(round << 16) | owner_node_id`，合法节点号 `1 <= owner_node_id <= 0xFFFF`；`kInvalidNodeId = 0` 为保留哨兵并被配置层与汇点层拒绝，确保任意两个不同节点在同轮次绝不产生相等代际。
4. **显式边界与诚实分层**：场内并半格收敛与互斥终态严格区分，后者必须由线性一致汇点按桶围栏、按槽认领与在途保护完成仲裁。

---

## 2. 核心原语：统一不可变场切片（Unified `FieldSlab`）

### 2.1 二进制帧布局

每一份 `FieldSlab` 均为不可变、带双层 `CRC32C` 校验的自包含 TLV 记录块；魔数字节字面值为 `{'F','S','L','B'}`；多字节整型按规范小端序序列化：

```text
+-------------------------------------------------------------------+
| FieldSlabHeader (固定 64 字节，standard-layout、零隐式填充)          |
|  [0..3]   uint8_t  magic[4]       = {'F','S','L','B'}             |
|  [4..5]   uint16_t version        = 2                             |
|  [6..7]   uint16_t flags          = 位标志                         |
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
| `Task (1)` | 因果/延迟/周期任务意图 | `entity_id`, `seq`, `task_id`, `coalescing_key`, `due_bucket`, `channel`, `coalesce_version`, `payload` | 三维 `StepBucketKey (entity_id, seq, due_bucket)`；`task_id` 为二级索引。非永久条目在单调闭包后按严格全序 `(coalesce_version, task_id, due_bucket, coalescing_key, is_superseded, channel, payload)` 取唯一 $\max$。当 `coalescing_key != 0` 时投影桶级 `CoalesceWatermarkRecord`；`join` 期间绝不提前改写任务，被覆盖任务按第 3.2 节惰性判定结算资格。 |
| `RevokeTombstone (2)` | 单调撤销墓碑（固定 60B 体载荷） | `entity_id`, `target_seq`, `target_task_id`, `target_due_bucket`, `revoked_at_utc_ms`, `reason`, `superseded_coalesce_version`, `superseded_coalescing_key` | 永久撤销（`ExplicitCancel` / `Unspecified`）严格主导同 `(entity_id, target_seq)` 的非永久条目且零字段泄漏；永久撤销之间逐字段取 $\max$（`ExplicitCancel` 主导 `Unspecified`，清零 `superseded_*`）。`SupersededByCoalesce` 强制 `revoked_at_utc_ms = 0` 并与 `Task` 在同一全序下闭包合并，保证 `join_slabs` 满足交换律、结合律与幂等律。解码检查 `record_count <= payload_bytes / kTlvPrefixBytes`。 |
| `EntityCursor (3)` | 实体已结算游标与关闭态（线上 33B） | `entity_id`, `settled_seq`, `closed`, `closed_at_utc_ms`, `retire_after_utc_ms` | `settled_seq` 取 $\max$，`closed` 取逻辑或，时间戳取 $\max$。实体级作用域（桶为 `+infinity`），永不被桶 GC 清除，仅在关闭并过 TTL 后退休。`record_settlement` 与 `close_entity` 返回更新后的记录供持久化与复制。 |
| `OwnershipLease (4)` | 分片所有权租约与接管向量 | `bucket_id`, `owner_node_id`, `epoch_gen`, `known_seq_vector` | 所有权按 $\max(\text{epoch\_gen})$ 胜出；`known_seq_vector` **跨全部代际无条件**逐实体取 $\max$（高代际租约绝不丢弃旧租约中更高的 `known_seq`）。 |
| `PermitFlux (5)` | 守恒配额单调通量账本 | `from_node_id`, `to_node_id`, `slot_id`, `slot_gen`, `slot_handoff_seq`, `local_permit_turn` | 逐槽位按 `(slot_gen, slot_handoff_seq)` 词典序取 $\max$，其中 `slot_gen = (round << 16) | to_node_id`。 |
| `CoalesceWatermark (6)` | 桶级热键合并水位（线上 48B） | `entity_id`, `coalescing_key`, `max_coalesce_version`, `max_seq`, `max_task_id`, `witness_due_bucket` | 按三维 `CoalesceBucketKey (entity_id, coalescing_key, witness_due_bucket)` 索引；按 `(max_coalesce_version, max_task_id, max_seq)` 词典序取 $\max$（平局时 `witness_due_bucket` 取 $\max$）。桶 GC 消灭 `witness_due_bucket <= W` 的记录，使桶投影 $P_W$ 与并算子可交换。 |

### 2.3 双存储后端切换（零算法变更）

上层（`StateField`、`PermitField`、`SyncCoordinator`）仅面向抽象 `StorageBackend` 编程（`append_slab`、`flush_and_sync`、`list_sealed_segments`、`scan_segment`、`scan_slabs_readonly`、`recover`、`reabsorb_and_unlink`、`requires_cold_start_observer_guard`）：

1. **`InMemoryBackend`（纯内存模式）**——按段组织近期切片，可配合对端复制实现多节点内存冗余。`requires_cold_start_observer_guard()` 恒为 `true`，无配置绕过开关。冷重启节点必须完整吸收 7 项经校验组件（`unsettled_tasks`、`unsettled_revokes`、`active_coalesce_watermarks`、`known_seq_vector`、`active_cursors`、`bucket_leases`、`permit_flux_ledger`），并单调恢复 `local_epoch_gen_` 与 `confirmed_gc_watermark_` 后方可成为 `ActiveParticipant`。全新空集群走独立的 `bootstrap_initial_cluster()` 路径。
2. **`SlabFileBackend`（双地平线追加段模式）**——仅划分 `Near` 与 `Far` 两条粗粒度通道，每条通道只含顺序追加的段文件。
   - **组提交落盘**：macOS 使用单批 `fcntl(fd, F_FULLFSYNC)`，Linux 使用 `fdatasync(fd)`；显式 `flush_and_sync()` 作为网络发包前的持久屏障。
   - **活跃段/已封口段（`.active` / `.slab`）、32B `FSEL` 校验尾与写盘回滚**：活跃段以 `.active` 命名；封口时追加 32B 认证尾（`magic="FSEL"`、`version=1`、`expected_slab_count`、`expected_data_bytes`、`reserved=0`、`footer_crc32c`），随后 `sync_file_fd` -> 检查 `.slab` 不存在（`ENOENT`）后原子 `rename` -> `sync_dir_fd`。打开目录时先扫描现有段推进 `next_segment_id_`，并以 `O_CREAT|O_EXCL` 创建新 `.active`。任意 `write_all_fd` 失败均执行 `ftruncate` + `lseek` + `sync_file_fd` 回滚并标记通道脏错直至恢复。macOS 下 `F_FULLFSYNC` 失败直接报错，不静默降级。
   - **尾部半帧 vs 段中损坏**：尾部半帧**仅**允许出现在未封口 `.active` 段末尾，恢复时截断至最后一个合法切片边界。任意已封口 `.slab` 缺陷（0 字节、帧边界截断、计数/字节数不匹配、CRC 损坏）或段中魔数/长度/CRC 错误均返回硬错误 `StatusCode::Corruption`，严禁静默跳过。
   - **任意序恢复与回收**：`recover(on_slab)` 将全部校验通过的切片以任意顺序通过 $\sqcup$ 重放。`reabsorb_and_unlink` 严格按以下顺序执行：写入残余切片（若存在）-> `flush_and_sync()` -> `fsync(parent_dir_fd)` -> `unlink(old_segment)` -> `fsync(parent_dir_fd)`（`unlink` 对 `ENOENT` 幂等；拒绝未封口段）。
   - **本地 WAL fail-stop 边界**：本地 WAL 追加或 `fsync` 失败不以法定人数协调掩盖；节点进程以非零退出码 fail-stop（第 4.4 节）。

---

## 3. 状态场与调度语义

### 3.1 三类原生时间通道（纯 UTC）

1. **即时因果流（`ChannelKind::Immediate`）**：进入当前活跃 `Near` 桶（`due_bucket`），沿 `(entity_id, seq)` 推进（`seq >= 1`，初始 `settled_seq = 0`）。
2. **有界时钟偏斜延迟桶（`ChannelKind::Delayed`）**：仅在本地 UTC 时钟越过 `bucket_end_utc_ms + clock_skew_seal_ms` 后才开放触发，依赖集群有界时钟偏斜 $|\Delta t| < \Delta_{\text{seal}}$，避免漏收同桶撤销。
3. **确定性 UTC 单调周期槽（`ChannelKind::PeriodicUtc`）**：仅支持无夏令时歧义的纯 UTC 整数毫秒步长；槽位标识按 `sched:<job_id>:<utc_slot_ts>` 确定性映射到 `task_id` 与 `due_bucket`。严禁本地时区/夏令时墙钟解析，不引入任意年份区间预设。

### 3.2 惰性热键合并（L1–L3）、作用域分离与防因果死锁

- `StateField` 与 `SinkInterface` 均以 `(EntityId, SeqNo)` 为主索引（`TaskId` 为二级索引）。同一 `(entity_id, seq)` 的并发写按上述非永久全序确定性打破平局。
- 热键主导关系绝不在 `join` 期间通过破坏性改写物化；改由三维桶级 `CoalesceWatermarkRecord` 携带 `{entity_id, coalescing_key, max_coalesce_version, max_seq, max_task_id, witness_due_bucket}`：
  - **规则 L1**：严格更高的同序号活跃合并水位会阻塞 `(entity_id, seq)` 上较低版本陈旧条目的结算，直至胜出载荷到达。
  - **规则 L2**：被活跃跨序号水位见证惰性覆盖的未决任务，可在封口前作为 `SupersededByCoalesce` 撤销发出；显式 `SupersededByCoalesce` 撤销与未决任务均经由 `SinkInterface::try_revoke` 结算。
  - **规则 L3**：显式 `SupersededByCoalesce` 撤销以存在活跃跨序号水位见证或目标桶已封口为闸门；永久撤销仍受封口闸门约束。
- 惰性推导的被覆盖墓碑使用确定性 `revoked_at_utc_ms = 0`，经双路径前驱屏障按因果顺序 `seq - 1 -> seq` 结算并推进 `settled_seq`；若改为删除旧记录，将导致顺序分歧或因果游标死锁。
- 桶级水位记录在 `witness_due_bucket <= W` 时被裁剪；`CoalesceWatermarkRecord` 留存受三维坐标约束，保持投影 $P_W$ 与并算子的结合律。

### 3.3 诚实分层：并半格传播 vs 线性一致汇点仲裁

- **场层（并半格）**：任务意图、撤销墓碑、实体游标、所有权租约、配额通量与热键合并水位在乱序、重试、幂等 $\sqcup$ 下单调汇聚。
- **汇点层（线性一致互斥）**：`Executed` 与 `Revoked` 的互斥终态无法由无协调并半格单独完成，必须由 `SinkInterface` 以 `(EntityId, SeqNo)` 为主键执行条件原子转移：
  - **合法节点号门禁**：汇点全部入口强制 `is_valid_ballot_node_id(owner_node_id)`（`1..0xFFFF`），拒绝 `kInvalidNodeId = 0`。
  - **按桶围栏**：`sink_bucket_gen[bucket_id]`（在 `bucket_id <= sink_gc_watermark` 时回收）强制校验 `ballot_owner(owner_gen) == owner_node_id`、`owner_gen >= sink_bucket_gen[bucket_id]` 与 `bucket_id > sink_gc_watermark`。`fence_bucket` 在接管确认前单调提升代际；单桶故障切换绝不误拒无关活跃桶。
  - **按槽原子认领与执行校验**：`try_claim_slot(slot_id, slot_gen, owner)` 仅在该单槽存在在途执行/租约时返回 `InFlightConflict`（绝不全局排空）。`try_execute` 校验槽位所有者/代际、选票所有者、桶围栏、前驱结算与仍未决状态；`begin_execute` / `complete_execute` / `abort_execute` 绑定精确非零执行票据，已围栏桶不得结算在途执行。
  - **撤销路径在途保护**：`try_revoke` 原子校验前驱已结算、目标不在 `sink_active`、目标仍为 `Pending`、桶围栏与桶成熟度（`SupersededByCoalesce` 依惰性合并契约可在成熟前由汇点接纳）。
  - **有界诊断与游标闭环**：核心安全仅依赖每个未关闭实体 `O(1)` 顺序 `settled_seq` 与单调桶围栏；终态记录仅为有界诊断环（`max_diagnostic_outcomes`，默认 65,536）。本地 `EntityCursor` 仅在汇点确认后推进，`record_settlement`/`close_entity` 返回 `EntityCursorRecord` 用于持久化与复制。

### 3.4 双路径因果前驱屏障

同一 `entity_id` 下 1-based `seq` 必须满足：仅当 `settled_seq == seq - 1` 时允许 `seq` 触发执行；撤销结算路径同样禁止跨过未结算的 `seq - 1`，即便 `RevokeTombstone`（主动取消或 `SupersededByCoalesce`）已经到达。

### 3.5 桶级 `pi_W` GC 与有界实体游标

- `confirmed_gc_watermark_` 统一消灭 `bucket <= W` 的桶级记录（任务、撤销、按 `witness_due_bucket` 的水位记录、已分配租约），并阻止迟到记录使已回收桶复活。
- 实体游标为实体级作用域（`+infinity`），永不被桶 GC 清除；仅在 `closed = true`、保护期 `retire_after_utc_ms` 已过、无未决步骤且 `settled_seq >= known_seq` 时于 `prune_settled_buckets` 中退休。常驻游标内存受 **$O(|E_{\text{active}}|)$** 约束（绝不宣称为无条件 $O(1)$）。
- 恢复剪枝严禁使用无关对端的本地水位裁剪本地未结算记录；本地桶回收仅服从线性一致汇点确认的水位。

---

## 4. 去中心化同步、传输与对称配额

### 4.1 传输无关的认证帧（`--transport udp|tcp`）

- 每条对端消息均使用固定 88 字节 `UdpFrameHeader`（`standard-layout`，`sizeof` 与 `offsetof` 静态断言）：魔数 `{'F','E','U','1'}`、版本 `1`、`kind`（`Heartbeat`、`ProbePing`、`ProbeAck`、`SlabChunk`、`OwnershipHandoff`、`FenceNotice`、`PermitFluxTransfer`、`SlabPullReq`、`RecoverySyncReq`、`RecoverySyncSnap`）、`flags`、`sender_node_id`、`payload_bytes`、`sender_boot_id`、`packet_seq`、`sender_epoch_gen`、`slab_id`、`frag_idx`、`frag_count`、`total_payload_len` 与 `hmac_sha256[32]`。
- HMAC-SHA256 覆盖规范序列化的 88 字节头部（`[56..87]` 填零）并紧接 `payload_bytes` 分片载荷，以恒定时间比较校验。`ReplayWindowState` 仅在 HMAC 验签通过后更新：更高 `sender_boot_id` 重置 1024-bit 滑动位图，更低者按 `ReplayDetected` 拒绝，相等者使用 1024 包位图防重放。
- 默认传输为 UDP（`--transport udp`），支持 MTU 分片（默认分片载荷 $\le 1112$ 字节，数据报 $\le 1200$ 字节）与有界 `FragmentReassemblyTable`（条目/字节/超时上限；仅缓存已通过 HMAC 与防重放校验的分片；重组后校验完整 `FieldSlab` 双层 `CRC32C`）。TCP（`--transport tcp`）通过对称非阻塞对端网格以长度前缀承载同一认证帧字节；传输选择不改变认证、防重放、切片或恢复语义。

### 4.2 紧凑心跳、中继 Gossip 与按需拉取

- **`FrontierHeartbeat`**：84 字节载荷（172 字节认证帧），携带 `report_seq`、`sealed_bucket`、`min_unsettled_bucket`、`latest_local_slab_seq`、`confirmed_gc_watermark`、`permit_demand_turn`、`wanted_permits`、`flags`（`HasUnsettled`、`ActiveParticipant`）、`state_digest`，以及一个轮询播报的来源元组（`advertised_origin_id`、`advertised_origin_boot_id`、`advertised_contiguous_seq`）。优先播报非 `Alive` 来源，使存活节点可中继死节点尾部。
- **中继 Gossip**：中继的 `SlabChunk`（来源 != 发送方）打上 `kUdpFrameFlagRelayedOriginBootId` 标记，仅在来源非 `Alive` 且 boot ID 不冲突时被接受（`should_accept_relayed_slab_seq`）。存活重启的来源直接修复；直接接触优先于任何不匹配的中继或未校验磁盘 boot。
- **`SlabPullReq`**：32 字节载荷（120 字节认证帧），请求某来源 `[from_slab_seq, to_slab_seq]` 范围内至多 `max_slabs` 个切片。`OriginBootTable` 统一跟踪直接、中继与未校验磁盘的 boot 权威，并维护逐通道已校验 WAL 下限（`VerifiedBootWalFloor`、`select_verified_wal_pull_slabs`），确保磁盘回退绝不暴露轮转前切片。

### 4.3 流式恢复同步与冷启动观察者

- `ColdStartObserver` 广播 24 字节载荷（112 字节认证帧）的 `RecoverySyncReq`；`RecoverySyncSnap` 响应携带只读组装的完整状态快照，经 `prepare_read_only_slab_frames` 发送而不向响应方存储重复写入（只读防熵增）。
- **分块流式快照**：当快照超过单片分片/重组预算时，`prepare_chunked_recovery_frames` 发出带 `kSlabFlagRecoveryPrefixChunk` 标记的有界 `SlabChunk` 前缀切片（按需带 `kSlabFlagFullStateSnapshot`、`kSlabFlagChunkedSnapshot`、`kSlabFlagExtendedChunkCount`），最后以紧凑 `RecoverySyncSnap` 携带全部 `PermitFluxRecord`。接收端校验重组边界与完整 `FieldSlab` 校验和后方可使用。
- **先持久化后应用**：入站快照与未见增量的切片先追加并 `flush_and_sync()`，再吸收进内存状态或推进 `contiguous_rx_slab_seq`；本地 WAL 失败立即 fail-stop。`complete_observer_bootstrap` 先校验、暂存合并、持久化快照，随后才吸收配额/状态并提升为 `ActiveParticipant`；不完整组装会被丢弃并重试。
- **磁盘恢复**：`restore_recovered_state` 拒绝空本地持久状态，恢复租约与本地代际，同步 `confirmed_gc_watermark`，若 GC 裁剪将切断存活实体的因果前驱链则以 `ObserverColdStart` 拒绝。

### 4.4 不可绕过的 `fsync`-before-send 与本地 WAL fail-stop 边界

`SyncProtocolConfig` 不存在跳过本地落盘的开关。`prepare_durable_outbound` 无条件执行 `storage.append_slab(slab)` -> `storage.flush_and_sync()` -> MTU 有界认证帧封装（无绕过开关；`appended_out` 区分追加失败与仅同步失败）。节点运行时，任何本地 WAL 追加或 `flush_and_sync` 失败（初始提交、出站 WAL、入站快照/增量、观察者引导或停机刷盘）均触发 fail-stop 并以非零退出，而非继续广播或携带未持久状态运行。存活对端检测超时后对称围栏并接管。不存在存储层跨副本写 Quorum；数据在传播前因本地崩溃或磁盘损毁导致的丢失属于明确披露的物理边界。

### 4.5 质量为 1 的所有权与在线 GC 水位

- **Mass-1 所有权与移交**：最高 `epoch_gen` 选票下每个活跃桶仅有唯一逻辑所有者；`StateField` 与 `SyncCoordinator` 通过 `absorb_slab_leases` 与 `lease_for` 保持 `bucket_leases_` 对齐。故障切换期间，对端局部状态中的并发接管声明可能短暂重叠，最终由线性一致汇点通过按桶 `epoch_gen` 围栏（及按槽 `try_claim_slot`）完成仲裁。
- **Suspect/TakingOver/Fenced**：心跳超时标记 `Suspect` 并启动探测；探测超时进入 `TakingOver`（暂扣 GC 推进）；仅在下游汇点完成围栏后由 `confirm_peer_fenced(peer_id)` 标记 `Fenced`。携带严格更新 `boot_id` 重入的对端可被重新接纳。
- **在线无主连续 GC**：节点周期性在本地封口桶与全部未围栏对端上报之间计算连续水位（绝不跳过未结算桶或未上报成员）。`can_exclude_fenced_peer_from_gc` 仅在已观测到该 `Fenced` 对端存活进展且确认无复制缺口（`contiguous_rx_seq >= highest_observed_seq` 且无待处理乱序序号）时才排除该对端；`Alive` 对端必须上报 `ActiveParticipant` 且无缺口，候选水位受 `min_unsettled_bucket - 1` 约束。汇点接受 `advance_gc_watermark` 后，节点裁剪本地状态并推进 `confirmed_gc_watermark_`。

### 4.6 守恒配额场：对称分散与无主围栏

- **守恒池与确定性划分**：即时流、延迟桶与 UTC 周期槽共享 `CMax` 配额。`initial_member_nodes` 排序去重后按 `slot_id % members.size()` 将 `[0, CMax)` 从启动起严格守恒分配。
- **全序通量与需求轮次**：转移携带 `slot_gen = (round << 16) | to_node_id` 与在持久刷盘前严格自增的逐槽 `slot_handoff_seq`；并半格按 `(slot_gen, slot_handoff_seq)` 词典序取 $\max$。`LocalPermitTurn` 排序需求；接收端忽略陈旧轮次并对已服务轮次去重（含提供方重启后的轮次下限种子）。
- **迟滞与对称两级分散**：`min_work_quantum_before_yield = 2` 要求争用槽位在让渡前完成本地执行工作量；`local_idle_confirmed > local_ready_work` 时发生富余让渡。旋转的 `yield_cursor_` 在本地槽位间选择（优先 `executions_since_claim` 最高者）。目标对端选择仅依赖本地 `slots_` 与 `transfer_peer_cursor_`：只要存在未围栏且 `wanted_permits > 0` 且在本地 `slots_` 中观测到持有 `0` 个槽位的对端，优先按 `transfer_peer_cursor_` 的循环序选取；在争用让渡（`!has_surplus`）下同样对所有正需求对端严格按循环序选取；仅当 `has_surplus` 且所有正需求对端在本地均已观测到至少 1 个槽位时，才将剩余富余按最大 `wanted_permits` 分配（同值按循环序打破平局）。`transfer_idle_slots_to_demands_durable` 原子批处理：追加失败回滚；仅同步失败时保持内存与已追加记录一致且不广播。
- **对称无主围栏**：`fence_failed_node` 允许任一存活对端为失效对端名下全部槽位提出严格更高的节点互斥选票与 `slot_handoff_seq`；并发提案仅由单调选票与汇点原子 `try_claim_slot` 仲裁（无 Leader、无确定性单接管方）。`mark_peer_fenced` 清理需求状态；`confirm_slot_claim` 开放已认领槽位本地获取；`release_slot` 始终要求完整 `PermitSlotLease`（含 `lease_id`）。

---

## 5. 核心组件与接口

| 子系统 | 头文件 | 核心职责 |
| --- | --- | --- |
| 切片、加密与校验 | `types.hpp`, `crypto_crc.hpp`, `field_slab.hpp`, `outcome_verifier.hpp` | 节点互斥选票、端序安全 v2 6 类记录 `FieldSlab`、自包含 `CRC32C`/`HMAC-SHA256`、逐键独立期望终态校验器（`A1` 正负对照） |
| 存储后端 | `storage_backend.hpp` | 不可绕过观察者保护的 `InMemoryBackend`；`SlabFileBackend`（`Near`/`Far`、32B `FSEL`、`O_EXCL`、`F_FULLFSYNC`/`fdatasync`、写盘回滚、尾部半帧与硬损坏区分、残余重吸收 `unlink`） |
| 因果与时间状态场 | `state_field.hpp` | 三维任务/撤销坐标、带桶级见证的惰性热键合并 L1–L3、双路径屏障、跨代 `known_seq` 取 $\max$、快照导出、`pi_W` 强制执行、TTL 游标退休 |
| 去中心化同步 | `sync_protocol.hpp` | 传输无关认证帧、防重放窗口、分片重组、紧凑 `FrontierHeartbeat`/`SlabPullReq`/`RecoverySyncReq`、中继 boot 权威与 WAL 拉取下限、分块只读恢复、先持久后可见观察者引导、Mass-1 所有权与 GC 聚合 |
| 守恒配额与汇点 | `permit_field.hpp`, `sink_interface.hpp` | 确定性划分、全序通量、工作量量子迟滞与循环分散、持久批转移、对称无主围栏接管；汇点合法节点号校验、`fence_bucket`、`try_claim_slot`、票据绑定的执行/回收、`advance_gc_watermark` |

---

## 6. 适用边界与已知局限

1. **形式化验证边界**：Tier 1 推导为代数性质分析；Tier 2–3（`TLC2` 有界穷举与 `TLC2 -simulate`）位于关联 `causal-queue-field` 仓库，具有各自有限边界与单开关负对照。这些 TLA+ 模型与本 C++20 原型之间**不存在机器校验的精化证明**；跨检查器统计指标一致不得宣称为状态图严格同构或逐边等价。
2. **运行时实测范围**：Tier 4 数据来自 `macOS ARM64 (Apple Clang)` 单机回环运行，以及 `Linux x86_64 (GCC 11.4)` 跨平台编译/测试检查。不构成跨主机广域行为、生产级 SLA、小时级以上长稳压测、真实硬件掉电或超过 `clock_skew_seal_ms` 的大幅度时钟跳变结论。
3. **线性一致下游汇点前提**：互斥终态需要下游汇点执行按桶围栏、按槽认领与在途保护（包括仲裁故障切换期间对端局部接管声明的短暂重叠窗口）。仓库内的 `--mode sink` 为围绕 `InMemoryLinearizableSink` 的单进程 TCP 封装，仅用于协议边界验证，并非高可用持久化共识存储。该参考汇点中的 `settled_seq_` 按不同历史实体保留并随历史实体数增长，而诊断用的 `outcomes_` 与 FIFO 队列在 GC 时以 $O(1)$ 同步清理，严格受 `max_diagnostic_outcomes` 约束（`0 = disabled`）。
4. **离线自愈与本地持久化物理边界**：临时节点离线、丢包与 TCP 背压通过单调 `FieldSlab` 状态吸收与拉取/中继恢复自动自愈，不依赖任何存储层跨副本写 Quorum；本地 WAL fail-stop 防止存活对端基于未持久状态继续行动。仅当单节点在本地追加后、传播到对端前发生崩溃或本地磁盘损毁时，该份未复制数据会丢失；此物理边界如实披露而非掩盖。
5. **状态规模代价与安全实体遗忘契约**：实体游标与活跃实体的 `known_seq` 载体属于实体级常驻状态 $O(|E_{\text{active}}|)$（已退休或未知实体的孤儿无归属载体会被拒绝并清扫）；`CoalesceWatermarkRecord` 见证属于**桶级**状态 $O(|K_{\text{active\_groups}}| \cdot |B_{\text{unpruned\_touched}}|)$，在 `confirmed_gc_watermark` 越过 `witness_due_bucket` 后由 `pi_W` 回收。安全实体遗忘（`close_entity` + TTL 宽限期）依赖“已封口实体分叉永不复用、新变更开启新实体/分叉代际”的契约并结合本地视界拒绝；`close_entity` 为库级原语，多进程演示运行器（`field_engine_node`）保持 `closed = false`。核心因果安全依赖每个未关闭实体 `O(1)` 的 `settled_seq` 与单调桶围栏；终态历史仅为有界诊断环。
6. **时间与故障假设**：纯 UTC 单调时间戳、有界时钟偏斜 $|\Delta t| < \Delta_{\text{seal}}$（默认 250 ms）、单节点故障预算，且不防拜占庭节点；不做本地时区/夏令时解析，不引入任意年份区间预设。
7. **显式非目标**：不作为通用消息队列、日志总线、分布式 SQL/时序数据库、跨广域强一致存储或任何现有中间件的替代品；不包含 Web 控制台、协议代理或脚本插件运行时；在缺乏线性一致下游汇点时不宣称端到端精确一次外部副作用。
