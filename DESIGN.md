# field-engine 架构设计规约（MVP v0.1）

> 当前状态：**工程骨架与接口规约阶段（v0.1.0-scaffold）**。本文档记录核心数据结构、协议机制、边界前提与验证计划；核心实现、单元测试与多进程故障基准尚未编写与执行，不含任何预填实测指标。

## 1. 系统定位与核心设计原则

`field-engine` 是一个基于 C++20 的去中心化因果任务调度与守恒并发控制引擎原型。它将即时因果流、有界时钟偏斜延迟桶、确定性 UTC 周期槽与跨通道守恒并发配额统一建模为可单调合并的场状态（Field State），面向对依赖极简、崩溃恢复路径清晰、并能明确区分“场内收敛”与“汇点互斥仲裁”的工程实验场景。

### 核心工程约束

1. **跨平台零外部依赖**：全部核心代码仅依赖 C++20 标准库与标准 POSIX 套接字/文件 API，原生同时支持 macOS（Apple clang 21、`arm64`、`F_FULLFSYNC`）与 Linux（GCC 11.4+、`x86_64`、`fdatasync`）。`CRC32C` 与 `HMAC-SHA256` 使用极简自包含 C++20 实现，不引入 OpenSSL、Boost 或任何第三方库；同时提供 `CMakeLists.txt` 与零依赖 `Makefile`（支持 `make CXX=g++` / `clang++`）。
2. **单一不可变状态原语**：内存快照、磁盘追加段文件与对端网络同步共享同一套 `FieldSlab` 二进制帧，状态吸收统一通过单调并半格算子 $\sqcup$ 完成。
3. **显式边界与诚实分层**：明确区分场内并半格收敛（最终一致、乱序幂等）与下游线性一致汇点仲裁（互斥终态），不隐藏前置假设。

---

## 2. 核心原语：统一不可变场切片（Unified `FieldSlab`）

### 2.1 二进制帧布局

每一份 `FieldSlab` 均为不可变、小端序、带双层 `CRC32C` 校验的自包含二进制记录块：

```text
+-------------------------------------------------------------------+
| FieldSlabHeader (固定 64 字节，自然对齐、零隐式填充)                 |
|  [0..3]   uint32_t magic          = 0x46534C42 ("FSLB")           |
|  [4..5]   uint16_t version        = 1                             |
|  [6..7]   uint16_t flags          = 位标志（预留为 0）              |
|  [8..11]  uint32_t origin_node_id = 产生该切片的节点 ID             |
|  [12]     uint8_t  lane_id        = HorizonLane (0=Near, 1=Far)   |
|  [13..15] uint8_t  reserved0[3]   = {0, 0, 0}                     |
|  [16..23] uint64_t slab_seq       = 节点内单调递增切片序号          |
|  [24..31] uint64_t min_due_bucket = 切片涵盖的最早到期桶 ID         |
|  [32..39] uint64_t max_due_bucket = 切片涵盖的最晚到期桶 ID         |
|  [40..43] uint32_t record_count   = 记录条数                       |
|  [44..47] uint32_t payload_bytes  = 紧凑 TLV 记录区总字节数         |
|  [48..51] uint32_t header_crc32c  = [0..47] 与 [56..63] 的 CRC32C  |
|  [52..55] uint32_t payload_crc32c = 紧凑记录区的 CRC32C             |
|  [56..63] int64_t  created_utc_ms = UTC 毫秒创建时间戳              |
+-------------------------------------------------------------------+
| Packed TLV Record Array (长度 = payload_bytes)                    |
|  每条记录: uint8_t record_type | uint32_t body_len | body_bytes    |
+-------------------------------------------------------------------+
```

### 2.2 五类固定语义记录

| `SlabRecordType` | 语义 | 核心字段 | 单调并算子 $\sqcup$ 合并规则 |
| --- | --- | --- | --- |
| `Task (1)` | 因果/延迟/周期任务意图 | `entity_id`, `seq`, `task_id`, `coalescing_key`, `due_bucket`, `channel`, `not_before_utc_ms`, `hard_deadline_utc_ms`, `coalesce_version`, `payload` | 按 `(entity_id, seq)` 幂等吸收；活跃窗口内同 `(entity_id, coalescing_key)` 取更高 `coalesce_version` |
| `RevokeTombstone (2)` | 单调撤销墓碑 | `entity_id`, `target_task_id`, `target_seq`, `revoked_at_utc_ms`, `reason_code` | 撤销一旦出现即永久主导同目标未决意图 |
| `EntityCursor (3)` | 实体已结算游标与关闭态 | `entity_id`, `settled_seq`, `closed`, `closed_at_utc_ms`, `retire_after_utc_ms` | `settled_seq` 取 $\max$，`closed` 取逻辑或，`retire_after_utc_ms` 取 $\max$ |
| `OwnershipLease (4)` | 分片所有权租约与接管向量 | `bucket_id`, `owner_node_id`, `epoch_gen`, `known_seq_vector` | 按高 `epoch_gen` 胜出，同代合并 `known_seq` 逐实体取 $\max$ |
| `PermitFlux (5)` | 守恒配额单调通量账本 | `from_node_id`, `to_node_id`, `slot_id`, `slot_gen`, `sent_total`, `local_permit_turn` | 逐槽位按 `(slot_gen, sent_total)` 词典序取 $\max$ |

### 2.3 双存储后端切换（零算法变更）

上层 `StateField`、`PermitField` 与 `SyncCoordinator` 仅面向抽象接口 `StorageBackend` 编程，支持两种后端无缝切换：

1. **`InMemoryBackend`（纯内存模式）**
   - 直接在内存中保留近期 `FieldSlab`，可配合对端复制实现多节点内存冗余。
   - **冷启动观察者保护（Cold-Start Observer Guard）**：节点冷重启且本地无持久状态时，强制进入 `ColdStartObserver` 状态，禁止直接写入、认领所有权或发放配额；必须先从存活对端同步当前 `epoch_gen`、已确认 GC 水位、`EntityCursor` 与 `PermitFlux` 账本，完成 bootstrap 后才允许切换为 `ActiveParticipant`，防止零态重启引发代际/水位“失忆回滚”。

2. **`SlabFileBackend`（双地平线追加段模式）**
   - 仅划分 **2 条粗粒度地平线通道**：`Near`（近期活跃桶）与 `Far`（远期延迟桶），每条通道仅由顺序追加的段文件（Append-Only Segment Files）组成。
   - **组提交落盘**：跨平台抽象单次批刷盘——macOS 使用 `fcntl(fd, F_FULLFSYNC)`，Linux 使用 `fdatasync(fd)`；并显式提供 `flush_and_sync()` 作为网络发包前的持久屏障。
   - **任意序崩溃恢复**：重启时扫描段文件中通过 `header_crc32c` 与 `payload_crc32c` 校验的全部完整 `FieldSlab`（自动忽略崩溃截断的尾部半帧），以任意顺序执行 $\sqcup$ 折叠即可精确重建状态，无需 redo/undo 重放日志。
   - **幂等重吸收与整文件回收**：当旧段中绝大部分桶已结算并低于已确认汇点 GC 水位时，仅将段内极少数仍存活的残余记录打包为新 `FieldSlab` 写入当前活跃段并 `fsync` 确认，随后直接整文件 `unlink`。严禁退化为 WAL + 冷桶归档 + 独立墓碑文件 + 全量后台压实树。

---

## 3. 状态场与调度语义（State Field & Scheduling Semantics）

### 3.1 三类时间通道与硬时间/日期边界

1. **即时因果流（`delay = 0`）**：直接进入当前活跃 `Near` 桶，沿 `(entity_id, seq)` 因果链推进。
2. **有界时钟偏斜延迟桶（`delay > 0`）**：显式依赖集群有界时钟偏斜假设 $|\Delta t| < \Delta_{\text{seal}}$。每个延迟桶仅在本地 UTC 时钟越过封口边界 `bucket_end_utc_ms + clock_skew_seal_ms` 后才开放触发，避免节点间时钟差导致提前漏收同桶撤销墓碑或误判过期。
3. **确定性 UTC 单调周期槽（`PeriodicUtc`）**：
   - 仅支持无夏令时歧义的纯 UTC 整数毫秒步长，槽位幂等标识按固定格式 `sched:<job_id>:<utc_slot_ts>` 映射为确定性 `task_id`；
   - 严禁依赖本地时区规则或含夏令时跳变的本地墙钟。
4. **硬时间与日期限制（Hard Time & Date Bounds）**：
   - 集群级强制限制合法 UTC 时间戳区间 `[min_valid_utc_ms, max_valid_utc_ms]` 与最大未来调度地平线 `max_horizon_ms`；超出边界的写入在入口直接返回 `OutOfTimeBounds` / `HorizonExceeded`，防止异常或恶意远期时间戳污染 `Far` 通道与 GC 水位。
   - 每条任务携带 `TimeWindowBound{not_before_utc_ms, hard_deadline_utc_ms}`；当当前 UTC 时间达到或超过 `hard_deadline_utc_ms` 时，任务在调度侧与汇点侧均确定性判为过期（`Expired`）并转入撤销结算路径，绝不延迟放行陈旧任务。
   - 每个周期调度定义携带硬日期生效窗口 `DateRangeBound{valid_from_utc_ms, valid_until_utc_ms}`，窗口外槽位拒绝生成。

### 3.2 活跃窗口热键合并

在任务尚未进入终态仲裁前的活跃桶窗口内，若同一 `(entity_id, coalescing_key)` 连续收到多条更新，状态场依据单调递增的 `coalesce_version` 进行热键合并，仅保留最新有效载荷进入下游执行路径，降低高频突发写对下游汇点的放大效应。

### 3.3 诚实分层：并半格传播 vs 线性一致汇点仲裁

- **场层职责（并半格）**：任务意图、撤销墓碑、实体游标、所有权租约与配额通量在多节点间以乱序、重试、幂等方式通过 $\sqcup$ 单调汇聚。
- **汇点层职责（线性一致互斥仲裁）**：`Executed` 与 `Revoked` 之间的二选一互斥终态**无法由纯无协调并半格单独完成**，必须依赖下游 `SinkInterface` 对单个 `(entity_id, seq)` / `task_id` 执行条件原子状态转移，并强制验证双围栏与槽位代际：
  - `fence.owner_gen >= sink_gen`
  - `fence.bucket_id > sink_gc_watermark`
  - `fence.permit_slot_gen >= sink_slot_gen[fence.permit_slot_id]`

### 3.4 双路径因果前驱屏障

同一 `entity_id` 下的序号 `seq` 必须严格满足因果前驱屏障：

- **执行路径**：仅当 `settled_seq(entity_id) == seq - 1` 时，才允许 `seq` 触发下游执行。
- **撤销结算路径**：即便 `seq` 已收到 `RevokeTombstone` 或已过 `hard_deadline_utc_ms`，在其前驱 `seq - 1` 完成结算之前，**同样禁止**提前将实体游标跨过未决前驱推高至 `seq`，防止乱序撤销静默跳过仍在途的前驱任务。

### 3.5 有界活跃实体游标生命周期

实体游标表占用内存严格按活跃实体数量增长，空间复杂度为 **$O(|E_{\text{active}}|)$**（不宣称无条件 $O(1)$）。当上层显式关闭某实体（写入 `EntityCursor::closed = true`）并经过保护期 `retire_after_utc_ms`、且确认该实体在活跃桶中已无未决记录后，方可安全退休该游标条目，从而将常驻内存控制在有界活跃集内。

---

## 4. 去中心化多节点同步与所有权交接（Decentralized Sync & Ownership Handoff）

### 4.1 UDP 帧封装与认证防重放

- 节点间采用无中心、轻量级 UDP 报文交互，每帧头部包含固定魔数 `FEU1`、协议版本、消息类型、发送节点 ID、单调包序号 `packet_seq`、载荷长度，以及覆盖完整包头与载荷的 32 字节自包含 `HMAC-SHA256` 认证码。
- 接收端维护每对端 64 位滑动防重放窗口（`ReplayWindowState`），丢弃验签失败、重复或过旧的数据报。
- 大尺寸 `FieldSlab` 按安全 MTU 分片传输，接收端校验完整 `FieldSlab` 双 `CRC32C` 后一次性执行 $\sqcup$ 吸收。

### 4.2 `fsync`-before-send 持久化顺序红线

在启用 `SlabFileBackend` 时，凡涉及以下三类关键状态外发，必须严格遵守 **`append_slab` -> `flush_and_sync()` -> `sendto()`** 顺序：

1. 分片所有权主动移交（`OwnershipHandoff`）；
2. 并发配额跨节点转出（`PermitFluxTransfer`）；
3. 故障围栏接管广播（`FenceNotice`）。

该顺序确保本地节点不会在发包告知对端接管后因进程崩溃丢失自身转出记录，从而避免重起后旧所有者与新所有者同时认为持有同一分片或同一配额槽位。

### 4.3 质量为 1（Mass-1）所有权与 `+2` 迟滞再均衡

- 每个活跃时间桶在单一代际 `epoch_gen` 下仅有唯一逻辑所有者承载执行质量（Mass-1）。
- 负载再均衡仅在 `source_load >= target_load + 2`（`kRebalanceHysteresisDelta = 2`）时才触发主动移交，避免两节点负载仅差 1 时来回震荡。

### 4.4 Suspect-Probe-Fence 故障接管与安全恢复剪枝

- **故障检测与接管**：心跳超时进入 `Suspect` 后发起直连/间接复核探测（`ProbePing`/`ProbeAck`）；确认失联后由接管节点递增 `epoch_gen`，并在 `OwnershipLeaseRecord` 中**完整携带各活跃实体的 `known_seq` 向量**广播接管，确保新所有者知晓所有历史已见前驱序号，避免跨桶 GC 死锁。
- **安全恢复剪枝（Safe Recovery Pruning）**：节点重连或吸收远端切片时，**严禁**直接使用无关对端的本地 GC 水位去裁剪本地尚未在汇点确认结算的记录；本地桶回收仅以线性一致汇点确认的 `sink_gc_watermark` 为准。

---

## 5. 共享守恒配额场（Shared Conserved Permit Field）

### 5.1 跨通道统一守恒池

即时流、延迟桶与 UTC 周期槽三类执行器共享总量恒定为 `CMax` 的下游并发配额池，从协议层保证任意时刻整个集群发往线性一致汇点的在途有效执行数严格满足 $\le C_{\max}$。

### 5.2 单调通量账本与局部轮次戳

- 节点间配额转移不依赖易丢包/重复的增量消息，而是通过 `PermitFluxRecord` 同步单调递增的累计出账 `sent[i][j]` 与本地已确认入账 `recv[j][i]`，重复或乱序包经 $\sqcup$ 合并后自然幂等。
- 各节点上报配额需求时附带单调递增的局部轮次戳 `LocalPermitTurn`，接收端仅响应更新轮次的需求信号，防止并发需求上下波动引发配额乒乓活锁。

### 5.3 按槽位代际围栏（Per-Slot Generation Fencing）

- `CMax` 被划分为编号 `permit_slot_id ∈ [0, CMax)` 的独立配额槽位，每个槽位携带独立单调递增代际 `slot_gen`。
- 当节点 $f$ 被 `Suspect-Probe-Fence` 判定失效时，接管逻辑**仅递增并回收属于节点 $f$ 的那些 `permit_slot_id` 对应的 `slot_gen`**，生成新的 `PermitFluxRecord` 经 `fsync`-before-send 持久化并广播；
- 下游汇点依据 `(permit_slot_id, permit_slot_gen)` 拒绝来自失效节点 $f$ 的一切迟到在途请求，而其他存活节点持有的槽位代际不受任何影响，**彻底消除全局停顿排空锁**。

---

## 6. MVP v0.1 范围、验证基准规划与显式非目标

### 6.1 MVP v0.1 四大核心子系统

| 子系统 | 头文件接口 | 核心职责 |
| --- | --- | --- |
| 切片与双后端存储 | `types.hpp`, `crypto_crc.hpp`, `field_slab.hpp`, `storage_backend.hpp` | 统一 `FieldSlab` 编解码、自包含 `CRC32C`/`HMAC-SHA256`、`InMemoryBackend`（含冷启动观察者保护）与 `SlabFileBackend`（`Near`/`Far` 双段 + `F_FULLFSYNC`/`fdatasync` + 任意序 $\sqcup$ 恢复 + 残余重吸收 `unlink`） |
| 因果与时间状态场 | `state_field.hpp` | 即时/延迟/UTC 周期调度、硬时间窗与日期边界、活跃窗口热键合并、双路径因果前驱屏障、有界活跃实体游标 |
| 去中心化同步与所有权 | `sync_protocol.hpp` | UDP 帧封装、HMAC 鉴权与防重放、`fsync`-before-send、Mass-1 所有权与 `+2` 迟滞再均衡、Suspect-Probe-Fence（携带 `known_seq`） |
| 守恒配额与汇点接口 | `permit_field.hpp`, `sink_interface.hpp` | `CMax` 单调通量账本、`LocalPermitTurn`、按槽位代际围栏回收、线性一致下游仲裁接口 |

### 6.2 四项多进程故障验证基准（状态：规划中，尚未执行）

> 以下 4 项基准均**尚未编写与执行**，当前无任何实测数据。

1. **Bench 1 — `SIGKILL` 崩溃恢复与 `fsync`-before-send 一致性**：多进程随机注入 `SIGKILL`，验证 `SlabFileBackend` 尾部半帧容错、任意序 $\sqcup$ 重建、`fsync`-before-send 无脑裂无双执行。
2. **Bench 2 — 网络分区与单节点失效按槽位围栏接管**：隔离单节点触发 `Suspect-Probe-Fence`，验证仅死节点槽位被递增回收、存活节点在途执行零停顿、全量 `known_seq` 传播无跨桶 GC 死锁。
3. **Bench 3 — 热键突发与跨通道拥塞下的守恒配额与活跃窗口合并**：混合即时流、延迟桶与 UTC 周期槽高压写入，验证下游并发严格 $\le C_{\max}$、无需求抖动活锁、活跃窗口热键合并按预期生效。
4. **Bench 4 — 时钟偏斜边界、硬时间/日期截止窗与执行/撤销竞态仲裁**：在 $|\Delta t| < \Delta_{\text{seal}}$ 条件下并发注入执行、撤销与超 `hard_deadline_utc_ms` 任务，验证 `Executed` / `Revoked` 严格互斥、过期任务零放行、双路径因果前驱屏障零越序。

### 6.3 显式非目标（Explicit Non-Goals）

- 不定位为通用消息队列集群、通用日志总线、分布式 SQL/时序数据库或跨广域网强一致存储；
- MVP v0.1 不包含 Web 控制台、第三方协议代理层、本地时区/夏令时 Cron 解析器或外部脚本插件运行时；
- 在下游缺乏线性一致原子条件转移能力的环境中，不宣称端到端精确一次（Exactly-Once）外部副作用；
- 不对超出 $|\Delta t| < \Delta_{\text{seal}}$ 的无界时钟漂移、多节点同时超预算失效或拜占庭恶意节点提供安全承诺。
