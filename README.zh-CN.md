[English](README.md) | **简体中文**

# field-engine

`field-engine` 是一个基于 C++20、零外部依赖的去中心化因果任务调度与守恒并发控制引擎原型。

> **状态：已封口的 Stage 2.4 C++20 原型。** 在 `macOS ARM64 (Apple Clang)` 上，9/9 头文件通过语法检查，20/20 组单元/回归测试在 Release 与 `ASan`/`UBSan` 下全部通过，Bench 1–4（含 4a–4d）全部通过，真实双进程 UDP/TCP `SIGKILL` 故障切换检查全部通过。在 `Linux x86_64 (GCC 11.4)` 上，全部 9 个改动源文件及测试、节点、基准在严格编译选项下构建通过，20/20 测试通过，且报告如实披露了一处既有未改动文件的编译告警。完整实测记录与边界见 [results/benchmarks.md](docs/zh-CN/results/benchmarks.md)。

关联仓库：

- 形式化规约、公理与有界模型检验记录：[causal-fields/causal-queue-field](https://github.com/causal-fields/causal-queue-field)
- 配额守恒场实验：[causal-fields/conservation-field](https://github.com/causal-fields/conservation-field)

`causal-queue-field` 中的 TLA+ 规约与本 C++20 原型之间不存在机器校验的精化证明。凡跨检查器比较有界统计指标，一致仅代表统计指标一致，不构成状态图同构或逐边等价。

## 仓库约束与架构文档

- 工程与文档规范：[AGENTS.md](docs/zh-CN/AGENTS.md)（诚实表述边界、领域无关原则、四类证据等级、防跑偏约束、2 轮硬修上限、隐私红线与纯场论防退化红线）
- 详细架构规约：[DESIGN.md](docs/zh-CN/DESIGN.md)（统一 `FieldSlab`、双存储后端、惰性热键合并 L1–L3、UDP/TCP 传输无关同步、对称配额分散与适用边界）
- 运行时基准与验证报告：[results/benchmarks.md](docs/zh-CN/results/benchmarks.md)（Tier 4 实测数据、终态契约对照、真实故障切换检查与局限披露）

## 核心设计摘要

- **统一不可变 `FieldSlab`（v2）**：内存快照、磁盘追加段（`Near`/`Far` 双地平线）与对端传输共享同一套端序安全二进制帧与单调并算子 $\sqcup$。活跃段尾部半帧截断至最后一个合法切片边界；已封口段与段中损坏返回硬错误 `Corruption`。不存在独立 WAL 双写、独立墓碑文件或后台全量压实树。
- **双后端零算法切换**：`InMemoryBackend` 强制不可绕过的冷启动观察者保护；`SlabFileBackend` 提供组提交 `F_FULLFSYNC`/`fdatasync`、32B `FSEL` 认证封口尾、`O_EXCL` 目录预扫描、写盘失败回滚，以及目录 `fsync` 保护的残余重吸收与 `unlink`。
- **因果状态场与惰性热键合并（L1–L3）**：`(EntityId, SeqNo, due_bucket)` 坐标承载即时因果流、有界时钟偏斜延迟桶（$|\Delta t| < \Delta_{\text{seal}}$）与无夏令时歧义的纯 UTC 周期槽（`sched:<job_id>:<utc_slot_ts>`）。热键主导关系在读取期依据桶级 48B `CoalesceWatermarkRecord` 见证（`witness_due_bucket`，$O(|K_{\text{active\_groups}}| \cdot |B_{\text{unpruned\_touched}}|)$，由 `pi_W` 回收）惰性推导，并在跳过已结算序号前与合并顺序无关地投影；`join` 期间绝不提前将任务改写为撤销。实体级单调游标与活跃实体 `known_seq` 载体和桶级 `pi_W` GC 严格分离（$O(|E_{\text{active}}|)$，拒绝已退休实体的孤儿载体）；安全实体遗忘依赖“已封口分叉永不复用”契约（`close_entity` 为库级原语，多进程演示运行器保持 `closed = false`）。
- **对称无主配额分散与围栏**：总量守恒的 `CMax` 配额池采用确定性初始划分、`(slot_gen, slot_handoff_seq)` 全序通量、工作量量子迟滞（`min_work_quantum_before_yield = 2`）与对称本地两级分散（经 `transfer_peer_cursor_` 对零持有或争用正需求对端循环优先；仅当所有需求对端在本地均已持有至少 1 槽时才按需求量分配剩余富余）、单调需求轮次与服务轮次去重，以及仅由单调选票与汇点按槽原子认领仲裁的无主对称围栏接管。
- **紧凑心跳、中继 Gossip 与流式恢复同步**：传输无关的认证帧运行于 `--transport udp|tcp`（默认 `udp`，UDP 上限为 IPv4 65507B，TCP 上限为 65536B）并支持 MTU 分片/重组。同步采用 84B `FrontierHeartbeat` 载荷、32B `SlabPullReq`、24B `RecoverySyncReq`，带中继 boot-id 标记与已校验 WAL 拉取下限的按源 boot 权威表，流式分块只读观察者快照（`RecoverySyncSnap` 加有界前缀分块），以及在线 GC 水位推进——仅当已观测到存活进展且确认无复制缺口时才排除已 `Fenced` 对端。
- **离线自愈与本地 WAL fail-stop 边界**：临时节点离线、丢包与 TCP 背压通过单调状态吸收与拉取/中继恢复自动自愈，无需跨副本写 Quorum；故障切换期间局部接管声明的短暂重叠由线性一致汇点仲裁。本地 WAL 追加或 `fsync` 任一失败（初始提交、出站切片、入站持久化、观察者引导或停机刷盘）时，节点以非零退出码立即退出而非继续运行；存活节点随后对称围栏并接管。不存在存储层跨副本写 Quorum 掩盖未复制数据的本地崩溃或磁盘损毁；此物理边界如实披露。

## 目录结构

```text
field-engine/
├── AGENTS.md                           # 仓库规范、防跑偏约束与纯场论防退化红线
├── DESIGN.md                           # C++20 架构规约与适用边界
├── README.md                           # 英文 README
├── README.zh-CN.md                     # 本文件（简体中文）
├── CMakeLists.txt                      # CMake 3.16+ C++20 构建配置（支持 ASan/UBSan）
├── Makefile                            # 零依赖 Makefile（g++ / clang++，隔离构建目录）
├── .gitignore
├── docs/
│   └── zh-CN/                          # 简体中文文档译本
│       ├── AGENTS.md
│       ├── DESIGN.md
│       └── results/
│           └── benchmarks.md
├── audit/
│   └── field-theory/                   # 独立场论审计脚本、终态对照与理论复核
├── include/
│   └── field_engine/
│       ├── types.hpp                   # 基础标量类型、节点互斥选票编码与溢出检查、主键与状态码
│       ├── crypto_crc.hpp              # 自包含 C++20 CRC32C 与 HMAC-SHA256 接口
│       ├── field_slab.hpp              # 统一不可变 FieldSlab 二进制头、6 类记录与并算子声明
│       ├── outcome_verifier.hpp        # 逐键独立期望终态校验器（A1 正负对照）
│       ├── storage_backend.hpp         # StorageBackend 抽象与 InMemory/SlabFile 后端声明
│       ├── state_field.hpp             # 因果状态场、惰性热键合并 L1–L3、周期槽、GC 水位与双路径屏障
│       ├── permit_field.hpp            # 守恒配额场、全序通量账本、需求轮次与对称无主接管
│       ├── sync_protocol.hpp           # 88B 认证帧、1024-bit 防重放、分片、中继 Gossip 与恢复同步
│       └── sink_interface.hpp          # 按桶围栏、按槽认领与在途保护的线性一致汇点接口
├── src/
│   ├── CMakeLists.txt
│   ├── crypto_crc.cpp
│   ├── field_slab.cpp
│   ├── storage_backend.cpp
│   ├── state_field.cpp
│   ├── permit_field.cpp
│   ├── sync_protocol.cpp
│   └── sink_interface.cpp
├── tests/
│   ├── CMakeLists.txt
│   └── test_field_engine.cpp           # 20 组单元、并半格性质、WAL fail-stop、审计与回归测试
├── benchmarks/
│   ├── CMakeLists.txt
│   ├── field_engine_node.cpp           # 独立 OS 进程节点（UDP/TCP 对端网格 + TCP 汇点服务，WAL fail-stop）
│   └── bench_field_engine.cpp          # Bench 1–4 驱动（4a–4d、终态契约对照）
└── results/
    └── benchmarks.md                   # 脱敏运行时基准与验证报告
```

## 跨平台与零依赖构建

目标平台（仅依赖 C++20 标准库与 POSIX API，无 OpenSSL 或 Boost）：

- `macOS ARM64 (Apple Clang)`，使用 `F_FULLFSYNC`
- `Linux x86_64 (GCC 11.4)`，使用 `fdatasync`

### 方式一：CMake

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
./build/benchmarks/field_engine_bench --bench all

# 启用 AddressSanitizer 与 UndefinedBehaviorSanitizer
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DFIELD_ENGINE_SANITIZERS=ON
cmake --build build-san -j
ctest --test-dir build-san --output-on-failure
```

### 方式二：零依赖 Makefile

```bash
# 默认 clang++；Linux 上显式切换 CXX=g++
make all && make header-check && make test && make asan-test && make bench
make CXX=g++ header-check && make CXX=g++ test
```

## 验证状态（证据等级 4：原型运行实测）

完整原始指标、复现命令与测试边界见 [results/benchmarks.md](docs/zh-CN/results/benchmarks.md)。

| 验证项 | 证据等级 | 当前状态 | 关键实测摘要 |
| --- | --- | --- | --- |
| 头文件检查、单元/回归测试与 `ASan`/`UBSan` | Tier 4 | **已通过** | 9/9 头文件通过；`macOS ARM64 (Apple Clang)` 下 Release 与 `ASan`/`UBSan` 均 20/20 测试通过；`Linux x86_64 (GCC 11.4)` 下全部 9 个改动文件严格编译并 20/20 测试通过 |
| Bench 1：`FieldSlab` 编解码、并算子、存储与热键合并 | Tier 4 | **已通过** | `encode` 1,065,371.7 / `decode` 2,148,477.6 rec/s；`state_join` 2,199,816.6 rec/s；`SlabFile` 25,616.3 rec/s；热键合并提交 5,000、覆盖撤销 4,950、胜出 50 |
| Bench 2：Near/Far 隔离、残余重吸收与 GC | Tier 4 | **已通过** | 回收 11 个 Near 段、1 个 Far 段无损，119,440 → 23,704 bytes，释放 95,736 bytes，恢复 40 个存活任务，旧桶复活 0 |
| Bench 3：执行与撤销竞态及配额守恒 | Tier 4 | **已通过** | 2,000 任务，1,777 执行 / 223 撤销，174,111.8 ops/s，校验 100 个实体，双终态 0、重复 0、200 次过期尝试全拒、配额 16/16 守恒 |
| Bench 4：3 进程真实 POSIX UDP 故障集群（4a–4d） | Tier 4 | **已通过** | 4a 180/180；4b 144/144；4c 120/120；4d 在 `c_max=1` 与 `c_max=2` 均 108/108（在线 GC 水位分别推进 9 与 10 次） |
| 终态契约对照（`audit/field-theory/run.py --terminal`） | Tier 4 | **已通过** | 基线 `judge_exit=0` 且不匹配 0；交换终态负对照 `judge_exit=1` 且检出 2 处不匹配 |
| 真实双进程故障切换（UDP 与 TCP） | Tier 4 | **已通过** | UDP `SIGKILL` 切换 56/56；TCP `SIGKILL` 切换 56/56 且重启重连 68/68，`ASan`/`UBSan` 下 0 告警 |
| Linux x86_64（GCC 11.4）跨平台检查 | Tier 4 | **已通过（含披露）** | 全部 9 个改动源文件及测试/节点/基准严格编译退出 0；20/20 测试通过；既有未改动 `src/state_field.cpp:433` 告警已在报告披露 |

## 显式非目标与边界

- 不宣称替代任何现有消息中间件、定时调度框架、时序数据库或强一致协调服务。
- 不宣称具备从 TLA+ 形式化规约到本实现的形式化精化证明；统计指标一致不构成状态图同构。
- MVP v0.1 不包含 Web 界面、多协议代理层、本地时区/夏令时 Cron 解析器或动态脚本运行时。
- 缺乏线性一致下游汇点或超出有界时钟偏斜假设时，不提供安全承诺；不以跨副本写 Quorum 掩盖本地崩溃丢失。
- 参考实现 `InMemoryLinearizableSink` 的 `settled_seq_` 按不同历史实体增长，而诊断终态 FIFO 在 GC 时以 $O(1)$ 同步清理（`max_diagnostic_outcomes`，`0 = disabled`）。
