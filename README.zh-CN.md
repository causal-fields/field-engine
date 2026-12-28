[English](README.md) | **简体中文**

# field-engine

`field-engine` 是一个基于 C++20、零外部依赖的去中心化因果任务调度与守恒并发控制引擎原型。

> **当前阶段：`v0.1.0-alpha`（Stage 3 C++20 核心引擎 + Stage 4 单机多进程压测与三机跨架构/跨广域故障验证完成）**。
> 核心 `.cpp` 模块与 12 组单元测试/性质/并发/回归测试在 macOS `arm64`（Apple Clang 21.0.0，Release / ASan+UBSan）与 Linux `x86_64`（G++ 11.4.0，Release / ASan+UBSan）均 12/12 通过、零编译告警；单机 Bench 1–4 与三机异构集群（macOS `arm64` + Linux `x86_64` + WAN macOS `arm64`）真实 POSIX UDP / `SIGKILL` 故障验证全部通过，完整实测记录与边界披露见 [results/benchmarks.md](docs/zh-CN/results/benchmarks.md)。

## 仓库约束与架构文档

- 工程与文档规范：[AGENTS.md](docs/zh-CN/AGENTS.md)（文档诚实边界、领域无关原则、防跑偏/防退化约束、2 轮硬修上限与隐私红线）
- 详细架构规约：[DESIGN.md](docs/zh-CN/DESIGN.md)（统一 `FieldSlab` 帧格式、双存储后端、因果与时间通道、UDP 分片同步与守恒配额场）
- 基准与多机实测报告：[results/benchmarks.md](docs/zh-CN/results/benchmarks.md)（证据等级 3/4 实测数据、跨架构三机故障注入记录与局限披露）

## 核心设计摘要

- **统一不可变 `FieldSlab`（v2）**：内存快照、磁盘追加段（`Near`/`Far` 双地平线）与对端 UDP 同步复用同一套端序安全 v2 二进制帧与单调并算子 $\sqcup$（全链路统一拒绝合法记录的 `BucketId == 0`），零 WAL 双写、零独立墓碑文件、零后台全量压实树。
- **双后端零算法切换**：支持 `InMemoryBackend`（不可绕过的冷启动观察者保护、保留最新切片的有界封口段淘汰）与 `SlabFileBackend`（`.active` / `.slab` 32B `FSEL` 认证封口校验尾 + `O_EXCL` 目录预扫描防覆盖、macOS `F_FULLFSYNC` 严格失败 / Linux `fdatasync`、写盘失败回滚、目录 `fsync` 保护的残余重吸收 `unlink`、仅 `.active` 允许尾部半帧截断而 `.slab` 损坏与帧边界截断均硬报错、任意序 $\sqcup$ 崩溃恢复）。
- **因果状态场与原生时间通道**：以 `(EntityId, SeqNo)` 为主索引统一承载即时因果流、有界时钟偏斜 1-based 延迟桶（`due_bucket`，$`|\Delta t| < \Delta_{\text{seal}}`$）与无夏令时歧义的纯 UTC 周期槽（`sched:<job_id>:<utc_slot_ts>`），通过严格并半格算子与结合律热键合并（60B `RevokeTombstoneRecord`、确定性闭包、GC 裁剪下仍保持水位等价与 `SupersededByCoalesce` 墓碑按序撤销）避免因果死锁，以 `confirmed_gc_watermark_` 阻断已回收旧桶复活并同步清理退休实体租约残留，并明确区分场内并半格收敛与下游线性一致汇点仲裁（`fence_bucket` 主动按桶围栏、按槽认领、异常安全 RAII 回滚与撤销/GC 在途执行保护）。
- **去中心化同步与守恒配额**：端序安全 88B UDP 帧 + 零填充覆盖的自包含 `HMAC-SHA256` + 跨 UDP/重连/未结算上报统一联动的 `boot_id` 1024-bit 防重放窗口、MTU 分片与有界重组表、不可绕过多态 `fsync`-before-send、强制冷启动 `ColdStartObserver` 与全量原子引导提升、Mass-1 所有权与 `+2` 迟滞再均衡、跨代无条件 `known_seq` 合并、`Suspect -> TakingOver -> confirm_peer_fenced()` 与 `cluster_members`/`peer_sealed_bucket > 0` 连续全局 GC 水位门禁，以及仅保留 `lease_id` 校验释放、已围栏对端需求拒收与 `LocalPermitTurn` 需求递减调度的跨通道守恒并发配额池 `CMax`。

## 目录结构

```text
field-engine/
├── AGENTS.md                           # 仓库规范、防跑偏与防退化约束
├── DESIGN.md                           # C++20 架构规约与验证基准规划
├── README.md                           # 本文件
├── CMakeLists.txt                      # CMake 3.16+ C++20 构建配置（支持 ASan/UBSan）
├── Makefile                            # 零依赖极简 Makefile（支持 g++ / clang++，隔离构建目录）
├── .gitignore
├── include/
│   └── field_engine/
│       ├── types.hpp                   # 基础标量类型、节点互斥选票编码与溢出检查、主键与状态码
│       ├── crypto_crc.hpp              # 自包含 C++20 CRC32C 与 HMAC-SHA256 接口
│       ├── field_slab.hpp              # 统一不可变 FieldSlab 二进制头、6 类记录与并算子声明
│       ├── storage_backend.hpp         # StorageBackend 抽象与 InMemory/SlabFile 后端声明
│       ├── state_field.hpp             # 因果状态场、结合律热键合并、周期槽、GC 水位与双路径屏障
│       ├── permit_field.hpp            # 守恒配额场、全序通量账本、需求调度与确定性单接管围栏
│       ├── sync_protocol.hpp           # 88B UDP+HMAC 帧、1024-bit 防重放、分片重组与 GC 门禁
│       └── sink_interface.hpp          # 按桶围栏、按槽认领与撤销/GC 在途保护的线性一致汇点接口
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
│   └── test_field_engine.cpp           # 12 组单元、并半格性质、并发、EFBIG 回滚、FSEL 封口校验与 3 节点 E2E 回归测试
├── benchmarks/
│   ├── CMakeLists.txt
│   ├── field_engine_node.cpp           # 独立 OS 进程节点（真实 POSIX UDP 同步 + 共享 TCP LinearizableSink 服务）
│   └── bench_field_engine.cpp          # Bench 1–4 综合吞吐、地平线 GC、并发竞态与本地 3 进程故障集群驱动
└── results/
    └── benchmarks.md                   # 脱敏实测报告（单机 Bench 1–4 + 三机跨架构/跨广域故障验证）
```

## 跨平台与零依赖构建

目标平台与编译器（仅依赖 C++20 STL + POSIX API，无 OpenSSL/Boost 等外部库）：

- macOS：`arm64`，Apple Clang 21+，`F_FULLFSYNC`
- Linux：`x86_64`，GCC 11.4+ / Clang，`fdatasync`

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

### 方式二：零依赖 Makefile（适用于仅有 g++/clang++ 与 make 的环境）

```bash
# 默认 clang++（macOS Apple Clang），Linux 可显式切换 CXX=g++
make all && make test && make asan-test && make bench
make CXX=g++ all && make CXX=g++ test && make CXX=g++ asan-test && make CXX=g++ bench
```

## 验证状态（证据等级 3 / 4）

完整原始指标、复现命令与测试边界见 [results/benchmarks.md](docs/zh-CN/results/benchmarks.md)。

| 验证项 | 证据等级 | 当前状态 | 关键实测摘要 |
| --- | --- | --- | --- |
| 单元测试、性质测试与 `ASan`/`UBSan` | Tier 3 | **已通过（12/12）** | macOS `arm64`（Apple Clang 21.0.0）与 Linux `x86_64`（G++ 11.4.0）Release / ASan+UBSan 全通过、零告警 |
| Bench 1：统一 `FieldSlab` 存储与热键合并 | Tier 4 | **已通过** | `InMemory` 2.96M / 2.00M rec/s；`SlabFile`（含刷盘）25.5k / 32.9k rec/s；热键合并 5,000 -> 50 胜出、4,950 撤销 |
| Bench 2：Near/Far 隔离、残余重吸收与 GC | Tier 4 | **已通过** | `unlink` 11 个 Near 段、1 个 Far 段无损、释放 80.2% 磁盘空间、恢复 40 存活任务、0 旧桶复活 |
| Bench 3：并发执行 vs 撤销竞态与围栏 | Tier 4 | **已通过** | 2,000 任务 677k / 516k ops/s；双终态 0、重复执行 0、200 次过期代际全拒、配额 16/16 守恒 |
| Bench 4：单机 3 进程真实 UDP 故障集群 | Tier 4 | **已通过** | 稳态（180/180）、`SIGKILL` 磁盘恢复（144/144）、内存观察者+15%丢包（120/120）全通过，停机后强制校验独立终态审计与 `SETTLED_KEYS` 精确一致，零安全违例 |
| 三机跨架构/跨广域异构故障集群（3H-A/B/C） | Tier 4 | **已通过** | macOS `arm64` + Linux `x86_64` + WAN macOS `arm64`（`--mtu 1200` 分片重组），3H-A（180/180）、3H-B Linux `SIGKILL` 磁盘恢复（144/144，恢复 10 片，幂等拦截 5 次崩溃重放）、3H-C WAN 内存观察者+10%丢包（120/120，真实拦截 2 次过早写入、27 ms 完成完整 7 项快照校验引导），全场景停机后终态 `STATS` + `SETTLED_KEYS` 精确匹配、0 双终态 / 0 重复执行 / 0 HMAC 失败 / 16/16 配额守恒 |

## 显式非目标

- 不宣称替代任何现有消息中间件、定时调度框架、时序数据库或强一致协调服务；
- v0.1 不包含 Web 界面、多协议代理层、本地时区/夏令时 Cron 解析或动态脚本运行时；
- 缺乏线性一致下游汇点或超出有界时钟偏斜假设时，不提供越界安全承诺。
