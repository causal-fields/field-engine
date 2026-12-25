# field-engine

`field-engine` 是一个基于 C++20、零外部依赖的去中心化因果任务调度与守恒并发控制引擎原型。

> **当前阶段：`v0.1.0-alpha`（Stage 3 核心 C++20 内核实现 + 第 2 轮红队收口硬修完成）**。
> 核心 `.cpp` 模块与 11 组单元测试/性质/并发/回归测试已完成，并在 macOS `arm64`（Apple clang 21，Release / ASan+UBSan / CMake+CTest）与 Linux `x86_64`（GCC 11.4，Release / ASan+UBSan）实测 11/11 通过、零编译告警；Bench 1–4 多进程故障验证基准**尚未编写与执行**，本仓库目前不包含任何基准吞吐/延迟实测数据。

## 仓库约束与架构文档

- 工程与文档规范：[AGENTS.md](AGENTS.md)（文档诚实边界、领域无关原则、防跑偏/防退化约束、2 轮硬修上限与隐私红线）
- 详细架构规约：[DESIGN.md](DESIGN.md)（统一 `FieldSlab` 帧格式、双存储后端、因果与时间通道、UDP 分片同步与守恒配额场）

## 核心设计摘要

- **统一不可变 `FieldSlab`（v2）**：内存快照、磁盘追加段（`Near`/`Far` 双地平线）与对端 UDP 同步复用同一套端序安全 v2 二进制帧与单调并算子 $\sqcup$（全链路统一拒绝合法记录的 `BucketId == 0`），零 WAL 双写、零独立墓碑文件、零后台全量压实树。
- **双后端零算法切换**：支持 `InMemoryBackend`（不可绕过的冷启动观察者保护、保留最新切片的有界封口段淘汰）与 `SlabFileBackend`（`.active` / `.slab` 32B `FSEL` 认证封口校验尾 + `O_EXCL` 目录预扫描防覆盖、macOS `F_FULLFSYNC` 严格失败 / Linux `fdatasync`、写盘失败回滚、目录 `fsync` 保护的残余重吸收 `unlink`、仅 `.active` 允许尾部半帧截断而 `.slab` 损坏与帧边界截断均硬报错、任意序 $\sqcup$ 崩溃恢复）。
- **因果状态场与原生时间通道**：以 `(EntityId, SeqNo)` 为主索引统一承载即时因果流、有界时钟偏斜 1-based 延迟桶（`due_bucket`，$|\Delta t| < \Delta_{\text{seal}}$）与无夏令时歧义的纯 UTC 周期槽（`sched:<job_id>:<utc_slot_ts>`），通过严格并半格算子与结合律热键合并（60B `RevokeTombstoneRecord`、确定性闭包、GC 裁剪下仍保持水位等价与 `SupersededByCoalesce` 墓碑按序撤销）避免因果死锁，以 `confirmed_gc_watermark_` 阻断已回收旧桶复活并同步清理退休实体租约残留，并明确区分场内并半格收敛与下游线性一致汇点仲裁（`fence_bucket` 主动按桶围栏、按槽认领、异常安全 RAII 回滚与撤销/GC 在途执行保护）。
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
└── tests/
    ├── CMakeLists.txt
    └── test_field_engine.cpp           # 11 组单元、并半格性质、并发、EFBIG 回滚、FSEL 封口校验与 3 节点 E2E 回归测试
```

## 跨平台与零依赖构建

目标平台与编译器（仅依赖 C++20 STL + POSIX API，无 OpenSSL/Boost 等外部库）：

- macOS：`arm64`，Apple clang 21+，`F_FULLFSYNC`
- Linux：`x86_64`，GCC 11.4+ / Clang，`fdatasync`

### 方式一：CMake

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure

# 启用 AddressSanitizer 与 UndefinedBehaviorSanitizer
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DFIELD_ENGINE_SANITIZERS=ON
cmake --build build-san -j
ctest --test-dir build-san --output-on-failure
```

### 方式二：零依赖 Makefile（适用于仅有 g++/clang++ 与 make 的环境）

```bash
# 默认 c++（macOS Apple clang），Linux 可显式切换 CXX=g++
make header-check && make test && make asan-test
make CXX=g++ header-check && make CXX=g++ test && make CXX=g++ asan-test
```

## 验证状态

| 验证项 | 当前状态 | 说明 |
| --- | --- | --- |
| 单元测试、性质测试与 `ASan`/`UBSan` | **已通过（11/11）** | macOS `arm64`（Apple clang 21，Release / ASan+UBSan / CMake+CTest）与 Linux `x86_64`（GCC 11.4，Release / ASan+UBSan）均 11/11 通过、零编译告警 |
| Bench 1：`SIGKILL` 崩溃恢复与 `fsync`-before-send | 未执行（Planned） | 规划见 `DESIGN.md` 第 6.2 节 |
| Bench 2：网络分区与按桶/按槽围栏接管 | 未执行（Planned） | 规划见 `DESIGN.md` 第 6.2 节 |
| Bench 3：热键突发、结合律合并与跨通道守恒配额 | 未执行（Planned） | 规划见 `DESIGN.md` 第 6.2 节 |
| Bench 4：有界时钟偏斜封口与在途执行/撤销竞态 | 未执行（Planned） | 规划见 `DESIGN.md` 第 6.2 节 |

## 显式非目标

- 不宣称替代任何现有消息中间件、定时调度框架、时序数据库或强一致协调服务；
- v0.1 不包含 Web 界面、多协议代理层、本地时区/夏令时 Cron 解析或动态脚本运行时；
- 缺乏线性一致下游汇点或超出有界时钟偏斜假设时，不提供越界安全承诺。
