# field-engine

`field-engine` 是一个基于 C++20、零外部依赖的去中心化因果任务调度与守恒并发控制引擎原型。

> **当前阶段：`v0.1.0-scaffold`（仓库规范、架构规约与 C++20 头文件接口骨架）**。
> 核心 `.cpp` 实现、单元测试、Sanitizer 校验与 4 项多进程故障验证基准均**尚未编写与执行**，本仓库目前不包含任何实测基准数据。

## 仓库约束与架构文档

- 工程与文档规范：[AGENTS.md](AGENTS.md)（文档诚实边界、领域无关原则、防跑偏/防退化约束、2 轮硬修上限与隐私红线）
- 详细架构规约：[DESIGN.md](DESIGN.md)（统一 `FieldSlab` 帧格式、双存储后端、因果与硬时间/日期边界、UDP 同步与守恒配额场）

## 核心设计摘要

- **统一不可变 `FieldSlab`**：内存快照、磁盘追加段（`Near`/`Far` 双地平线）与对端 UDP 同步复用同一套小端二进制帧与单调并算子 $\sqcup$，零 WAL 双写、零独立墓碑文件、零后台全量压实树。
- **双后端零算法切换**：支持 `InMemoryBackend`（内置冷启动观察者保护）与 `SlabFileBackend`（macOS `F_FULLFSYNC` / Linux `fdatasync`、任意序 $\sqcup$ 崩溃恢复、残余幂等重吸收后整文件 `unlink`）。
- **因果状态场与硬时间/日期限制**：统一承载即时因果流、有界时钟偏斜延迟桶（$|\Delta t| < \Delta_{\text{seal}}$）、无夏令时歧义的纯 UTC 周期槽（`sched:<job_id>:<utc_slot_ts>`），强制校验任务硬截止窗（`hard_deadline_utc_ms`）与周期日期区间（`valid_from_utc_ms` / `valid_until_utc_ms`），并明确区分场内并半格收敛与下游线性一致汇点仲裁。
- **去中心化同步与守恒配额**：轻量 UDP + 自包含 `HMAC-SHA256` 防重放、`fsync`-before-send 落盘顺序、Mass-1 所有权与 `+2` 迟滞再均衡、携带全量 `known_seq` 的 `Suspect-Probe-Fence` 接管，以及按槽位代际围栏（`permit_slot_id` + `slot_gen`）回收的跨通道守恒并发配额池 `CMax`。

## 目录结构

```text
field-engine/
├── AGENTS.md                           # 仓库规范、防跑偏与防退化约束
├── DESIGN.md                           # C++20 架构规约与验证基准规划
├── README.md                           # 本文件
├── CMakeLists.txt                      # CMake 3.16+ C++20 构建配置（支持 ASan/UBSan）
├── Makefile                            # 零依赖极简 Makefile（支持 g++ / clang++）
├── .gitignore
└── include/
    └── field_engine/
        ├── types.hpp                   # 基础标量类型、硬时间/日期边界、状态码与常量
        ├── crypto_crc.hpp              # 自包含 C++20 CRC32C 与 HMAC-SHA256 接口
        ├── field_slab.hpp              # 统一不可变 FieldSlab 二进制头、记录与并算子声明
        ├── storage_backend.hpp         # StorageBackend 抽象与 InMemory/SlabFile 后端声明
        ├── state_field.hpp             # 因果状态场、热键合并、周期槽与双路径屏障接口
        ├── permit_field.hpp            # 守恒配额场、单调通量账本与按槽位代际围栏接口
        ├── sync_protocol.hpp           # UDP+HMAC 帧、fsync-before-send 与所有权接管接口
        └── sink_interface.hpp          # 下游线性一致仲裁汇点抽象接口
```

## 跨平台与零依赖构建（规划）

目标平台与编译器（仅依赖 C++20 STL + POSIX API，无 OpenSSL/Boost 等外部库）：

- macOS：`arm64`，Apple clang 21+，`F_FULLFSYNC`
- Linux：`x86_64`，GCC 11.4+ / Clang，`fdatasync`

### 方式一：CMake（推荐）

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

# 启用 AddressSanitizer 与 UndefinedBehaviorSanitizer
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DFIELD_ENGINE_SANITIZERS=ON
cmake --build build-san -j
```

### 方式二：零依赖 Makefile（适用于仅有 g++/clang++ 与 make 的环境）

```bash
# 默认 clang++，可显式切换 CXX=g++
make CXX=g++ header-check
make CXX=clang++ SANITIZERS=1
```

## 验证状态

| 验证项 | 当前状态 | 说明 |
| --- | --- | --- |
| 单元测试与 `ASan`/`UBSan` | 未执行（Planned） | 待 Stage 3 完成 `.cpp` 实现后执行 |
| Bench 1：`SIGKILL` 崩溃恢复与 `fsync`-before-send | 未执行（Planned） | 规划见 `DESIGN.md` 第 6.2 节 |
| Bench 2：网络分区与按槽位代际围栏接管 | 未执行（Planned） | 规划见 `DESIGN.md` 第 6.2 节 |
| Bench 3：热键突发与跨通道守恒配额 | 未执行（Planned） | 规划见 `DESIGN.md` 第 6.2 节 |
| Bench 4：时钟偏斜、硬时间/日期截止与执行/撤销竞态 | 未执行（Planned） | 规划见 `DESIGN.md` 第 6.2 节 |

## 显式非目标

- 不宣称替代任何现有消息中间件、定时调度框架、时序数据库或强一致协调服务；
- v0.1 不包含 Web 界面、多协议代理层、本地时区/夏令时 Cron 解析或动态脚本运行时；
- 缺乏线性一致下游汇点或超出有界时钟偏斜假设时，不提供越界安全承诺。
