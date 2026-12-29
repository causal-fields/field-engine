[English](../../../results/benchmarks.md) | **简体中文**

# field-engine 运行时基准与验证报告（已封版 Stage 2.4）

> **证据层级声明（遵循 [AGENTS.md](../AGENTS.md) 第 3 节）**
>
> - **第 1–3 层（数学推导；有界 `TLC2` 形式化验证；`TLC2 -simulate` 采样模拟）**：归属配套形式化规约仓库 `causal-queue-field`。这些 TLA+ 模型与当前 C++20 原型之间没有经过机器检查的精化证明；若对比有界统计量，仅代表统计量一致，不代表状态图同构或逐边等价。
> - **第 4 层（原型运行期实测）**：本报告中的所有测试数量、退出码、基准指标、延迟分位数与故障切换结果均抄录自 Stage 2.4 封版代码树的实际运行记录，无任何预填或估算数字。结果仅反映单机回环受控负载下的原型行为，**不得外推为跨地域生产 SLA，也不构成对任何商业或开源中间件的替代声明**。

---

## 1. 测试环境与构建配置

所有二进制仅依赖 C++20 标准库与标准 POSIX API。Release 构建使用 `-std=c++20 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -pthread`；Sanitizer 构建使用 `-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer` 及相同告警选项。

| 环境 | 编译器 / 落盘原语 | 本报告中的作用 |
| --- | --- | --- |
| `macOS ARM64 (Apple Clang)` | Apple Clang / `F_FULLFSYNC` | 主运行平台：头文件检查、Release 单测、`ASan`/`UBSan` 单测、Bench 1–4、终态结果审计对照、真实双进程 UDP/TCP 故障切换 |
| `Linux x86_64 (GCC 11.4)` | GCC 11.4 / `fdatasync` | 跨平台检查：头文件语法检查、9 个改动源文件及测试/节点/基准的严格编译、完整单测、CLI 校验 |

### 1.1 构建与测试检查（第 4 层）

| 检查项 | 环境 | 结果 |
| --- | --- | --- |
| 头文件语法检查（全部 9 个头文件） | `macOS ARM64 (Apple Clang)` | **PASS**（退出码 0） |
| Release 单测/回归套件（`make test`） | `macOS ARM64 (Apple Clang)` | **PASS** — 20 通过，0 失败（退出码 0） |
| `ASan`/`UBSan` 单测/回归套件（`make asan-test`） | `macOS ARM64 (Apple Clang)` | **PASS** — 20 通过，0 失败（退出码 0） |
| `ASan`/`UBSan` 节点与基准构建 | `macOS ARM64 (Apple Clang)` | **PASS**（退出码 0） |
| 头文件语法检查（全部 9 个头文件） | `Linux x86_64 (GCC 11.4)` | **PASS**（退出码 0） |
| 完整库源文件（含全部 9 个改动文件）及测试/节点/基准的严格编译（完整 `-Werror`） | `Linux x86_64 (GCC 11.4)` | **PASS**（退出码 0；一个未改动文件的既有告警见 4.3 节披露） |
| 完整单测套件 | `Linux x86_64 (GCC 11.4)` | **PASS** — 20 通过，0 失败（退出码 0） |
| 已构建节点 CLI 校验 | `Linux x86_64 (GCC 11.4)` | **PASS** — 非法 `--mtu 70000` 退出码 2；非法 `--transport` 退出码 2 |
| 未修改的 `make CXX=g++ test` / 基准构建 | `Linux x86_64 (GCC 11.4)` | **FAIL（退出码 2）**：未改动文件 `src/state_field.cpp:433` 既有 `-Wmaybe-uninitialized`；见 4.3 节披露 |

---

## 2. 单机基准（Bench 1–4，第 4 层）

Bench 1–4 在 `macOS ARM64 (Apple Clang)` 上通过 `make bench`（`build/make-cpp-release/field_engine_bench --bench all`）运行。

### 2.1 Bench 1：统一 `FieldSlab` 编解码、状态合并、双存储后端与热点键合并吞吐

| 指标 | 实测值 |
| --- | --- |
| `encode_crc32c` 吞吐（条/秒） | 1,065,371.7 |
| `decode_crc32c` 吞吐（条/秒） | 2,148,477.6 |
| 平均单条编码大小（字节/条） | 122.6 |
| `StateField::join_slab` 吞吐（条/秒） | 2,199,816.6 |
| `InMemoryBackend` 写入吞吐（条/秒） | 1,866,208.4 |
| `InMemoryBackend` 单 slab 延迟 `p50` / `p99`（微秒） | 53.2 / 62.1 |
| `SlabFileBackend` 持久化吞吐（条/秒，完整刷盘） | 25,616.3 |
| `SlabFileBackend` `append` 延迟 `p50` / `p99`（微秒） | 165.9 / 199.8 |
| `SlabFileBackend` 同步刷盘延迟 `p50` / `p99`（微秒） | 3,821.6 / 5,030.5 |
| 活跃窗口热点键合并：提交 / 被取代后结清 / 胜出执行 | 5,000 / 4,950 / 50 |
| 热点键合并提交吞吐（条/秒） | 621,008.7 |
| 结论 | **PASS** |

### 2.2 Bench 2：Near / Far 视野隔离、残余回收与 GC 门禁

| 指标 | 实测值 |
| --- | --- |
| 回收并 `unlink` 的 Near 段数量 | 11 |
| 未受影响的 Far 段数量 | 1 |
| 回收前后磁盘占用（字节） | 119,440 / 23,704 |
| 回收字节数 | 95,736 |
| 重启后恢复的活跃任务数 | 40 |
| 被回收桶复活数（`resurrected_pruned`） | 0 |
| 结论 | **PASS** |

### 2.3 Bench 3：并发执行/撤销竞争、栅栏与许可守恒

| 指标 | 实测值 |
| --- | --- |
| 总任务数 / 校验实体数 | 2,000 / 100 |
| 终态分布（`executed` / `revoked`） | 1,777 / 223 |
| 并发仲裁吞吐（次/秒） | 174,111.8 |
| 双终态违例（`dual_outcome_violations`） | 0 |
| 重复执行（`duplicate_executions`） | 0 |
| 过期代号尝试 / 被接受 | 200 / 0 |
| 因果序违例（`causal_order_violations`） | 0 |
| 并发许可守恒（`permits_conserved`） | 16 / 16 |
| 结论 | **PASS** |

### 2.4 Bench 4：本地多进程真实 POSIX UDP 三节点故障集群

所有子场景均执行关停后 sink 审计查询（`STATS`、`SETTLED_KEYS`、`SETTLED_OUTCOMES`、`SINK_ACTIVITY`），并以 `outcome_verifier.hpp` 做独立的逐键预期结果校验。每个子场景均报告 `BENCH_4_RESULT=PASS`，整体 `OVERALL_BENCH_STATUS=PASS`（`CHECK4_EXIT=0`）。

| 子场景 | 实测字段 |
| --- | --- |
| **4a 稳态收敛与分片** | `unique_settled=180/180`, `unique_executed=142`, `unique_revoked=38`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `converge_ms=1597`, `frag_tx_slabs=9`, `frag_rx_frames=60`, `dual_violations=0`, `auth_fail=0`, `a1_keys=180/180`, `outcome_mismatches=0`, `max_concurrent_active=1`（**PASS**） |
| **4b `SIGKILL` 崩溃与磁盘恢复** | `unique_settled=144/144`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `recovered_slabs=5`, `recovery_converge_ms=1926`, `dual_violations=0`, `a1_keys=144/144`, `outcome_mismatches=0`, `max_concurrent_active=1`（**PASS**） |
| **4c 纯内存节点 `SIGKILL` + 冷启动观察者 + 15% 模拟丢包** | `unique_settled=120/120`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `observer_writes_blocked=5`, `full_snap_verified=1`, `rec_req=3`, `rec_snap=1`, `observer_bootstrap_ms=347`, `udp_dropped_sim=57`, `converge_ms=2073`, `dual_violations=0`, `a1_keys=120/120`, `outcome_mismatches=0`, `max_concurrent_active=1`（**PASS**） |
| **4d 许可滞回 + 紧凑同步（`c1`）** | `unique_settled=108/108`, `local_exec=[33,27,30]`, `hb_tx=44`, `flux_tx=7`, `pull_tx=29`, `pull_resp=58`, `gc_wm=7194151098`, `gc_adv=9`, `max_active=1/1`, `converge_ms=1888`（**PASS**） |
| **4d 许可滞回 + 紧凑同步（`c2`）** | `unique_settled=108/108`, `local_exec=[35,30,25]`, `hb_tx=42`, `flux_tx=9`, `pull_tx=27`, `pull_resp=93`, `gc_wm=7194151109`, `gc_adv=10`, `max_active=1/2`, `converge_ms=1662`（**PASS**） |

---

## 3. 终态结果契约对照（`python3 audit/field-theory/run.py --terminal`，第 4 层）

终态对照用于验证独立逐键结果审计能接受正确结果并拒绝被互换的结果。外层脚本退出码 0 表示实验完成；`judge_exit` 才是验收信号。

| 运行 | `judge_exit` | 4a 事件 / 键 / 执行 / 撤销 | `outcome_mismatches` | 说明 |
| --- | --- | --- | --- | --- |
| 基线（未改动结果） | **0** | 180 / 180 / 142 / 38 | **0** | `OVERALL_BENCH_STATUS=PASS`（`CHECK5_EXIT=0`） |
| 负向互换对照 | **1** | 180 / 180 / 142 / 38 | **2** | 检出 `(1000001,1)` 预期 `R` 实际 `E` 与 `(1000001,2)` 预期 `E` 实际 `R`；`OVERALL_BENCH_STATUS=FAIL`；两处不匹配均按预期报告（`CHECK5_EXIT=0`） |

---

## 4. 真实故障切换与跨平台检查（第 4 层）

### 4.1 真实双进程 UDP `SIGKILL` 故障切换（`macOS ARM64 (Apple Clang)`）

- 注入节点 2 `SIGKILL`：`CHECK6_N2_SIGKILLED=True`。
- Sink 审计：`unique_settled=56/56`，`exact_match=True`，`dup=0`，`dual=0`，`executed=43`，`revoked=13`。
- 退出码：存活节点 `0`，sink `0`；`CHECK6_EXIT=0`。

### 4.2 真实双进程 TCP `SIGKILL` 故障切换 + 重启重连（`ASan`/`UBSan`，`macOS ARM64 (Apple Clang)`）

- CLI 校验：`--mtu 70000` 在 TCP 与 UDP 上均退出 `2`，并提示 `Invalid --mtu value (must be in [216, 65536]): 70000`；`--transport bogus` 退出 `2`，并提示 `Invalid --transport value (expected 'udp' or 'tcp'): bogus`。
- 注入节点 2 `SIGKILL`：`CHECK7_N2_SIGKILLED=True`。
- 第一阶段故障切换：`unique_settled=56/56`，`exact_match=True`，`dup=0`，`dual=0`。
- 第二阶段重启重连：`unique_settled=68/68`，`exact_match=True`，`dup=0`，`dual=0`，`executed=52`，`revoked=16`。
- 存活节点统计（输出字段名仍沿用 `udp_*`）：`peers_fenced=1`，`udp_tx_frames=24`，`udp_rx_frames=24`，`udp_tx_fragmented_slabs=2`。
- 重启冷观察者统计：`started_as_cold_observer=1`，`observer_bootstrap_completed=1`，`observer_full_snapshot_verified=1`，`observer_unguarded_writes=0`，`recovery_sync_snap_rx=1`，`observer_bootstrap_ms=116`。
- 退出码：`n1_rc=0`，`n2b_rc=0`，`sink_rc=0`；`ASAN_UBSAN_ERRORS=0`；`CHECK7_EXIT=0`。

### 4.3 Linux `x86_64`（`GCC 11.4`）跨平台检查

- 头文件语法检查：退出 `0`（9/9 个头文件）。
- 完整库源文件（含全部 9 个改动文件）按完整告警选项严格编译，并编译链接测试、节点、基准：退出 `0`（`CHECK8_STRICT_9FILES_EXIT=0`）。
- 完整单测：20 通过，0 失败（退出 `0`）。
- 已构建节点 CLI 校验：`--mtu 70000` 退出 `2`；非法 `--transport` 退出 `2`。
- **未改动文件既有告警披露**：未修改的 `make CXX=g++ test` 与基准构建会因未改动文件 `src/state_field.cpp:433`（`StateField::submit_revoke` 中 `std::optional<long int>` 处理触发 GCC 11.4 `-Wmaybe-uninitialized`）在 `-Werror` 下以退出码 `2` 失败。严格编译该未改动文件时同一告警仍以告警形式存在，而全部 9 个改动源文件编译无告警、严格构建退出 `0`。Stage 2.4 未改动这一既有告警。

---

## 5. 可复现命令

在仓库根目录执行。所有生成文件均位于本地构建/运行目录。

```bash
make clean && make header-check
make test
make asan-test
make bench
python3 audit/field-theory/run.py --terminal

# Linux x86_64 (GCC 11.4) 跨平台检查
make CXX=g++ clean && make CXX=g++ header-check
make CXX=g++ test
```

本地双进程回环故障切换示例（使用本地临时目录如 `run/`；重启冷观察者时去掉 `--bootstrap-initial`）：

```bash
# Sink 服务
./build/make-cpp-release/field_engine_node --mode sink --bind 127.0.0.1:19840 \
  --control-file run/sink.ready --stats-out run/sink.stats --duration-sec 30

# 节点 1（默认 UDP；加 --transport tcp 可验证 TCP 帧传输）
./build/make-cpp-release/field_engine_node --mode node --node-id 1 \
  --bind 127.0.0.1:19841 --peer 2:127.0.0.1:19842 \
  --sink 127.0.0.1:19840 --storage run/n1 \
  --tasks 30 --entities 6 --revoke-pct 20 --duration-sec 20 \
  --bootstrap-initial --stats-out run/n1.stats

# 节点 2
./build/make-cpp-release/field_engine_node --mode node --node-id 2 \
  --bind 127.0.0.1:19842 --peer 1:127.0.0.1:19841 \
  --sink 127.0.0.1:19840 --storage run/n2 \
  --tasks 30 --entities 6 --revoke-pct 20 --duration-sec 20 \
  --bootstrap-initial --stats-out run/n2.stats
```

---

## 6. 已知实测边界与局限披露

1. **运行平台范围**：Bench 1–4、终态结果对照与真实故障切换均在 `macOS ARM64 (Apple Clang)` 上执行。`Linux x86_64 (GCC 11.4)` 仅覆盖语法检查、严格编译、单测与 CLI 校验；本报告不主张任何 Linux 吞吐或真实故障切换数字。
2. **共享 sink 形态**：`--mode sink` 是围绕 `InMemoryLinearizableSink` 的单进程 TCP RPC 封装，用于验证按桶栅栏、按槽认领与终态互斥；它不是高可用持久化共识数据库。
3. **受控负载规模**：Bench 4 与 4d 使用 108–180 个任务的回环负载。本报告不覆盖多机广域网验证、多小时长跑、真实硬件断电，或超过 `clock_skew_seal_ms`（250 毫秒）的时钟跳变。
4. **持久性与丢失模型**：协议强制“先 `fsync` 再发送”，因此持久化吞吐受存储刷盘延迟约束（Bench 1 `SlabFileBackend`：append `p50` 165.9 微秒，同步刷盘 `p50` 3,821.6 微秒）。Bench 4c 与 4d 模拟丢包（`15%`）并验证恢复；系统不存在存储层跨副本写入 Quorum，未复制前发生的单机崩溃或磁盘丢失属于显式物理边界。
5. **既有工具链告警**：未改动代码 `src/state_field.cpp:433` 会触发 GCC 11.4 `-Wmaybe-uninitialized` 告警，并导致未修改的 `-Werror` Linux 测试/基准构建失败；本报告在 4.3 节如实披露，不作静默绕过。
6. **无形式化精化声明**：这些运行期实测仅覆盖 C++20 原型本身，不构成来自 TLA+ 规约的精化证明。
