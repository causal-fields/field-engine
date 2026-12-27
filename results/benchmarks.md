# field-engine 实测基准与多机跨架构验证报告

> **证据等级声明（依据 [AGENTS.md](../AGENTS.md) 第 3 节）**
>
> - **证据等级 3（单元测试与 Sanitizer 验证）**：12 组单元、并半格性质、并发竞态与回归测试（`field_engine_tests`），均在 `Release`（`-O2 -Werror`）与 `ASan+UBSan`（`-O1 -g -fsanitize=address,undefined`）下全量通过。
> - **证据等级 4（原型单机多进程与三机异构集群实测）**：本报告全部吞吐、延迟分位、磁盘落盘与真实 `SIGKILL` 崩溃恢复指标，均来自目标硬件上的真实可执行文件运行记录；仅代表原型在受控任务规模下的实测表现，**不得外推为跨地域生产级 SLA，亦不构成对任何商业或开源中间件的替代宣称**。

---

## 1. 测试环境与编译配置

全部二进制仅依赖 C++20 标准库与标准 POSIX API，编译参数统一启用 `-std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -pthread`（零告警）。

| 节点标识 | 操作系统与架构 | 编译器与版本 | CPU 核数 | 持久化同步原语 | 网络拓扑与实测 RTT 基准 |
| --- | --- | --- | --- | --- | --- |
| `Host-1` | macOS `arm64` | Apple Clang 21.0.0 | 10-core | `F_FULLFSYNC` | 同局域网至 `Host-2`：avg 5.36 ms（4.53–6.07 ms） |
| `Host-2` | Linux `x86_64` | G++ 11.4.0 | 6-core | `fdatasync` | 同局域网至 `Host-1`：avg 5.36 ms（4.53–6.07 ms） |
| `Host-3` | macOS `arm64` | 复用 `Host-1` 编译产物 | — | `F_FULLFSYNC` | 跨广域覆盖网络（1280 B 接口 MTU）；至 `Host-1` avg 29.55 ms（23.02–39.01 ms），至 `Host-2` avg 16.79 ms（15.05–18.75 ms） |

### 证据等级 3：单元测试与 Sanitizer 汇总

| 目标主机 | 构建系统与模式 | 测试结果 |
| --- | --- | --- |
| `Host-1` (`macOS arm64`, Apple Clang 21.0.0) | CMake + Make Release (`-O2`/`-O3 -Werror`) | **12 / 12 PASS**（0 告警） |
| `Host-1` (`macOS arm64`, Apple Clang 21.0.0) | CMake + Make `ASan + UBSan` (`-O1 -g`) | **12 / 12 PASS**（0 告警 / 0 越界 / 0 UB，Bench 1–4 `--scale small` 全通过） |
| `Host-2` (`Linux x86_64`, G++ 11.4.0) | Make Release (`-O2 -Werror`) | **12 / 12 PASS**（0 告警） |
| `Host-2` (`Linux x86_64`, G++ 11.4.0) | Make `ASan + UBSan` (`-O1 -g`) | **12 / 12 PASS**（0 告警 / 0 越界 / 0 UB，Bench 1–4 `--scale small` 全通过） |

---

## 2. 单机基准实测（Bench 1–4，证据等级 4）

执行命令：

```bash
# Host-1 (macOS arm64)
cmake -S . -B build/cmake-release -DCMAKE_BUILD_TYPE=Release && cmake --build build/cmake-release -j
ctest --test-dir build/cmake-release --output-on-failure
./build/cmake-release/benchmarks/field_engine_bench --bench all
make all && make test && make asan-test

# Host-2 (Linux x86_64)
make CXX=g++ all && make CXX=g++ test && make CXX=g++ asan-test
./build/make-gpp-release/field_engine_bench --bench all
```

### 2.1 Bench 1：统一 `FieldSlab` 编解码、状态并算子、双后端存储与热键合并吞吐

| 指标 | `Host-1` (`macOS arm64`, Apple Clang) | `Host-2` (`Linux x86_64`, G++ 11.4) |
| --- | --- | --- |
| `encode_crc32c` 吞吐（rec/s） | 1,107,621.6 | 1,954,140.7 |
| `decode_crc32c` 吞吐（rec/s） | 1,817,066.8 | 2,846,277.9 |
| 单条记录平均编码字节数（bytes/rec） | 122.6 | 122.6 |
| `StateField::join_slab` 吞吐（rec/s） | 744,203.4 | 529,718.4 |
| `InMemoryBackend` 写入吞吐（rec/s） | 2,423,190.0 | 1,997,090.6 |
| `InMemoryBackend` 单片延迟 `p50` / `p99`（us） | 41.1 / 50.0 | 51.7 / 55.9 |
| `SlabFileBackend` 落盘吞吐（rec/s，含全刷盘） | 26,405.8 | 38,544.6 |
| `SlabFileBackend` `append` 延迟 `p50` / `p99`（us） | 114.1 / 209.3 | 59.1 / 86.6 |
| `SlabFileBackend` 同步刷盘延迟 `p50` / `p99`（us） | 3,827.7 / 4,005.0（`F_FULLFSYNC`） | 2,495.3 / 2,624.8（`fdatasync`） |
| 活跃窗口热键合并提交总数 / 覆盖撤销 / 胜出执行 | 5,000 / 4,950 / 50 | 5,000 / 4,950 / 50 |
| 热键合并提交吞吐（rec/s） | 56,794.5 | 46,058.5 |
| 状态 | **PASS** | **PASS** |

### 2.2 Bench 2：Near / Far 地平线隔离、残余重吸收与连续 GC 门禁

| 指标 | `Host-1` (`macOS arm64`) | `Host-2` (`Linux x86_64`) |
| --- | --- | --- |
| 回收并 `unlink` 的 Near 段数 | 11 | 11 |
| 未受影响的 Far 段数 | 1 | 1 |
| 回收前 / 回收后磁盘占用（bytes） | 119,440 / 23,704 | 119,440 / 23,704 |
| 实际释放空间（bytes） | 95,736（80.2%） | 95,736（80.2%） |
| 重启后恢复的存活任务数 | 40 | 40 |
| 已裁剪旧桶复活数（`resurrected_pruned`） | 0 | 0 |
| 状态 | **PASS** | **PASS** |

### 2.3 Bench 3：多线程并发执行 vs 撤销竞态、按桶围栏与守恒配额

| 指标 | `Host-1` (`macOS arm64`) | `Host-2` (`Linux x86_64`) |
| --- | --- | --- |
| 总任务数 / 校验实体数 | 2,000 / 100 | 2,000 / 100 |
| 终态分布（`executed` / `revoked`） | 1,798 / 202 | 1,507 / 493 |
| 并发仲裁吞吐（ops/s） | 641,985.7 | 528,259.3 |
| 双终态违例（`dual_outcome_violations`） | 0 | 0 |
| 重复执行数（`duplicate_executions`） | 0 | 0 |
| 过期代际尝试 / 被接受数（`stale_gen`） | 200 / 0 | 200 / 0 |
| 因果乱序违例（`causal_order_violations`） | 0 | 0 |
| 并发配额守恒（`permits_conserved`） | 16 / 16 | 16 / 16 |
| 状态 | **PASS** | **PASS** |

### 2.4 Bench 4：单机多进程真实 POSIX UDP 3 节点故障集群（`127.0.0.1`，`--mtu 1200`）

全部子场景均通过独立汇点按 `(EntityId, SeqNo)` 审计表校验 `unique_settled`、`duplicate_execution_successes == 0`、`duplicate_revoke_successes == 0`、`dual_outcome_violations == 0`，并通过 `SETTLED_KEYS` 核对实际终态键集合与预期工作负载键集合严格相等（`keys_exact=1`）。

| 子场景 | `Host-1` (`macOS arm64`) | `Host-2` (`Linux x86_64`) |
| --- | --- | --- |
| **4a 稳态收敛与分片重组** | `unique_settled=180/180` (`142 exec / 38 rev`), `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `converge_ms=1651`, `frag_tx_slabs=27`, `frag_rx_frames=554`, `dual_violations=0`, `auth_fail=0` (**PASS**) | `unique_settled=180/180` (`142 exec / 38 rev`), `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `converge_ms=1611`, `frag_tx_slabs=27`, `frag_rx_frames=548`, `dual_violations=0`, `auth_fail=0` (**PASS**) |
| **4b `SIGKILL` 崩溃与磁盘恢复** | `unique_settled=144/144`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `recovered_slabs=4`, `recovery_converge_ms=1948`, `dual_violations=0` (**PASS**) | `unique_settled=144/144`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `recovered_slabs=3`, `recovery_converge_ms=1811`, `dual_violations=0` (**PASS**) |
| **4c 内存节点 `SIGKILL` + 冷启动观察者 + 15% 丢包** | `unique_settled=120/120`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `observer_writes_blocked=4`, `unguarded_writes=0`, `full_snap_verified=1`, `observer_bootstrap_ms=311`, `udp_dropped_sim=77`, `converge_ms=1955`, `dual_violations=0` (**PASS**) | `unique_settled=120/120`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `observer_writes_blocked=5`, `unguarded_writes=0`, `full_snap_verified=1`, `observer_bootstrap_ms=355`, `udp_dropped_sim=52`, `converge_ms=1962`, `dual_violations=0` (**PASS**) |

---

## 3. 真实三机跨架构/跨广域异构集群验证（证据等级 4）

三台独立物理主机通过真实 UDP（`--mtu 1200`，主动在 1280 B 覆盖网络 MTU 内触发多片 `FieldSlab` 分片与重组）互联，共享部署在 `Host-1` 上的单进程 TCP `LinearizableSink` 仲裁服务，共同组成 3 节点跨架构（macOS `arm64` + Linux `x86_64` + WAN macOS `arm64`）异构集群。每项场景均执行独立 per-`(EntityId, SeqNo)` 重复执行审计及 `SETTLED_KEYS` 全键集合比对，且冷启动观察者仅在接收到带完整状态快照标记的 7 项全量快照并交叉校验汇点 GC 水位后方可退出观察状态，围栏接管严格按“构建移交 -> 汇点按桶围栏 -> 汇点按槽认领 -> `FenceNotice` 落盘刷盘 -> 本地吸收确认并广播”五步顺序执行。

### 3.1 汇总结果表

| 场景 | 故障与网络条件 | 独立去重终态（执行 / 撤销 / 全键精确匹配） | 收敛 / 恢复耗时 | 分片切片 / 重组分片帧 | 崩溃恢复 / 观察者保护核心观测 | 安全性不变量（双终态 / 重复执行 / 重复撤销 / HMAC 失败 / 配额守恒） | 结论 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **3H-A 跨架构跨广域稳态收敛** | 全节点 `SlabFileBackend`、`--mtu 1200`、每节点 60 任务（20% 撤销） | **180 / 180**（`142` / `38` / `keys_exact=1`） | 4,773 ms | 53 片 / 586 帧（176 次重组） | 三节点均收口至 `unsettled=0`、`active_cursors=18`；`fence_takeover_retries=0` | `0` / `0` / `0` / `0` / `16/16` | **PASS** |
| **3H-B 跨架构 `SIGKILL` 崩溃与磁盘恢复** | 飞行中对 `Host-2`（Linux `x86_64`）发送真实 `SIGKILL`，停机 1.0 s 后挂载原磁盘目录重启（不带 `--bootstrap-initial`） | **144 / 144**（`120` / `24` / `keys_exact=1`） | 5,985 ms（重启至全量收敛） | 71 片 / 660 帧（171 次重组） | `Host-2`：`recovered_from_disk=1`、`recovered_slabs=10`，重启后继续完成 52 次执行与 9 次撤销；崩溃重放 `dup_rejected=1` 均被幂等拦截 | `0` / `0` / `0` / `0` / `16/16` | **PASS** |
| **3H-C 跨广域 `InMemoryBackend` `SIGKILL` + 冷启动观察者 + 10% 模拟丢包** | `Host-1`/`Host-2` 持久化、`Host-3` 内存模式；飞行中对 `Host-3` 发送 `SIGKILL`，随后不带 `--bootstrap-initial` 重启并在全集群施加 10% UDP 模拟丢包 | **120 / 120**（`100` / `20` / `keys_exact=1`） | 3,974 ms（重启至全量收敛） | 60 片 / 406 帧（138 次重组） | `Host-3`：`started_as_cold_observer=1`、`observer_writes_blocked=9`（真实 `ObserverColdStart` 拒绝）、`observer_unguarded_writes=0`、`observer_partial_slabs_skipped=11`、`observer_full_snapshot_verified=1`、`observer_bootstrap_ms=796`；全集群真实模拟丢包 `udp_dropped_sim=53` 帧 | `0` / `0` / `0` / `0` / `16/16` | **PASS** |

### 3.2 分节点实测明细

#### 场景 3H-A（`sink`: `unique_settled=180`, `unique_executed=142`, `unique_revoked=38`, `dup_rejected=0`, `stale_gen_rejected=0`, `duplicate_execution_successes=0`, `duplicate_revoke_successes=0`, `dual_outcome_violations=0`, `keys_exact=1`, `rpc_total=579`）

| 节点 | 注入任务 / 撤销 | 本地执行 / 撤销 | 未结算任务 / 撤销 | 活跃游标 | UDP 发送帧 / 分片切片 | UDP 接收帧 / 分片帧 / 重组切片 | `peers_fenced` / 重试 | 配额守恒 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Node 1 (`Host-1`) | 60 / 13 | 62 / 18 | 0 / 0 | 18 | 376 / 22 | 175 / 156 / 42 | 1 / 0 | 16 / 16 |
| Node 2 (`Host-2`) | 60 / 13 | 80 / 20 | 0 / 0 | 18 | 338 / 22 | 173 / 145 / 48 | 1 / 0 | 16 / 16 |
| Node 3 (`Host-3`) | 60 / 12 | 0 / 0 | 0 / 0 | 18 | 44 / 9 | 332 / 285 / 86 | 0 / 0 | 16 / 16 |

> **跨广域延迟与围栏现象如实说明**：在 3H-A 中，`Host-3` 同时承受 `F_FULLFSYNC` 落盘屏障与跨广域 RTT 到 Sink 的同步 RPC 往返，致使 `Host-1` 与 `Host-2` 在默认 `fence_timeout_ms=3000` 阈值下触发了一次确定性按桶/按槽五步原子围栏移交（各 `peers_fenced=1`、`fence_takeover_retries=0`）。全部 180 条任务由接管节点无缝结算（`62+80+0=142` 次执行、`18+20+0=38` 次撤销），`SETTLED_KEYS` 180/180 精确匹配，零任务丢失、零重复执行、零双终态违例。

#### 场景 3H-B（`sink`: `unique_settled=144`, `unique_executed=120`, `unique_revoked=24`, `dup_rejected=1`, `stale_gen_rejected=0`, `duplicate_execution_successes=0`, `duplicate_revoke_successes=0`, `dual_outcome_violations=0`, `keys_exact=1`, `rpc_total=830`）

| 节点 | 磁盘恢复状态 | 本地执行 / 撤销 | 未结算任务 / 撤销 | 活跃游标 | UDP 发送帧 / 分片切片 | UDP 接收帧 / 分片帧 / 重组切片 | `peers_fenced` / 重试 | 配额守恒 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Node 1 (`Host-1`) | 持续在线 | 40 / 8 | 0 / 0 | 18 | 462 / 35 | 221 / 200 / 56 | 1 / 0 | 16 / 16 |
| Node 2 (`Host-2`, 重启实例) | `recovered_from_disk=1`, `recovered_slabs=10` | 52 / 9 | 0 / 0 | 18 | 224 / 24 | 102 / 99 / 27 | 1 / 0 | 16 / 16 |
| Node 3 (`Host-3`) | 持续在线 | 24 / 5 | 0 / 0 | 18 | 116 / 12 | 388 / 361 / 88 | 0 / 0 | 16 / 16 |

> 注：Node 2 崩溃前已在汇点完成 4 次执行与 2 条撤销结算，叠加重启后三节点本地统计（执行 `40+52+24=116`，撤销 `8+9+5=22`）恰好等于汇点去重总计（`120` 执行 / `24` 撤销）；崩溃恢复重放产生的 1 次重复提交被汇点安全拒收（`dup_rejected=1`），独立审计确认 `duplicate_execution_successes=0`、`duplicate_revoke_successes=0` 且 `SETTLED_KEYS` 144/144 精确一致。

#### 场景 3H-C（`sink`: `unique_settled=120`, `unique_executed=100`, `unique_revoked=20`, `dup_rejected=0`, `stale_gen_rejected=0`, `duplicate_execution_successes=0`, `duplicate_revoke_successes=0`, `dual_outcome_violations=0`, `keys_exact=1`, `rpc_total=525`）

| 节点 | 观察者保护状态 | 模拟丢包帧数 | 本地执行 / 撤销 | 未结算任务 / 撤销 | 活跃游标 | UDP 发送帧 / 分片切片 | UDP 接收帧 / 分片帧 / 重组切片 | 配额守恒 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Node 1 (`Host-1`) | 持续在线 | 19 | 33 / 7 | 0 / 0 | 16 | 284 / 24 | 152 / 129 / 43 | 16 / 16 |
| Node 2 (`Host-2`) | 持续在线 | 12 | 41 / 7 | 0 / 0 | 16 | 240 / 24 | 168 / 142 / 49 | 16 / 16 |
| Node 3 (`Host-3`, 观察者重启实例) | `started_as_cold_observer=1`, `writes_blocked=9`, `unguarded=0`, `partial_skipped=11`, `full_snap_verified=1`, `bootstrap_ms=796` | 22 | 26 / 5 | 0 / 0 | 16 | 94 / 12 | 159 / 135 / 46 | 16 / 16 |

> 注：Node 3 崩溃前已完成 1 条撤销结算，叠加重启后三节点本地统计（`7+7+5=19`）恰好等于汇点总撤销数 `20`；执行数 `33+41+26=100` 严格一致。在全集群 10% 模拟丢包（共丢弃 53 帧）叠加跨广域链路的条件下，冷启动观察者保护通过真实 `prepare_durable_outbound` 接口严格拦截了 9 次过早写入尝试（`observer_unguarded_writes=0`），并跳过 11 个增量非全量切片（`observer_partial_slabs_skipped=11`），直至在 796 ms 收到完整 7 项全量状态快照并校验汇点 GC 水位后方才退出观察状态，随后安全注入并结算新增 24 条任务（`SETTLED_KEYS` 120/120 精确匹配）。

---

## 4. 可复现通用命令示例

以下示例使用 RFC 5737 文档保留网段（`198.51.100.11` / `198.51.100.12` / `198.51.100.13`）展示三机启动方式；单机本地复现可直接替换为 `127.0.0.1` 或运行 `field_engine_bench --bench 4`。

```bash
# 1. 在 Host-1 启动共享 LinearizableSink TCP 仲裁服务
./field_engine_node --mode sink --bind 198.51.100.11:19840 \
  --control-file /tmp/fe-run/sink.ready --stats-out /tmp/fe-run/sink.stats --duration-sec 45

# 2. 在 Host-1 启动 Node 1
./field_engine_node --mode node --node-id 1 --bind 198.51.100.11:19841 \
  --peer 2:198.51.100.12:19842 --peer 3:198.51.100.13:19843 \
  --sink 198.51.100.11:19840 --storage /tmp/fe-run/n1 --mtu 1200 \
  --tasks 60 --entities 6 --revoke-pct 20 --duration-sec 35 \
  --bootstrap-initial --stats-out /tmp/fe-run/n1.stats

# 3. 在 Host-2 启动 Node 2
./field_engine_node --mode node --node-id 2 --bind 198.51.100.12:19842 \
  --peer 1:198.51.100.11:19841 --peer 3:198.51.100.13:19843 \
  --sink 198.51.100.11:19840 --storage /tmp/fe-run/n2 --mtu 1200 \
  --tasks 60 --entities 6 --revoke-pct 20 --duration-sec 35 \
  --bootstrap-initial --stats-out /tmp/fe-run/n2.stats

# 4. 在 Host-3 启动 Node 3（冷启动观察者场景重启时改为 --in-memory 且省略 --bootstrap-initial）
./field_engine_node --mode node --node-id 3 --bind 198.51.100.13:19843 \
  --peer 1:198.51.100.11:19841 --peer 2:198.51.100.12:19842 \
  --sink 198.51.100.11:19840 --storage /tmp/fe-run/n3 --mtu 1200 \
  --tasks 60 --entities 6 --revoke-pct 20 --duration-sec 35 \
  --bootstrap-initial --stats-out /tmp/fe-run/n3.stats
```

---

## 5. 已知实测边界与局限披露

1. **线性一致下游汇点形态**：本轮验证中的共享汇点（`--mode sink`）为单进程 TCP RPC 包装的 `InMemoryLinearizableSink`，用于显式验证协议层按桶围栏、按槽认领与互斥终态语义边界，并非高可用持久化共识数据库。
2. **硬件落盘延迟主导**：`fsync`-before-send 持久化顺序由协议强制执行；在 macOS `F_FULLFSYNC`（p50 ≈ 3.83 ms）与 Linux `fdatasync`（p50 ≈ 2.50 ms）下，单切片持久化吞吐受存储介质真实刷盘延迟上限约束（Bench 1 分别为 26.4k rec/s 与 38.5k rec/s，每片 100 条记录）。
3. **受控任务规模与时间窗口**：多进程与三机场景聚焦于 120–180 条任务的完整故障/恢复/观察者闭环校验，尚未覆盖长周期（小时级以上）持续压测、真实硬件掉电或超过 `clock_skew_seal_ms`（250 ms）的大幅度时钟跳变场景。
4. **时钟与广域围栏阈值耦合**：在默认 `fence_timeout_ms=3000` 与 `clock_skew_seal_ms=250` 下，高 RTT 广域节点若同步叠加磁盘刷盘停顿，可能触发保守围栏接管（如 3H-A 所示）；跨广域部署时需依据链路 RTT 与磁盘 `fsync` 尾延迟合理配置心跳与围栏超时窗口。
