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

| 目标主机 | 构建模式 | 测试结果 |
| --- | --- | --- |
| `Host-1` (`macOS arm64`, Apple Clang 21.0.0) | Release (`-O2 -Werror`) | **12 / 12 PASS**（0 告警） |
| `Host-1` (`macOS arm64`, Apple Clang 21.0.0) | `ASan + UBSan` (`-O1 -g`) | **12 / 12 PASS**（0 告警 / 0 越界 / 0 UB） |
| `Host-2` (`Linux x86_64`, G++ 11.4.0) | Release (`-O2 -Werror`) | **12 / 12 PASS**（0 告警） |
| `Host-2` (`Linux x86_64`, G++ 11.4.0) | `ASan + UBSan` (`-O1 -g`) | **12 / 12 PASS**（0 告警 / 0 越界 / 0 UB） |

---

## 2. 单机基准实测（Bench 1–4，证据等级 4）

执行命令：

```bash
# Host-1 (macOS arm64)
make all && make test && make asan-test
./build/make-cpp-release/field_engine_bench --bench all

# Host-2 (Linux x86_64)
make CXX=g++ all && make CXX=g++ test && make CXX=g++ asan-test
./build/make-gpp-release/field_engine_bench --bench all
```

### 2.1 Bench 1：统一 `FieldSlab` 编解码、状态并算子、双后端存储与热键合并吞吐

| 指标 | `Host-1` (`macOS arm64`, Apple Clang) | `Host-2` (`Linux x86_64`, G++ 11.4) |
| --- | --- | --- |
| `encode_crc32c` 吞吐（rec/s） | 1,123,411.4 | 1,952,291.3 |
| `decode_crc32c` 吞吐（rec/s） | 2,228,619.1 | 2,805,696.2 |
| 单条记录平均编码字节数（bytes/rec） | 122.6 | 122.6 |
| `StateField::join_slab` 吞吐（rec/s） | 781,417.9 | 512,764.5 |
| `InMemoryBackend` 写入吞吐（rec/s） | 2,338,941.9 | 1,995,182.3 |
| `InMemoryBackend` 单片延迟 `p50` / `p99`（us） | 41.8 / 58.6 | 51.8 / 55.7 |
| `SlabFileBackend` 落盘吞吐（rec/s，含全刷盘） | 25,515.2 | 38,611.5 |
| `SlabFileBackend` `append` 延迟 `p50` / `p99`（us） | 114.2 / 242.0 | 59.0 / 77.0 |
| `SlabFileBackend` 同步刷盘延迟 `p50` / `p99`（us） | 3,841.8 / 4,949.8（`F_FULLFSYNC`） | 2,508.9 / 2,636.1（`fdatasync`） |
| 活跃窗口热键合并提交总数 / 覆盖撤销 / 胜出执行 | 5,000 / 4,950 / 50 | 5,000 / 4,950 / 50 |
| 热键合并提交吞吐（rec/s） | 55,298.7 | 45,391.5 |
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
| 终态分布（`executed` / `revoked`） | 1,835 / 165 | 1,497 / 503 |
| 并发仲裁吞吐（ops/s） | 715,168.9 | 515,388.7 |
| 双终态违例（`dual_outcome_violations`） | 0 | 0 |
| 重复执行数（`duplicate_executions`） | 0 | 0 |
| 过期代际尝试 / 被接受数（`stale_gen`） | 200 / 0 | 200 / 0 |
| 因果乱序违例（`causal_order_violations`） | 0 | 0 |
| 并发配额守恒（`permits_conserved`） | 16 / 16 | 16 / 16 |
| 状态 | **PASS** | **PASS** |

### 2.4 Bench 4：单机多进程真实 POSIX UDP 3 节点故障集群（`127.0.0.1`，`--mtu 1200`）

| 子场景 | `Host-1` (`macOS arm64`) | `Host-2` (`Linux x86_64`) |
| --- | --- | --- |
| **4a 稳态收敛与分片重组** | `settled=180/180` (`142 exec / 38 rev`), `converge_ms=1667`, `frag_tx_slabs=27`, `frag_rx_frames=542`, `dual_violations=0`, `auth_fail=0` (**PASS**) | `settled=180/180` (`142 exec / 38 rev`), `converge_ms=1611`, `frag_tx_slabs=27`, `frag_rx_frames=558`, `dual_violations=0`, `auth_fail=0` (**PASS**) |
| **4b `SIGKILL` 崩溃与磁盘恢复** | `settled=144/144`, `recovered_slabs=5`, `recovery_converge_ms=1956`, `dual_violations=0` (**PASS**) | `settled=144/144`, `recovered_slabs=3`, `recovery_converge_ms=1760`, `dual_violations=0` (**PASS**) |
| **4c 内存节点 `SIGKILL` + 冷启动观察者 + 15% 丢包** | `settled=120/120`, `observer_writes_blocked=3`, `observer_bootstrap_ms=40`, `udp_dropped_sim=68`, `converge_ms=1504`, `dual_violations=0` (**PASS**) | `settled=120/120`, `observer_writes_blocked=3`, `observer_bootstrap_ms=44`, `udp_dropped_sim=62`, `converge_ms=1409`, `dual_violations=0` (**PASS**) |

---

## 3. 真实三机跨架构/跨广域异构集群验证（证据等级 4）

三台独立物理主机通过真实 UDP（`--mtu 1200`，主动在 1280 B 覆盖网络 MTU 内触发多片 `FieldSlab` 分片与重组）互联，共享部署在 `Host-1` 上的单进程 TCP `LinearizableSink` 仲裁服务，共同组成 3 节点跨架构（macOS `arm64` + Linux `x86_64` + WAN macOS `arm64`）异构集群。

### 3.1 汇总结果表

| 场景 | 故障与网络条件 | 终态结算（执行 / 撤销） | 收敛 / 恢复耗时 | 分片切片 / 重组分片帧 | 崩溃恢复 / 观察者保护核心观测 | 安全性不变量（双终态 / 重复执行 / HMAC 失败 / 配额守恒） | 结论 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **3H-A 跨架构跨广域稳态收敛** | 全节点 `SlabFileBackend`、`--mtu 1200`、每节点 60 任务（20% 撤销） | **180 / 180**（`142` / `38`） | 6,445 ms | 60 片 / 537 帧（249 次重组） | 三节点均收口至 `unsettled=0`、`active_cursors=18` | `0` / `0` / `0` / `16/16` | **PASS** |
| **3H-B 跨架构 `SIGKILL` 崩溃与磁盘恢复** | 飞行中对 `Host-2`（Linux `x86_64`）发送真实 `SIGKILL`，停机 1.0 s 后挂载原磁盘目录重启（不带 `--bootstrap-initial`） | **144 / 144**（`120` / `24`） | 9,724 ms（重启至全量收敛） | 90 片 / 709 帧（216 次重组） | `Host-2`：`recovered_from_disk=1`、`recovered_slabs=9`，重启后继续完成 40 次执行与 6 次撤销 | `0` / `0` / `0` / `16/16` | **PASS** |
| **3H-C 跨广域 `InMemoryBackend` `SIGKILL` + 冷启动观察者 + 10% 模拟丢包** | `Host-1`/`Host-2` 持久化、`Host-3` 内存模式；飞行中对 `Host-3` 发送 `SIGKILL`，随后不带 `--bootstrap-initial` 重启并在全集群施加 10% UDP 模拟丢包 | **120 / 120**（`100` / `20`） | 3,907 ms（重启至全量收敛） | 52 片 / 429 帧（126 次重组） | `Host-3`：`started_as_cold_observer=1`、`observer_writes_blocked=28`、`observer_bootstrap_completed=1`、`observer_bootstrap_ms=421`；全集群真实模拟丢包 `udp_dropped_sim=52` 帧 | `0` / `0` / `0` / `16/16` | **PASS** |

### 3.2 分节点实测明细

#### 场景 3H-A（`sink`: `executed=142`, `revoked=38`, `dup_rejected=0`, `stale_gen_rejected=0`, `dual_outcome_violations=0`, `rpc_total=740`）

| 节点 | 注入任务 / 撤销 | 本地执行 / 撤销 | 未结算任务 / 撤销 | 活跃游标 | UDP 发送帧 / 分片切片 | UDP 接收帧 / 分片帧 / 重组切片 | `peers_fenced` | 配额守恒 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Node 1 (`Host-1`) | 60 / 13 | 62 / 18 | 0 / 0 | 18 | 318 / 24 | 170 / 134 / 62 | 1 | 16 / 16 |
| Node 2 (`Host-2`) | 60 / 13 | 80 / 19 | 0 / 0 | 18 | 336 / 25 | 183 / 148 / 66 | 1 | 16 / 16 |
| Node 3 (`Host-3`) | 60 / 12 | 0 / 1 | 0 / 0 | 18 | 84 / 11 | 327 / 255 / 121 | 0 | 16 / 16 |

> **跨广域延迟与围栏现象如实说明**：在 3H-A 中，`Host-3` 同时承受 `F_FULLFSYNC` 落盘屏障与 ~23–39 ms 跨广域 RTT 到 Sink 的同步 RPC 往返，致使 `Host-1` 与 `Host-2` 在默认 `fence_timeout_ms=3000` 阈值下触发了一次确定性按桶/按槽围栏移交（各 `peers_fenced=1`）。全部 180 条任务由接管节点无缝结算（`62+80+0=142` 次执行、`18+19+1=38` 次撤销），零任务丢失、零重复执行、零双终态违例。

#### 场景 3H-B（`sink`: `executed=120`, `revoked=24`, `dup_rejected=0`, `stale_gen_rejected=0`, `dual_outcome_violations=0`, `rpc_total=1090`）

| 节点 | 磁盘恢复状态 | 本地执行 / 撤销 | 未结算任务 / 撤销 | 活跃游标 | UDP 发送帧 / 分片切片 | UDP 接收帧 / 分片帧 / 重组切片 | 配额守恒 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Node 1 (`Host-1`) | 持续在线 | 40 / 9 | 0 / 0 | 18 | 514 / 45 | 252 / 232 / 68 | 16 / 16 |
| Node 2 (`Host-2`, 重启实例) | `recovered_from_disk=1`, `recovered_slabs=9` | 40 / 6 | 0 / 0 | 18 | 204 / 33 | 108 / 103 / 40 | 16 / 16 |
| Node 3 (`Host-3`) | 持续在线 | 40 / 7 | 0 / 0 | 18 | 184 / 12 | 402 / 374 / 108 | 16 / 16 |

> 注：Node 2 崩溃前已在汇点完成 2 条撤销结算，叠加崩溃后三节点本地统计（`9+6+7=22`）恰好等于汇点总撤销数 `24`；执行数 `40+40+40=120` 严格一致。

#### 场景 3H-C（`sink`: `executed=100`, `revoked=20`, `dup_rejected=0`, `stale_gen_rejected=0`, `dual_outcome_violations=0`, `rpc_total=446`）

| 节点 | 观察者保护状态 | 模拟丢包帧数 | 本地执行 / 撤销 | 未结算任务 / 撤销 | 活跃游标 | UDP 发送帧 / 分片切片 | UDP 接收帧 / 分片帧 / 重组切片 | 配额守恒 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Node 1 (`Host-1`) | 持续在线 | 24 | 32 / 8 | 0 / 0 | 16 | 284 / 21 | 171 / 143 / 43 | 16 / 16 |
| Node 2 (`Host-2`) | 持续在线 | 15 | 34 / 6 | 0 / 0 | 16 | 280 / 21 | 167 / 147 / 37 | 16 / 16 |
| Node 3 (`Host-3`, 观察者重启实例) | `started_as_cold_observer=1`, `writes_blocked=28`, `bootstrap_ms=421` | 13 | 34 / 5 | 0 / 0 | 16 | 90 / 10 | 166 / 139 / 46 | 16 / 16 |

> 注：Node 3 崩溃前已完成 1 条撤销结算，叠加重启后三节点本地统计（`8+6+5=19`）恰好等于汇点总撤销数 `20`；执行数 `32+34+34=100` 严格一致。在全集群 10% 模拟丢包（共丢弃 52 帧）叠加跨广域链路的条件下，冷启动观察者保护严格拦截了 28 次过早写入尝试，在 421 ms 内通过反熵同步完成校验引导，随后安全注入并结算新增 24 条任务。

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
2. **硬件落盘延迟主导**：`fsync`-before-send 持久化顺序由协议强制执行；在 macOS `F_FULLFSYNC`（p50 ≈ 3.84 ms）与 Linux `fdatasync`（p50 ≈ 2.51 ms）下，单切片持久化吞吐受存储介质真实刷盘延迟上限约束（Bench 1 分别为 25.5k rec/s 与 38.6k rec/s，每片 100 条记录）。
3. **受控任务规模与时间窗口**：多进程与三机场景聚焦于 120–180 条任务的完整故障/恢复/观察者闭环校验，尚未覆盖长周期（小时级以上）持续压测、真实硬件掉电或超过 `clock_skew_seal_ms`（250 ms）的大幅度时钟跳变场景。
4. **时钟与广域围栏阈值耦合**：在默认 `fence_timeout_ms=3000` 与 `clock_skew_seal_ms=250` 下，高 RTT 广域节点若同步叠加磁盘刷盘停顿，可能触发保守围栏接管（如 3H-A 所示）；跨广域部署时需依据链路 RTT 与磁盘 `fsync` 尾延迟合理配置心跳与围栏超时窗口。
