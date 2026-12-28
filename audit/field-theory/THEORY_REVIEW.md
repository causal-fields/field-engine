# 因果场理论与引擎实现的边界复核

2026-12-28 · [首轮交接与 A、B、C 编号](../../FIELD_THEORY_AUDIT.md) · [引擎基线 a04a92a](https://github.com/causal-fields/field-engine/tree/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f) · [队列规约 6946519](https://github.com/causal-fields/causal-queue-field/tree/6946519af42d46ed15f6fc8fd137dafccb5ab14d)

**优先复核 T1。** 同一份后继快照在实体退休前后送达，两个独立汇点分别确认撤销和执行。该现象可在主干库上复现。旧实验 `225301b` 另有恢复顺序分歧。两项实验要分开归因。

本轮没有发现推翻集合并、游标取最大值或配额守恒等基本代数性质的证据。关键问题是哪些信息能被安全删除，以及资源总量正确时，每个合法需求能否获得服务。现有规约有明确限制。下文把已有公理直接排除的行为、模型没有表达的输入、工程额外承诺的性质分开记录。

## 先纠正首轮判断

- **撤回 A3 的全链本地连续要求。** [消息目录与传播目标](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/formal/CausalQueueField.tla#L92-L137)中，序号 1 在节点 1、2，序号 2 在节点 2、3。节点 3 初始只有后继，完全符合全局前驱闭合。缺少证明时该后继必须等待，不能据此要求整机拒写。节点自身尚未取得合法权限时仍须保持观察者保护。
- **收窄 A3、B4 的证据强度。** [首轮探针](baseline.cpp)直接给出 GC 水位和验证标记，只查询序号 2 的本地候选资格。[结果](receipts.txt)中缺证时观察者可写，但序号 2 仍被拦住。未观测到越序。B4 的 3/3 对 1/3 则证明旧修复使一种可由同伴补齐的恢复场景退化成退出。不得把该退出归到主干。
- **收窄 B1、B5 的版本结论。** [首轮记录](two-revisions.txt)中主干六种固定快照顺序一致，观察者交换输入来源也一致。这个结论只覆盖相应调用路径。下文 T1 在在线状态中插入退休，T2 改变预合并位置，两者在主干也可产生分歧。尚无证据说明不含回收步骤的纯 `join_slabs` 违反结合律。
- **修正 A1 的真值来源。** [错位注入](observe.py)仅针对 4a。固定输入可以逐键给出唯一预期。合法竞态应由独立事件历史确定允许的终态集合。尤其需要说明自动热键覆盖如何对应规约中的撤销事件，不能用待检程序自己产生的撤销记录证明自己正确。

## 归因与下一步核验

| 关联项 | 主要归因 | 应当核对的边界 |
| --- | --- | --- |
| A1 | 工程验收不足 | 键集、计数、互斥都成立时，仍可能有两个键的终态对调 |
| A2、B1、T1 | 实体退休缺少充分条件，旧修复又引入过滤顺序问题 | 桶已回收仍可能需要实体前缀和热键水位。分别对照在线退休、快照恢复与额外重复 |
| A3、B4 | 恢复证据来源未落实，旧修复限制过强 | 核对本地已见最高序号、已结算前缀、写权限三者的来源，逐链阻塞并验证补证 |
| A4 | 本次有限负载停滞源于正常路径未接通流转 | 持续输入下的公平性另有规则缺口，见下文思想实验 |
| A5 | 工程漏存同代需求状态 | 同一提供方重启后再次服务同轮需求。尚未证明突破并发上限 |
| A6 | 工程偏离撤销成熟条件 | 撤销意图可提前记录，提前终结并放行后继违反现行规约 |
| B2、B3 | 旧实验实现选择 | 逐实体永久保留历史、整包拒绝和忽略有效保护期都没有理论必然性 |
| B5、T2 | 同一因果键跨桶的输入契约不完整 | 明确是否合法，再核对来源互换、合并分组和 GC 投影的一致性 |
| C、T3 | 发布和封口缺少在线协议证据，工程扩大 GC 等待范围 | 分开检查副本落盘、关闭新写、在途与传播确认、回收、未来后继取证 |
| C 的仲裁边界 | 原理论有意保留条件原子仲裁与有界时钟假设 | 核算汇点实际持有的历史和协调范围，避免把单节点某项开销外推为全系统上界 |

## T1　在线退休前后，同一后继得到不同终态

**证据等级为本地 C++ 库实测。** 使用两个独立的内存线性一致汇点，同一时刻只向每个汇点提交一种候选动作。没有出现同一次运行内的双终态。未验证真实网络下该轨迹的发生率。

### 复核步骤

1. 从 [snapshots.cpp](snapshots.cpp) 的同键场景出发。A、B 都使用桶宽 1,000 ms、封口裕度 250 ms、退休保护期 5,000 ms、活跃容量 8。两条任务均为延迟任务。传递的游标、快照均经过编码解码。
2. 在 1,000 ms，A 提交实体 1、序号 1、任务 101、热键 7、桶 10、版本 9。两边汇点均由节点 1 认领槽 0，在 10,300 ms 执行该任务。A 记录结算，在 10,301 ms 导出完整快照 W。
3. B 只收到序号 1 的结算游标。在 10,302 ms 提交同实体序号 2、任务 102、热键 7、桶 50、版本 2。10,303 ms 导出快照 T。A 尚未看到 T，10,304 ms 关闭实体并将关闭记录送给 B。确认 B 看见关闭。T 在关闭前已生成。
4. 将 A 的关闭后状态复制成两份，使用相同的 T。两组分别在调用 `prune_settled_buckets` **之前或之后**吸收 T。该调用时间为 15,304 ms。先运行 GC 水位 0，再运行水位 10。水位 10 组先同步推进汇点水位。
5. 在后到组退休后、吸收 T 前，以相同头字段导出快照，源节点 1、Near、切片序号 33、时间 15,305 ms。把旧版本 9 与旧版本 1 两轮的编码逐字节比较。
6. 到 51,000 ms 两组再次执行回收，各取最多 10 个到期任务和 10 个可结算撤销。确认候选总数为 1，按该候选调用对应汇点的 `try_execute` 或 `try_revoke`，检查结算前缀到达 2，并读取键 (1,2) 的终态。

| 每行只改变所述条件 | T 在退休检查前到达 | T 在退休检查后到达 |
| --- | --- | --- |
| 同热键，旧版本 9，后继版本 2 | 撤销 | 执行 |
| 旧版本改为 1 | 执行 | 执行 |
| 后继热键改为 8 | 执行 | 执行 |
| 不关闭实体 | 撤销 | 撤销 |
| B 在提交前收到完整 W | 撤销 | 撤销 |
| 两组在吸收 T 后、仲裁前补入 W，仅测水位 10 | 撤销 | 撤销 |

前五行在两种 GC 水位下相同。旧版本 9 和 1 的后到组在退休时均导出零条记录，固定头字段后的编码相同。保留水位时两段历史对同一后继的决策不同，删除水位后本地快照无法再区分它们。机制见 [StateField 的水位比较](https://github.com/causal-fields/field-engine/blob/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f/src/state_field.cpp#L459-L481)和[实体退休清理](https://github.com/causal-fields/field-engine/blob/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f/src/state_field.cpp#L778-L823)。

**判别条件。** 接口接受这组输入。若协议允许关闭前提交的后继迟到、同热键后继版本下降、仅凭结算游标继续提交，则这些控制结果支持“退休丢掉了仍需用于决策的信息”。若业务契约排除其中任一条件，请指出由谁保证，在发布、复制与恢复入口如何一致执行。特别核实上层关闭是否已经证明全体相关写入方都没有在途后继。B 收到关闭记录本身无法提供这种证明。

## T2　跨桶冲突在预合并与逐片吸收时结果不同

**本地 C++ 库实测，输入合法性待定。** 构造两张切片，A 来自节点 1，包含实体 7、序号 1、任务 701 的显式撤销，时间 1,000 ms。B 来自节点 2，包含同键同任务 ID 的延迟任务，桶 60，热键与版本均为 0。每条路径都在空状态上先设置相同 GC 水位，再分别吸收 `join_slabs(A,B)`、先 A 后 B、先 B 后 A。检查未决任务和撤销集合。

| 撤销桶 | GC 水位 | 预合并后吸收 | A 后 B | B 后 A |
| ---: | ---: | --- | --- | --- |
| 20 | 30 | 空 | 保留任务 | 保留任务 |
| 60 | 30 | 保留撤销 | 保留撤销 | 保留撤销 |
| 20 | 0 | 保留撤销 | 保留撤销 | 保留撤销 |

[预合并](https://github.com/causal-fields/field-engine/blob/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f/src/field_slab.cpp#L784-L794)时显式撤销先压掉同键任务，随后撤销也被水位裁掉。[逐片吸收](https://github.com/causal-fields/field-engine/blob/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f/src/state_field.cpp#L384-L407)先过滤旧桶撤销，留下桶 60 的任务。

形式模型为每条消息绑定唯一桶。若该绑定在工程中也必须永久成立，应验证冲突在丢弃任一侧证据前可被识别并一致拒绝。若允许重排到期桶，应先定义撤销绑定的版本及迁移规则。上述数据只表明两种组合结果不同，不能据此推断生产丢单。

## T3　到达封口时间与实际停止接收新写有差距

**本地 C++ 库实测。** 在空状态下按 T1 的时间配置，于 15,000 ms 调用 `submit_task` 提交一条新的延迟任务，实体 10、序号 1、任务 101、桶 10，无热键。该桶执行门槛为 10,250 ms。已确认 GC 水位为 9 时接口接受，水位为 10 时拒绝。[提交入口](https://github.com/causal-fields/field-engine/blob/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f/src/state_field.cpp#L546-L557)忽略传入时间。

**待验证的组合情形。** 节点先上报该桶已封口且无未决，再接收同桶全新任务。其他成员能否仍凭旧上报推进 GC？请核查上游是否另有阻止新写的约束、旧上报如何失效，并保留已发布任务的合法迟到副本。此处实测仅覆盖提交入口，尚未实测整条 GC 路径或确认任务丢失。

## 从理论到在线系统还需补齐什么

### P0　归约后的可观察行为

[有控归约与封口条件](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/THEORY.md#L77-L100)允许删除已闭合桶的载荷和墓碑。[WholeBucketGC](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/formal/CausalQueueField.tla#L895-L922)明确保留 `known_seq`。[防复活不变量](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/formal/CausalQueueField.tla#L1973-L1982)没有检查退休游标是否重新占位。[引擎设计](../../DESIGN.md)第 3.5 节进一步删除了游标和热键水位。这个扩展需要额外证明。

建议把下式作为审查归约的**候选条件**。设 H 为历史，π 为保留的摘要，F 为相同环境下的后续输入，Obs 包含准入或拒绝、可执行与可撤销资格、仲裁结果和进展。存在合法竞态时比较允许的行为集合。

$$
\pi(H_1)=\pi(H_2) \Longrightarrow
\forall F,\quad \operatorname{Obs}(H_1,F)=\operatorname{Obs}(H_2,F)
$$

要求两段历史允许的后续输入域也一致，或把非法输入的拒绝纳入观测。若依赖外部权威凭据，必须把能取得的凭据及其可用性列入比较条件。T1 说明本地退休快照单独可能不够。该判据尚未写入原规约。

### P0　实体何时可以遗忘

分开定义桶的写入截止、消息的互斥终态和实体生命周期的结束。若“已退休”和“从未见过”压成同一状态，而同一条无代际游标既可能是旧包又可能是合法首次同步，单凭本地状态无法精确区分。保护期长度只有在旧输入寿命确有上界且恢复路径也遵守该上界时才能参与证明。

请分别评估带来源范围的连续封口前缀和未闭合例外、绑定生命周期与最终序号的关闭证明、可查询的权威基线。说明谁能关闭、旧写权如何失效、关闭前在途后继如何纳入、实体重新接入如何对齐前缀和热键水位。固定活跃实体数，增加退休历史，分别核算节点、网络和汇点，不要把每个旧 ID 永久保留当成有界归约。

### P0　未知后继、发布和恢复

[模型假设](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/formal/CausalQueueField.tla#L60-L137)固定 3 个节点、3 个实体、至多 4 条消息、桶 0 和可选的桶 1，至多一个故障候选，许可总量为 1 至 3。[初态](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/formal/CausalQueueField.tla#L313-L357)已有每条消息的两份落盘副本。`SettleTargets` 可以查询静态目录里后继的副本。模型验证了特定配置的发布后行为，在线发布和新实体加入仍需另证。

**复核轨迹。** 先发布并结算 (e,1)，确认原副本完成回收，再将此前不存在的 (e,2) 交给新副本。记录其取得可信前缀的来源。延迟提供该证明时，后继两种终态都应被挡住。让另一个已获授权的实体独立完成，随后补证并推进原链。另在副本刷盘前后分别中断发布，检查是否已向调用方确认成功，以及确认后故障预算内是否保有可恢复副本。

[公理中的基线游标约束](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/AXIOMS.md#L179-L189)要求截断后先对齐 `base_seq`。[SinkHeal](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/formal/CausalQueueField.tla#L1047-L1097)能从汇点取得已结算集合与各实体前缀。[节点引导](https://github.com/causal-fields/field-engine/blob/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f/benchmarks/field_engine_node.cpp#L1458-L1504)却会把未决任务也计入已见序号，在收齐许可槽并查得 GC 水位后设置验证标记。要单独证明前缀的权威性。模型中的 `known_seq` 更接近引擎的 `settled_seq`。

### P0　许可守恒、可达性与持续服务

**有限负载已有实测。** [三节点记录](two-revisions.txt)中 1、2、3、16 个许可在第 9 秒分别结清 6、12、18、18 条。[节点执行路径](https://github.com/causal-fields/field-engine/blob/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f/benchmarks/field_engine_node.cpp#L1599-L1621)无本地槽就退出本轮，健康时未接通需求流转。各节点报告的 `conserved_total()` 只数有合法所有者编号的槽。需按槽和代际核对空闲、在途、执行的互斥归属，并独立验证 18 条有限积压能全部排空。

**开放负载的条件反例，属于推演。** 唯一许可在 A。每次有空闲许可时，A 都有本地就绪任务。B 已表达持续需求，其任务无法通过所有权移交获得执行。[转让守卫](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/formal/CausalQueueField.tla#L453-L476)要求提供方没有本地就绪工作。此时转让永远不能发生，[弱公平](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/formal/CausalQueueField.tla#L1767-L1782)也无法强制未启用的动作。这个反例依赖持续追加输入，不能直接解释上面的有限样本。

建议先定义持续可服务需求的进展条件，明确可达路径、有限故障、执行最终返回与负载假设。比较供方持续繁忙、供方停止新增、允许任务迁移三组，记录等待者首次获服务的时间和期间其他节点的完成次数。有限时长未完成只能作为停滞证据。若要求持续服务，应让长期等待者在供方持续繁忙时仍有机会获得许可或迁移工作，并检查转移是否引发往返振荡。

**同代恢复另验。** [公理三](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/AXIOMS.md#L85-L98)明确要求保留需求位、接收轮次、已服务轮次和未完成移交。[许可快照](https://github.com/causal-fields/field-engine/blob/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f/src/permit_field.cpp#L411-L443)只导出槽记录。A5 要核对同代、同一提供方与请求方、同一轮次的重复服务，另设合法新轮次对照。不同提供方的响应和槽位移交序号需要单独建模。[资源守恒场的独立实验](https://github.com/causal-fields/conservation-field/blob/601fceb5d4e635d93c54eded28a00587cca99f9f/README.md#L420-L431)不能直接代替队列活性证明。

### P1　协调范围与历史成本

- **GC 等待范围。** 理论要求相关副本及后继传播目标的确认。[工程 GC](https://github.com/causal-fields/field-engine/blob/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f/src/sync_protocol.cpp#L1169-L1233)等待所有未围栏成员的下界。选择既不持有该桶副本又不属于后继传播目标的第三节点，暂停其上报，分别观察局部回收、全局水位与无关写入。若设计要求所有成员都是副本，应明确该前提。不得把全局水位停滞直接等同于全系统停写。
- **汇点成本。** 互斥终态依赖线性一致仲裁，延迟桶依赖有界时钟偏斜，均符合理论。按桶、按槽围栏属于有意缩小协调范围的工程扩展，仍需说明与有界模型全局代际的对应关系。[参考汇点的回收与查询](https://github.com/causal-fields/field-engine/blob/a04a92afccbc8db0a8bb272d0ff53bcc5d735c6f/src/sink_interface.cpp#L329-L384)清理旧桶围栏，保留逐键终态和逐实体结算前缀。桶历史水位为常数空间，不能据此推断全系统历史有界。
- **成熟与撤销。** [IssueCancel](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/formal/CausalQueueField.tla#L684-L720) 和 [SuppressCancelled](https://github.com/causal-fields/causal-queue-field/blob/6946519af42d46ed15f6fc8fd137dafccb5ab14d/formal/CausalQueueField.tla#L762-L775) 都要求桶成熟后才能终结撤销。A6 可独立核对，不必等待开放模型扩展。仅检查未触发执行会漏掉提前撤销，应同时记录终态时间、前缀变化和后继首次就绪时间。

## 交给独立复核者

先按首轮文档运行已有诊断，再根据上文独立构造 T1–T3。对每一项记录版本、输入是否合法、对应公理或模型动作、观察值、反向对照、能推翻当前判断的证据及下一步。分别标为“已复现”“未复现”“依赖额外前提”或“尚缺证据”。优先给出能够区分理论缺口与实现偏离的最小轨迹，再决定是否改动协议。本文没有重跑完整 TLC，也没有证明 C++ 对 TLA+ 的精化关系。

## 本轮临时对照的原始输出

Linux x86_64，G++ 14.2.0，C++20。临时程序链接未改动的主干静态库，复跑输出如下。未将程序加入仓库或更改 [run.py](run.py)。`before`、`after` 表示 T 相对退休检查的到达顺序。`full_W` 表示 B 是否在提交前获得完整 W。每个水位下第二行的 `identical_retired_bytes` 比较该组前两行的退休快照。补入 W 的附加行沿用了上一份快照比较值，只用其终态做对照。T2 的 T、R 后缀为剩余任务数、撤销数。

```text
gc=0
cv1=9 key2=7 full_W=0 close=1 before=revoke retired_records=0 after=execute
cv1=1 key2=7 full_W=0 close=1 before=execute retired_records=0 identical_retired_bytes=1 after=execute
cv1=9 key2=8 full_W=0 close=1 before=execute after=execute
cv1=9 key2=7 full_W=0 close=0 before=revoke after=revoke
cv1=9 key2=7 full_W=1 close=1 before=revoke after=revoke
gc=10
cv1=9 key2=7 full_W=0 close=1 before=revoke retired_records=0 after=execute
cv1=1 key2=7 full_W=0 close=1 before=execute retired_records=0 identical_retired_bytes=1 after=execute
cv1=9 key2=8 full_W=0 close=1 before=execute after=execute
cv1=9 key2=7 full_W=0 close=0 before=revoke after=revoke
cv1=9 key2=7 full_W=1 close=1 before=revoke after=revoke
both cases replay original watermark before settlement
cv1=9 key2=7 full_W=0 close=1 before=revoke retired_records=0 identical_retired_bytes=1 after=revoke
revoke bucket=20 task bucket=60 gc=30 prejoined=T0R0 AB=T1R0 BA=T1R0
revoke bucket=60 task bucket=60 gc=30 prejoined=T0R1 AB=T0R1 BA=T0R1
revoke bucket=20 task bucket=60 gc=0 prejoined=T0R1 AB=T0R1 BA=T0R1
t=15000 seal_time=10250 gc=9 new_task_accepted=1
t=15000 seal_time=10250 gc=10 new_task_accepted=0
```
