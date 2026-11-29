合成合约目录
============

新增 24 份独立合约。流程与输入校验由 Gemini 4 Carbon Medium 生成为 Go 实现，工程接入共用长安链 Go SDK v2.3.6 入口、管理员校验和策略配置。全部标记为 SYNTHETIC_ENGINEERING_FIXTURE。

业务场景用于演示源码审计和编译。新增合约已通过离线编译，链上执行属于另一项验收。

| 场景 | 目录 | 中文说明 |
| --- | --- | --- |
| 业务流转与登记 | [gem-shipment](gem-shipment/) | 货运单状态顺序流转。覆盖货运动作与站点编码输入校验、从创建到发运再到签收的单向窄状态迁移，以及基于 GetState、PutState 与 EmitEvent 的单次状态更新流程 |
| 业务流转与登记 | [gem-lot](gem-lot/) | 供应商批次不可变收货登记。覆盖供应商代码、质量等级枚举与收货数量上下界解析，通过读取空值前置条件实现仅写入一次的不可变收货记录落地及事件通知 |
| 业务流转与登记 | [gem-inspection](gem-inspection/) | 设备巡检轮次与读数归档。覆盖巡检数值边界解析、复检与封存受控状态流转、巡检序号有界递增，以及使用 JSON 序列化写入单条状态记录与事件上报 |
| 业务流转与登记 | [gem-donation](gem-donation/) | 公益捐赠收据限额与累计核算。覆盖公益项目代码校验、单笔金额上下界及账户累计次数与总额上限核算，并通过格式化字符串执行单次账本写入 |
| 业务流转与登记 | [gem-purchase](gem-purchase/) | 采购订单幂等提交校验。覆盖请求幂等令牌、物料编码与数量单价有界乘积计算，区分首次落库、相同载荷无写入幂等重放与异构参数冲突拒绝 |
| 业务流转与登记 | [gem-parking](gem-parking/) | 停车场车位有界占用计数。覆盖车场容量初始化及车辆入场离场步长校验，严格维护零至最大容量之间的占用不变量，并完成单次状态写入与余位响应 |
| 身份、预约与时间窗口 | [gem-membership](gem-membership/) | 会员注册与账户冻结。覆盖 action、tier、quota、reason 参数解析，空状态到 ACTIVE 再到 SUSPENDED 的受限迁移，以及 GetState、单次 PutState 与 EmitEvent 调用 |
| 身份、预约与时间窗口 | [gem-certificate](gem-certificate/) | 凭证激活与单向吊销。覆盖 mode、digest、version 输入校验（含固定长度小写十六进制摘要解码与有界版本号），空记录激活为 VALID 及核对摘要后向终态 REVOKED 的不可逆迁移 |
| 身份、预约与时间窗口 | [gem-bookstock](gem-bookstock/) | 书店库存盘点核查。覆盖实盘数量 counted_qty 的有界整数解析，账面 UNCHECKED 状态读取与差值计算，以及向 MATCHED、SHORTAGE 或 SURPLUS 盘点结论的状态更新 |
| 身份、预约与时间窗口 | [gem-reservation](gem-reservation/) | 时段预约占用与释放。覆盖 intent、holder、seats 参数校验，空白或 FREE 与 HELD 状态在有界周期计数下的配对流转，以及持有人一致性核验与事件通知 |
| 身份、预约与时间窗口 | [gem-maintenance](gem-maintenance/) | 运维工单阶梯推进。覆盖 stage、priority、technician、minutes、confirm 参数校验，从空白按 NEW、ASSIGNED、RESOLVED 到 CLOSED 严格逐级单向推进及单次状态持久化 |
| 身份、预约与时间窗口 | [gem-window](gem-window/) | 起止时间戳窗口校验与锁定。覆盖显式十进制参数 start_ts、end_ts、grace_sec 的 64 位整数解析、上下界与跨度比例约束计算，以及从空白或 DRAFT 向 LOCKED 状态的单次写入 |
| 数量计算与重复请求 | [gem-batchtotal](gem-batchtotal/) | 批次箱数与总件数一致性核验。解析逗号分隔的分箱数量列表以及预期箱数与预期总量参数，核验未登记批次的计数与求和有界一致性，完成单次状态写入与事件通知 |
| 数量计算与重复请求 | [gem-credits](gem-credits/) | 培训课程学分有界累加登记。读取学员既有累计学分与门数状态，校验课程编号格式与单次学分上下限，在总学分与课程门数上限内完成增量状态迁移与事件记录 |
| 数量计算与重复请求 | [gem-allocation](gem-allocation/) | 仓储可用库存有界调拨预留。基于JSON序列化状态读取处于开放状态的仓位记录，校验申请调拨量与库存余量及预留上限，执行单次扣减迁移并当余量归零时收敛为耗尽状态 |
| 数量计算与重复请求 | [gem-inventory](gem-inventory/) | 物料盘点数量上下限截断规整。读取非锁定物料台账并解析申报盘点值，按文档规定的最小安全库存10与最大库容500执行截断规整，利用格式化字符串记录规整结果与标记 |
| 数量计算与重复请求 | [gem-metrics](gem-metrics/) | 传感器合格读数筛选与均值归档。校验待归档监测记录状态，解析分号分隔的有限组传感器读数，筛选处于合格阈值区间内的样本计算整数均值并归档保存 |
| 数量计算与重复请求 | [gem-ballot](gem-ballot/) | 选民唯一选票记录核验与登记。以记录标识符作为选民单票键检查空状态前置条件，校验议案编码字符集与固定枚举投票选项，完成一人一票不可覆盖写入及事件触发 |
| 租借、摘要与事件记录 | [gem-label](gem-label/) | 样本标签命名空间校验与登记。覆盖输入参数前后空白清理、允许的命名空间前缀白名单及标签字符集校验，仅允许从空状态单次写入格式化标签记录 |
| 租借、摘要与事件记录 | [gem-loan](gem-loan/) | 图书借阅与归还状态流转。覆盖借阅动作与读者编号输入约束，实现从空状态或在馆状态到借出状态、再由原借阅人归还至在馆状态的受限双向状态转换 |
| 租借、摘要与事件记录 | [gem-license](gem-license/) | 许可证有效期单调延期。覆盖十进制整数受保护解析与上界约束计算，支持许可证初始到期日设定及后续严格单调递增的有界延期状态更新 |
| 租借、摘要与事件记录 | [gem-digest](gem-digest/) | 标签SHA256指纹核验与存证。覆盖标签文本与十六进制摘要格式解析、确定性SHA256摘要计算比对，以及仅在空状态下执行的单次存证写入 |
| 租借、摘要与事件记录 | [gem-facilities](gem-facilities/) | 设施温控记录写入与审计事件发布。覆盖巡检区域枚举与有界温度整数解析、封存状态与重复读数拦截，并在PutState成功后调用EmitEvent记录审计事件 |
| 租借、摘要与事件记录 | [gem-procurement](gem-procurement/) | 采购单有序审批状态推进。覆盖采购预算有界无符号整数解析，以及从空白初始态经已提交、已复核到已批准的严格单向分步状态转移 |

原有 4 份登记与通知对照样例保留在各自目录。

静态规则回归样例
----------------

r13 的 8 份静态规则样例在 r24-fixtures 中补为独立的合成合约工程，分别覆盖单条、同类多条及多类候选。每个目录含 `main.go`、`go.mod`、`go.sum` 和 `audit-policy.json`，使用长安链 Go SDK v2.3.6。合约可登记和查询采集数据，登记需要管理员身份，时间和数量从业务参数取得。触发静态规则的检查片段位于源码末尾，合约入口没有对这些片段的调用。下表记录该版本在 CLI 与 Web 的静态扫描结果。

| 分组 | 目录 | 检出数 | 实测类别 |
| --- | --- | ---: | --- |
| 单条 | [risk-single-clock](risk-single-clock/) | 1 | CM-G01 |
| 单条 | [risk-single-memory](risk-single-memory/) | 1 | CM-G03 |
| 单条 | [risk-single-number](risk-single-number/) | 1 | CM-G05 |
| 同类多条 | [risk-repeat-clock](risk-repeat-clock/) | 2 | CM-G01 × 2 |
| 同类多条 | [risk-repeat-number](risk-repeat-number/) | 2 | CM-G05 × 2 |
| 多类 | [risk-mixed-clock-number](risk-mixed-clock-number/) | 2 | CM-G01、CM-G05 |
| 多类 | [risk-mixed-env-memory](risk-mixed-env-memory/) | 2 | CM-G02、CM-G03 |
| 多类 | [risk-mixed-overview](risk-mixed-overview/) | 6 | CM-G01 × 2、CM-G02、CM-G03、CM-G05 × 2 |

8 份回归合约和 1 份配对修复合约均已离线编译。逐案文件摘要、编译结果和扫描证据见 [回归合约清单](risk-fixture-manifest.json)。

[repair-mixed-clock-number](repair-mixed-clock-number/) 与 `risk-mixed-clock-number` 配对。修订了末尾的检查片段，改为显式接收业务时间并返回数值解析错误，静态复扫为 0 项候选。在工作台扫描新版原样例后，从其本地披露的维护方确认步骤进入配对复扫。

[repair-mixed-env-memory](repair-mixed-env-memory/) 与 `risk-mixed-env-memory` 配对，移除了环境读取与包级计数的静态检查片段。保留原有采集登记、读取和管理员校验。两种账本模式均按原报告源码摘要匹配配对样例，生成后可打开关联复扫报告。在线修复确认要求复扫报告先完成真实链存证。
