长安链 Go 合约审计工作台
==========================

这个项目做什么
--------------

R91 是一个面向长安链 Docker-Go 合约的源码审计原型。它面向开发、课程演示和人工复核，帮助读者从报告回到源码，核对一次状态写入、一次外部调用或一条业务鉴权要求的证据。CLI 和 Web 共用审计内核，支持导出 JSON 原件和 Markdown 阅读版。

以登记合约为例，开发者可用 `audit-policy.json` 声明写入前需要管理员检查。规则扫描会把可能缺少鉴权的写入定位到源码行，并将结果保留为待复核候选。这样审阅者能同时看到业务规则、命中的语句和当前复核状态。

工作台截图
----------

![R91 工作台运行登记合成示例并生成规则审计报告](docs/screenshots/workbench.png)

左侧选择合约和业务策略，右侧先看分析状态与风险候选，再展开源码证据和覆盖范围。截图使用 `registry-open` 合成示例，分析方式为「仅静态规则」。

<details>
<summary>查看权限候选的源码证据</summary>

![报告中的 CM-G06 候选、源码位置和人工复核入口](docs/screenshots/audit-report.png)

报告把 `CM-G06` 候选绑定到 `main.go` 的状态写入语句，并保留待复核状态。

</details>

<details>
<summary>查看离线披露时间线</summary>

![离线披露时间线中的登记、确认、修复和公开四阶段](docs/screenshots/disclosure-timeline.png)

工作台用模拟交易记录演示漏洞登记、维护方确认、修复确认和公开披露，并展示报告和规则的摘要。

</details>

审计怎样运行
------------

```mermaid
flowchart LR
    A[CLI 或 Web 导入] --> B[绑定源码快照和业务策略]
    B --> C[Go AST 规则生成候选]
    C --> D{启用模型}
    D -->|是| E[Agent 对照源码发现和复核]
    E --> F[程序校验引用和证据]
    D -->|否| F
    F --> G[结构化报告与人工复核]
```

- Go AST 规则检查状态写入、错误处理、数值边界和访问控制等源码模式。报告绑定文件清单、源码摘要及规则版本。
- 开启模型后，Agent 对照源码发现和复核候选。程序检查类别、位置和字节引文。证据不足的草稿进入诊断记录，审计可以保留为 `PARTIAL`。
- Eino Deep Fork 在框架层增加了共享资源调度、有界排队、取消和租约管理。审计应用使用 Eino Chain，并在模型调用周围使用共享调度器。 [Eino 分支变更记录](source/engine/eino-runtime-next/FORK_NOTICE.md)

R91 的验证范围
--------------

当前源代码对应 R91 r13，规则版本为 0.5.0-detection-r80。构建标识与二进制摘要记录在 [VERSION.json](VERSION.json)。登记对照在 CLI 与 Web 都得到同样的规则结果，registry-open 有一条 CM-G06，registry-guarded 为零条发现。
四份合成案例的历史本地模型验收保留 2 份 COMPLETE 和 6 份 PARTIAL。通知对照和 r08 的实现见下方复验。真实 VM 行为以对应链路的部署及执行证据为准。

准备环境
--------

适用环境为 Linux amd64，或 Windows x64 上的 Ubuntu-22.04 WSL。Windows 用户先[安装 WSL](https://learn.microsoft.com/en-us/windows/wsl/install)，在项目目录打开 PowerShell，执行 `wsl -d Ubuntu-22.04`，再执行文中的 Bash 命令。

从 GitHub 克隆仓库，或用页面上的「Code」菜单下载源码 ZIP。进入含 `build-from-source.sh` 的项目根目录。复验使用 Go 1.18.10，可从[Go 下载页](https://go.dev/dl/)和[安装说明](https://go.dev/doc/install)获取 Linux amd64 工具链。首次编译需要能够下载公共 Go 模块。

```bash
go version
mkdir -p build
bash ./build-from-source.sh
cp build/audit-linux-rebuilt build/audit-linux
```

下载的是已包含 `build/audit-linux` 的 R91 工程包时，解压后可直接从下一节开始。

先试一下命令行
--------------

```bash
bash ./run-cli.sh
```

脚本会扫描随附的登记示例。正常试跑会生成一份报告，检出一条 `CM-G06` 权限候选，退出码为 `2`。标准输出中的 `report` 和 `reading_view` 分别给出 JSON 原始报告和阅读版的路径。退出码 `3` 表示报告含待复核事项。

在网页上上传、查看和导出报告
----------------------------

```bash
bash ./run-web.sh
```

打开 [本机工作台](http://127.0.0.1:8787)。Windows 用户也可以在项目目录的 PowerShell 运行 `.\start-web.ps1` 启动离线工作台。

1. 在「新建审计」中从下拉框选择「业务版本」，例如 `v1 · 初始版`。默认的「源码来源」为「项目本地目录」，「合约目录」列出本项目 `examples/` 下的目录。选择 `registry-open`，确认列表显示 `main.go`、`go.mod`、`go.sum` 和 `audit-policy.json`，将项目名称填为 `registry-open`。
2. 在「分析方式」选「仅静态规则」，点「开始扫描」。完成后右侧会显示一条 `CM-G06` 候选。
3. 报告顶部的「下载 JSON」可保存原始报告。「查看 Markdown」在按钮下方打开阅读版；重复点击时提示已生成。点击「模拟存证」后再点「核验当前报告」，结果会显示在按钮下方。要修改解释、成立前提或建议，可点击候选下的「修订解释/建议」，在候选内选择项目、填写修订文字及依据，再保存新版本。历史报告可在「审计历史」重新打开。
4. 将合约目录切换为 `registry-guarded`，项目名改为 `registry-guarded`，业务版本选 `v2 · 修订版`。复核文件列表后再扫描，预期为零条规则发现。

在「分析依据与覆盖范围」展开候选，点「修订复核依据」。填写上方新的复核依据与下方的源码位置或修订理由，再保存。软件会显示新的报告修订版并定位到刚保存的内容。

自己的合约可以放在 `examples/` 下的独立目录中，刷新网页后选择该目录。也可以将「源码来源」切换为「从电脑选择」，多选文件或选择合约目录，随后在页面核对即将扫描的文件。

这两份是同一登记业务的合成案例，用于检查权限规则和两种入口的报告流程。零条发现只描述此次扫描结果。

查询离线披露
------------

在工作台找到「披露时间线」，保留预填编号，点「查询时间线」。应依次看到漏洞登记、维护方确认、修复确认和公开披露。该入口读取本地演示记录。

人工复核、项目文件和披露编号
----------------------------

- 在报告的「人工内容复核」保存总评和逐项说明，审计历史立即显示复核状态。复扫时，项目和业务版本相同，且源码、分析配置、规则、风险证据与复核字段一致，才会显示「沿用人工复核」。可展开原意见并打开原报告。本次结果有变化时，历史意见仍可查阅，本次结论待复核。
- 每条候选的人工复核状态显示在风险级别和规则编号旁。人工确认或忽略后可展开本条意见。只复核文字的卡片会同时说明风险待确认。
- 在 Windows WSL 的系统文件窗口，从项目 examples/ 选择源码。报告完整性核验从当前报告的保存目录打开；没有打开报告时，从本项目报告目录打开。需要重算源码时可选择对应目录。页面也提供浏览器文件选择入口。
- 报告的风险卡片提供「披露编号」。该编号由报告与风险证据绑定，用于查询该次披露登记。当前离线工作台可查看预载的四阶段事件。查询新发现的编号时，尚无登记会显示相应状态；也可以点「查看离线演示」。

本地披露和文件核验
------------------

- 扫描后在风险卡片点击「本地登记」。该候选继承报告原有的披露编号，时间线从登记开始。可记录确认、修复情况和公开说明演练。步骤与说明保存到工程目录的本地账本，重启后可按原编号查询。DeepSeek 与规则报告均可登记。预载的「查看离线演示」保留独立演示。
- 打开或扫描一份报告，先点「模拟存证」。在「报告完整性核验」点「使用当前报告 JSON」，再点「核验所选文件」。也可在报告顶部下载 JSON 后选入。报告文件来自报告区，核验源码时选择包含 Go 文件的合约目录。
- 「项目本地目录」可选择 36 个案例，其中有 28 份合成合约和 8 份静态规则回归样例。场景、目录及复验结果见 [样例目录](examples/FIXTURES.md)。

静态风险样例
------------

在「项目本地目录」选择名称以 risk- 开头的目录，分析方式选「仅静态规则」。risk-single-clock 对应单条告警，risk-repeat-number 对应两条同类告警，risk-mixed-overview 对应六条告警和四类规则编号。其余样例与逐份实测结果见 [样例目录](examples/FIXTURES.md)。

新增目录中的 sample.go 是静态检查输入。文件以构建约束排除在 Go 默认构建之外，采用测试包名及独立片段。具体报告来自规则扫描，适合练习区分案例数、告警数和告警类别数。

使用自己的 DeepSeek API Key
---------------------------

在 [DeepSeek 开放平台](https://platform.deepseek.com/api_keys) 申请自己的 API Key。若离线工作台正在运行，先到它的终端按 `Ctrl+C` 停止。然后在项目根目录的 Bash 中运行以下命令。Key 在终端隐藏输入，只传给本次启动的服务。

```bash
read -rsp 'DeepSeek API Key: ' deepseek_key
printf '\n'
AUDIT_DEEPSEEK_KEY="$deepseek_key" bash ./run-web.sh --deepseek
unset deepseek_key
```

打开工作台后，「分析方式」会选中「AI 辅助完整审计 · DeepSeek 官方 API」。可用上面的 `registry-open` 四个文件试用。点「开始扫描」后，所选源码和策略会发往 DeepSeek 官方接口，费用记在该 Key 所属账户。只选有权发送的源码，Key 留在本机终端即可。

只想做离线演示时可以选「仅静态规则」。想恢复离线启动，则停止当前服务后执行 `bash ./run-web.sh`。出现 `DEEPSEEK_KEY_REQUIRED` 时，重新输入 Key 并启动。 [DeepSeek 接口说明](https://api-docs.deepseek.com/)。

在页面上选择本地模型
------------------

1. 启动工作台后，在「分析方式」选择「本地 AI 辅助审计」，点击「选择本地模型文件…」。
2. 在系统文件窗口中选择电脑上已有的 .gguf 文件。分片模型需放在同一目录，选择文件名中的 00001 分片。
3. 等页面显示「模型已就绪」，再选择合约文件并开始扫描。模型从所选位置读取，工程包与浏览器均无需保存模型副本。

Windows 上的 WSL 工程包使用 Windows 文件窗口。Linux 如果没有文件窗口，可将模型放入工程的 models/ 目录，在页面中选择并加载。工程包随附 [llama.cpp Linux x64 CPU 运行器](https://github.com/ggml-org/llama.cpp/releases/tag/b12719)，模型权重由使用者提供。GitHub 源码版可复用 PATH 中的 llama-server，或把官方 Linux x64 版运行器和随附共享库放入 runtime/llama.cpp/。

如果已有受支持的本地 HTTP 推理服务，也可以用原有的 --local-model 启动方式接入。


R91 r08 复验
-----------

- 审计报告先显示分析完成度与风险候选。候选按风险级别排列，源码证据、人工内容复核和技术诊断可分别展开。
- 权限策略使用内部 Go 方法名，也支持可以唯一定位到内部方法的 InvokeContract 路由名。无效或冲突的名字会在报告顶部提示，并将该条规则标记为需要核对。
- notification-before 会显示 1 条条件性 CM-G07，notification-after 在本次规则范围内为 0 条发现。前者记录源码中的调用与写入顺序，VM 的再次进入、状态可见性和链上提交需要独立的运行记录。
- 本地 GGUF 的发现阶段使用源码行号，由程序回查字节和原文。复核阶段按决策类型约束 JSON。模型返回成功和整个审计完成度分别记录。

复跑测试
--------

在 Linux 或 WSL 的项目根目录运行，使用 Go 1.18.10 和项目锁定的依赖。

```bash
(cd source/delivery && go test -count=1 ./...)
(cd source/engine/app-unified && go test -count=1 ./audit ./registry)
```

归档回放按原实验数据运行。缺少路径时，测试会明确标为跳过；设置了路径但数据不符会报告失败。

| 环境变量 | 对应数据 |
| --- | --- |
| `AUDIT_NESTED_SOURCE_FIXTURES` | 历史嵌套模块 SDK 的源码快照 |
| `AUDIT_NESTED_CONTEXT_ROOT` | 历史上下文预算实验记录 |
| `AUDIT_DELIVERY_R02_FIXTURE` | 早期交付版本的冻结请求与响应 |

常见问题
--------

- `go: command not found`。先在 Linux 或 WSL 中安装 Go，再确认 `go version` 可运行。
- `build/audit-linux` 找不到。从源码下载的用户需要完成构建及复制命令，工程包用户需要完整解压。
- 8787 端口在使用中。停掉之前启动的工作台，或运行 `bash ./run-web.sh --listen 127.0.0.1:8788`，然后打开对应地址。DeepSeek 模式同样可在其启动命令末尾添加该参数。
- 审计报告显示 `PARTIAL`。打开报告里的诊断，查看未通过的源码引用、类别证据或模型阶段。

目录
----

- `source/delivery/` 为 CLI 与 Web 入口。
- `source/engine/` 包含审计规则、证据校验和 Eino 运行时分支。
- `examples/` 放置 28 份 `SYNTHETIC_ENGINEERING_FIXTURE`。
- `demo-project/` 提供命令行默认示例，运行记录位于 `demo-project/outputs/`。

工程内保留 Eino 分支、Go x/mod 和长安链 SDK 源码参考的原有许可与归属说明。
