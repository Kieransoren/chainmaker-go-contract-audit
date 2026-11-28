长安链 Go 合约审计工作台
==========================

这个项目做什么
--------------

R91 是一个面向长安链 Docker-Go 合约的源码审计原型。它面向开发、课程演示和人工复核，帮助读者从报告回到源码，核对一次状态写入、一次外部调用或一条业务鉴权要求的证据。CLI 和 Web 共用审计内核，支持导出 JSON 原件和 Markdown 阅读版。

以登记合约为例，开发者可用 `audit-policy.json` 声明写入前需要管理员检查。规则扫描会把可能缺少鉴权的写入定位到源码行，并将结果保留为待复核候选。这样审阅者能同时看到业务规则、命中的语句和当前复核状态。

工作台截图
----------

![R91 工作台运行登记合成示例并生成规则审计报告](docs/screenshots/workbench.png)

左侧选择合约和业务策略，右侧查看候选、源码位置与报告导出。截图使用 `registry-open` 合成示例，分析方式为「仅静态规则」。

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

- 登记对照在 CLI 与 Web 均得到同样的规则结果。`registry-open` 有一条 `CM-G06`，`registry-guarded` 为零条发现。
- 四份合成案例的本机模型验收共八次任务，保留两份 `COMPLETE` 和六份 `PARTIAL`。历史报告回读覆盖 104 份归档。
- 这些结果覆盖合成用例和归档回归。通知顺序案例及真实 VM 重入行为仍待验证。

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

1. 在「新建审计」中填写项目名称 `registry-open`。点「选择 Go 源码（可多选）」，从 `examples/registry-open/` 一次选中 `main.go`、`go.mod`、`go.sum` 和 `audit-policy.json`。
2. 在「分析方式」选「仅静态规则」，点「开始扫描」。完成后右侧会显示一条 `CM-G06` 候选。策略文件随示例提供，上传时请一并选择。
3. 用「下载 JSON」保存原始报告，用「查看 Markdown」打开阅读版。之前的报告可以在「审计历史」中重新打开。
4. 换用 `examples/registry-guarded/` 下的同名四个文件，项目名称改为 `registry-guarded`，用相同方式扫描。这次预期为零条规则发现。

这两份是同一登记业务的合成案例，用于检查权限规则和两种入口的报告流程。零条发现只描述此次扫描结果。

查询离线披露
------------

在工作台找到「披露时间线」，保留预填编号，点「查询时间线」。应依次看到漏洞登记、维护方确认、修复确认和公开披露。该入口读取本地演示记录。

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

本地模型也可以接入。已运行兼容服务并加载 `qwen2.5-coder:7b` 时，服务需在工作台所在 Linux 或 WSL 的 `127.0.0.1:11434` 提供 `/v1/chat/completions`。以 `bash ./run-web.sh --local-model qwen2.5-coder:7b` 启动后，选择「本地 AI 辅助审计」。长源码分片还依赖兼容服务提供 `/apply-template` 和 `/tokenize`。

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
- `examples/` 放置四份 `SYNTHETIC_ENGINEERING_FIXTURE`。
- `demo-project/` 提供命令行默认示例，运行记录位于 `demo-project/outputs/`。

工程内保留 Eino 分支、Go x/mod 和长安链 SDK 源码参考的原有许可与归属说明。
