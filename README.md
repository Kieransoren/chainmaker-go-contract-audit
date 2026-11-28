长安链 Go 合约审计工作台
==========================

R91 可以扫描 Go 合约、查看并导出审计报告，也提供离线披露演示。第一次使用可先跑下面的合成案例。规则模式无需模型、密钥或测试链。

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
