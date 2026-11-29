长安链 Go 合约审计工作台
==========================

这个项目做什么
--------------

R91 是一个面向长安链 Docker-Go 合约的源码审计原型。它面向开发、课程演示和人工复核，帮助读者从报告回到源码，核对一次状态写入、一次外部调用或一条业务鉴权要求的证据。CLI 和 Web 共用审计内核，支持导出 JSON 原件和 Markdown 阅读版。

工作台还提供本地披露演练。报告提交者登记风险，维护方关联复扫报告，披露管理员记录公开说明。原报告和修复后报告可从同一条时间线打开。

页面顶部的「存证与披露」可切换「离线演练」和「在线链上」。离线使用本地账本，在线通过长安链 SDK 查询链上时间线和核验报告摘要。「分析方式」仍可独立选择静态规则、本地模型或已配置的 DeepSeek。

要在自己的电脑上演示链上时间线，从 [GitHub Releases](https://github.com/Kieransoren/chainmaker-go-contract-audit/releases/tag/r91-r28-local-chain) 下载工程包 ZIP，解压后按下文启动四节点测试链。工程包已包含编译产物，无需安装 Go。详见 [本地部署步骤](#在自己电脑上部署四节点测试链)。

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
<summary>查看预载披露示例</summary>

![离线披露时间线中的登记、确认、修复和公开四阶段](docs/screenshots/disclosure-timeline.png)

预载示例用模拟交易展示四个披露阶段及其报告、规则摘要。

</details>

<details>
<summary>查看本地演练中的复扫报告入口</summary>

![已完成的本地披露时间线包含打开关联报告和打开修复后报告两个入口](docs/screenshots/local-disclosure-repair.png)

这条记录来自 `registry-open` 与 `registry-guarded` 合成示例的本地演练。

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

当前交付版为 R91 r28-local-chain，规则版本为 0.5.0-detection-r80。构建标识与二进制摘要记录在 [VERSION.json](VERSION.json)。登记对照在 CLI 与 Web 都得到同样的规则结果，registry-open 有一条 CM-G06，registry-guarded 为零条发现。
四份合成案例的历史本地模型验收共有 2 份 COMPLETE 和 6 份 PARTIAL。可查阅 [预载报告索引](docs/baseline-acceptance.md#预载报告索引) 和 [基线验收记录](docs/baseline-acceptance.md#基线验收记录)。工程包在 `reports/` 中随附 8 份原始报告，在 `demo-project/outputs/runs/` 中预载了工作台可打开的副本。

这些历史报告使用规则版本 `0.5.0-detection-r79`。当时 `notification-before` 在规则模式下为零条发现。当前 `0.5.0-detection-r80` 在 CLI 和工作台均报告一条有运行时前提的 `CM-G07`，详见下方的 r08 复验。对照历史报告与当前规则的操作见[核验报告文件](#核验报告文件)。

准备环境
--------

适用环境为 Linux amd64，或 Windows x64 上的 Ubuntu-22.04 WSL。Windows 用户先[安装 WSL](https://learn.microsoft.com/en-us/windows/wsl/install)，在项目目录打开 PowerShell，执行 `wsl -d Ubuntu-22.04`，再执行文中的 Bash 命令。

只演示链上时间线可直接进入下一节。从 GitHub 克隆仓库，或用页面上的「Code」菜单下载源码 ZIP。手动编译离线工作台时，进入含 `build-from-source.sh` 的项目根目录。复验使用 Go 1.18.10，可从[Go 下载页](https://go.dev/dl/)和[安装说明](https://go.dev/doc/install)获取 Linux amd64 工具链。首次编译需要能够下载公共 Go 模块。若在 WSL 中通过官方压缩包安装到 `/usr/local/go`，非登录 shell 中可能需要先执行 `export PATH="/usr/local/go/bin:$PATH"`。

```bash
go version
mkdir -p build
bash ./build-from-source.sh
cp build/audit-linux-rebuilt build/audit-linux
```

下载的是已包含 `build/audit-linux` 的 R91 工程包时，解压后可直接从下面的四节点测试链部署开始。

在自己电脑上部署四节点测试链
----------------------------

工程包和 GitHub 源码均可在自己的电脑上部署全新的长安链测试网络。首次启动会在本机生成四个组织的证书和三个演示账户，启动四个 TBFT 节点及对应的 Docker-Go VM，部署披露合约并发送一组四阶段演示交易。启动成功后，终端会打印直接打开链上时间线的地址。

1. **工程包用户**解压后进入含 `start-local-chain.sh` 的目录。Windows x64 需启动 Docker Desktop，并在「Resources → WSL Integration」为 `Ubuntu-22.04` 开启集成。Linux amd64 使用本机 Docker Engine 和 Compose 插件。Linux 或 WSL 终端内应能执行 `docker compose version`、`docker info` 和 `python3 --version`（Python 3.9 或更高）。首次需下载长安链镜像。 [Windows Docker 设置](https://docs.docker.com/desktop/features/wsl/) · [Linux Compose 安装](https://docs.docker.com/compose/install/linux/)
2. **GitHub 源码用户**可用同一入口。首次会自动编译工作台、SDK、证书生成工具和披露合约。请在 Linux 或 WSL 中准备 Go 1.18.10、GCC、`7z` 和公共 Go 模块访问权限。更新源码发布版本后，启动入口会重新构建本地部署工具。Ubuntu 可用 `sudo apt install build-essential p7zip-full` 安装构建依赖。工程包已经包含编译产物。
3. 在工程根目录执行对应的启动命令。

Windows PowerShell

```powershell
.\start-local-chain.ps1
```

Linux 或 WSL

```bash
bash ./start-local-chain.sh
```

4. 打开终端打印的链接，默认工作台地址为 `http://127.0.0.1:8793`，链接会带上报告 ID 和披露编号。页面顶部选择「在线链上」，在时间线查看登记、维护方确认、修复确认、公开披露的交易号、区块高度和区块时间。可打开原报告或修复报告，点击「真实链核验」比对摘要。
5. 在同一页面选择「离线演练」即可切换本地账本，点击「查看离线演示」或用报告提交者身份登记扫描结果。两种模式都可独立选择静态规则、本地模型或 DeepSeek 作为分析方式。

本地链同时登记当前工作台规则和历史规则 `0.4.2`。新扫描报告可选「真实链存证」写入当前链，再用「真实链核验」回查。预载时间线关联的两份历史报告仍使用 `0.4.2`，核验当前程序的规则时会提示规则版本不匹配。

各安装实例使用独立的 Docker 网络、数据卷和本地证书。启动脚本为 RPC 自动分配本机回环端口，网页也只监听回环地址。教学合约通过固定版本的官方 Docker-Go VM 执行，VM 使用独立 IPC 命名空间及启动合约子进程所需的容器权限。链上存证只记录报告摘要等元数据。各机器的交易号、区块哈希和时间由各自的链产生。 [镜像版本来源](https://docs.chainmaker.org.cn/instructions/%E7%89%88%E6%9C%AC%E8%BF%AD%E4%BB%A3%E8%AF%B4%E6%98%8E.html) · [全新部署验收记录](evidence/workbench-r27-local-chain.json)

如果 `8793` 已被占用，可用 `bash ./start-local-chain.sh --port 8794` 或 `.\start-local-chain.ps1 --port 8794`。`start-local-chain.ps1` 默认使用 `Ubuntu-22.04`。使用其他发行版时，先用 `wsl --list --quiet` 确认名称，再设置 `$env:R91_WSL_DISTRO = "Ubuntu"`，将 `Ubuntu` 换成实际名称。若 PowerShell 限制本地脚本执行，可运行 `wsl -d Ubuntu-22.04 --exec bash ./start-local-chain.sh`。

用完先在启动终端按 `Ctrl+C` 停止工作台，再用 `bash ./start-local-chain.sh stop`（PowerShell 为 `.\start-local-chain.ps1 stop`）停止测试链。重新运行启动命令会保留原证书和交易。将 `stop` 换成 `status` 或 `logs` 可查看节点状态和日志。运行 `bash ./start-local-chain.sh --instance demo2 --port 8794` 可在另一套证书、网络和数据卷上部署第二条链。同一工程目录的工作台共享本地报告库和离线账本。如果也要隔离报告和离线数据，请解压到不同目录。

只部署测试链和演示数据时，使用 `up`。它会打印部署记录的路径。此后可运行默认启动命令打开工作台，或使用部署记录同目录下的 `sdk-reporter.yml` 按下一节手动连接。

```bash
bash ./start-local-chain.sh up --state-home "$HOME/r91-chain-state"
bash ./start-local-chain.sh status --state-home "$HOME/r91-chain-state"
bash ./start-local-chain.sh stop --state-home "$HOME/r91-chain-state"
```

`--state-home` 指定证书和部署记录的本机上级目录，默认是 `~/.local/share/chainmaker-audit`。使用自定义目录或 `--instance` 后，管理该实例时传入相同参数。链数据卷由 Docker 管理。

首次部署中断后，可以用同一启动命令继续。脚本保留初始化记录和每笔交易的编号，先查询链上回执。已经落块的交易直接复用回执。节点明确返回该交易尚未落块时，脚本才用原编号和原载荷继续提交。若有已落块的执行错误、原证书缺失或环境故障，终端会显示原因。已有证书和数据卷可继续保留，也可用 `--instance` 另建一套演示。 [恢复流程验收](evidence/workbench-r28-recovery.json)


连接已有测试链
--------------

有单独测试链时，可使用部署环境提供的 SDK 配置，连接已部署的 `audit_byns_disclose_r01`。直接部署本地四节点链时，启动脚本会生成并使用自己的 SDK 配置。

```bash
bash ./run-web.sh --disclosure-chain --chain-config /absolute/path/to/sdk.yml --listen 127.0.0.1:8792
```

如果合约名不同，可指定 `--chain-contract`。链 ID 默认从 SDK 配置读取。页面用当前链已经登记的披露编号查询。

先试一下命令行
--------------

```bash
bash ./run-cli.sh
bash ./run-cli.sh --path examples/registry-guarded --project registry-guarded --version v2
```

第一条扫描默认登记示例，生成一份含一条 `CM-G06` 权限候选的报告，退出码为 `2`。第二条扫描加入鉴权的对照目录，会生成零发现的报告。规则覆盖仍需人工核对，报告保留 `REVIEW_REQUIRED`，这次退出码为 `3`。两个命令都可从标准输出的 `report` 和 `reading_view` 取得 JSON 原件和阅读版路径。CLI 报告失败用退出码 `4`，核验失败用 `5`。

直接运行二进制的子命令前，先从工程根目录指定随包项目。这样能读到上面扫描生成的报告。

```bash
export AUDIT_PROJECT_ROOT="$PWD/demo-project"
./build/audit-linux
./build/audit-linux list
```

不带子命令时会显示用法。`version` 查看版本摘要，`rules` 查看规则，`report` 按 ID 读取报告，`review` 和 `content-review` 用于记录复核，`anchor --mock` 和 `verify --mock` 用于本地模拟存证及核验。`./build/audit-linux report -h` 可查看参数。此版本的子命令帮助会在打印后返回 `4`。

在网页上上传、查看和导出报告
----------------------------

```bash
bash ./run-web.sh
```

打开 [本机工作台](http://127.0.0.1:8787)。Windows 用户也可以在工程根目录的 PowerShell 运行 `.\start-web.ps1`。此入口固定使用 `Ubuntu-22.04`，支持透传参数，例如 `.\start-web.ps1 --listen 127.0.0.1:8788`。脚本只接受显式回环地址。端口已被占用时，按提示换用空闲端口即可。

使用其他 WSL 发行版时，从工程根目录运行 `wsl -d Ubuntu --exec bash ./run-web.sh`，将 `Ubuntu` 换成实际名称。`R91_WSL_DISTRO` 适用于四节点链的 PowerShell 入口。

1. 在「新建审计」中从下拉框选择「业务版本」。新项目可选 `v1 · 初始版`、`v2 · 修订版`、`v3 · 后续迭代`。从报告库带入的旧版本归在「历史版本」组。预载报告的修复前后分别显示为「修复前（历史）」和「修复后（历史）」，选中时仍使用报告原来的版本 ID。默认的「源码来源」为「项目本地目录」，「合约目录」列出本项目 `examples/` 下的目录。选择 `registry-open`，确认列表显示 `main.go`、`go.mod`、`go.sum` 和 `audit-policy.json`，将项目名称填为 `registry-open`。
2. 在「分析方式」选「仅静态规则」，点「开始扫描」。完成后右侧会显示一条 `CM-G06` 候选。
3. 报告顶部的「下载 JSON」可保存原始报告。「查看 Markdown」在按钮下方打开阅读版。折叠后再次点击会重新展开同一份阅读版，显示「Markdown 已生成，已打开已有阅读版。」页面只保留一份预览。点击「模拟存证」后再点「核验当前报告」，结果会显示在按钮下方。要修改解释、成立前提或建议，可点击候选下的「修订解释/建议」，在候选内选择项目、填写修订文字及依据，再保存新版本。历史报告可在「审计历史」重新打开。
4. 若只做独立的规则对照，将合约目录和项目名改为 `registry-guarded`，业务版本选 `v2 · 修订版` 后扫描，预期为零条规则发现。为披露登记关联报告时，请从修复确认阶段发起复扫。

在「分析依据与覆盖范围」展开候选，点「修订复核依据」。填写上方新的复核依据与下方的源码位置或修订理由，再保存。软件会显示新的报告修订版并定位到刚保存的内容。

自己的合约可以放在 `examples/` 下的独立目录中，刷新网页后选择该目录。也可以将「源码来源」切换为「从电脑选择」，多选文件或选择合约目录，随后在页面核对即将扫描的文件。只试单个 Go 文件时，选「粘贴源码」，在文本框填入合约源码后扫描。涉及多文件、依赖或独立策略的项目请用目录方式导入。

想体验模型阶段和诊断界面，可以将「分析方式」设为「离线流程演示（mock，非真实 AI）」。该模式使用模拟响应，无需 API Key 或模型权重。

长任务可以在「中断恢复（选填）」选「建立恢复记录」，保持恢复编号为空，点「开始扫描」后复制自动生成的 32 位编号。若需要续跑，选择「继续已有记录」，填写编号，并使用原任务的源码、策略和分析配置。输入不一致或旧请求结果不明时，点「开始扫描」后会在按钮下方显示停止原因与恢复编号。先核对原任务再决定是否继续。

这两份是同一登记业务的合成案例，用于检查权限规则和两种入口的报告流程。零条发现只描述此次扫描结果。

用三个身份走完本地披露
----------------------

在页面顶部选择「离线演练」，用「仅静态规则」扫描 `registry-open`。看到 `CM-G06` 候选后，可以用同一浏览器依次切换以下三个演练身份。

| 身份 | 工作列表 | 办理事项 |
| --- | --- | --- |
| 报告提交者 | 当前报告登记、全部本地登记 | 从风险卡片登记，跟踪后续处理 |
| 维护方 | 待确认、待修复确认 | 核对风险，关联并查看修复后报告 |
| 披露管理员 | 待公开、已公开 | 填写并保存公开说明 |

1. **登记风险。** 在「披露时间线」选择「报告提交者」，点击「进入演练」。用「定位报告中的风险」回到候选卡片，点击「本地登记」。记下披露事件编号，供后续回查。

   提交者的工作列表默认显示当前报告及其修订版中已登记的风险。通过「登记范围」可查看这台电脑上的全部本地登记。人工复核或修订说明后，同一份报告里源码和候选证据一致的风险沿用已有披露编号。旧版留下的重复编号会归到同一条工作记录，优先显示进度最靠后的时间线，可展开「查看旧登记编号」查询旧记录。
2. **维护方确认。** 在时间线点「切换为维护方」，或在身份下拉框中选「维护方」后点击「切换身份」。从「待确认」打开该记录，填写核对依据，点击「维护方确认」。记录随后进入「待修复确认」。
3. **关联复扫报告。** 在「修复确认」点「用合成修复示例生成报告」。工作台会将 `registry-guarded` 关联到修复前报告，并执行静态复扫。结果生成后会返回时间线并自动选中。通过报告修订版 ID 手动发起的复扫也可在同一条披露记录中选择。点「查看所选复扫报告」预览，核对后填写说明并点击「修复确认」。有自己的修复源码时，点「扫描修复后源码」，保留自动填写的修复前报告 ID，选择源码后点「开始扫描」。
4. **公开说明。** 切换为披露管理员，从「待公开」打开记录，填写说明并点击「记录公开说明」。保存后可在「已公开」查看。

「修复后的复扫报告」只列出关联了这份原报告、且源码快照已变化的扫描结果。选择结果后，若仍有同类候选，页面会提示维护方对照原风险。合成示例入口仅在原报告的源码快照和风险与随包示例匹配时出现。另一组可复扫的示例是 `risk-mixed-clock-number` 和 `repair-mixed-clock-number`，用于演示显式传入业务时间和处理数值解析错误。保存修复确认后，时间线提供「打开关联报告」和「打开修复后报告」。重启时从同一工程目录启动工作台，用先前记录的披露编号查询即可回查。

风险卡片上保存的「确认候选」或「忽略并说明理由」会生成报告修订版。若该候选已登记，时间线的「关联风险的人工复核」会读取同一报告修订链上的最新风险处置意见，点「打开复核报告」可查看意见来源。推进披露阶段仍由对应角色在时间线上操作。

「查看离线演示」可直接查看一条已完成的四阶段记录。上面的交互流程使用本地账本，静态规则和 DeepSeek 生成的报告均可作为登记来源。真实链操作依据部署时配置的账户权限。

r23 交付包的 `evidence/workbench-r23.json` 记录了三个身份的本地披露流程验收，涵盖修订链复用披露编号、修复报告生成和预览、关联存证及重启后回查。时间线中的报告 ID 和 SHA-256 已与保存的报告核对。

人工复核、项目文件和披露编号
----------------------------

- 在报告的「人工内容复核」保存总评和逐项说明，审计历史立即显示复核状态。复扫时，项目和业务版本相同，且源码、分析配置、规则、风险证据与复核字段一致，才会显示「沿用人工复核」。可展开原意见并打开原报告。本次结果有变化时，历史意见仍可查阅，本次结论待复核。
- 每条候选的人工复核状态显示在风险级别和规则编号旁。人工确认或忽略后可展开本条意见。只复核文字的卡片会同时说明风险待确认。
- 展开「人工内容复核」中的「复核当前报告内容」。每条候选在同一处列出原始事实、成立前提、原因和建议，填写一份结论和依据即可。已有不同的逐项意见可展开查看、沿用或统一更新。
- 在 Windows WSL 的系统文件窗口，从项目 examples/ 选择源码。报告完整性核验从当前报告的保存目录打开；没有打开报告时，从本项目报告目录打开。需要重算源码时可选择对应目录。页面也提供浏览器文件选择入口。
- 报告的风险卡片提供「披露编号」。该编号由报告与风险证据绑定，用于查询该次披露登记。当前离线工作台可查看预载的四阶段事件。查询新发现的编号时，尚无登记会显示相应状态，也可以点「查看离线演示」。
- 在线工作台的报告完成「源码限定接受」（`LIMITED_ACCEPT`）后，在「人工内容复核」中会出现「准备披露登记」。先在风险卡片点「披露编号」填入该条证据摘要，再点「准备披露登记」取得披露编号和待签名载荷。「查看披露时间线」查询当前链的登记状态。新登记需要报告提交者账户签名并提交，落块后才能查到该事件。

核验报告文件
------------
- 打开或扫描一份报告后，在「报告完整性核验」点「使用当前报告 JSON」即可核验原始报告。本地模拟账本缺少存证时，结果旁会提示存证。人工修订版可点「存证关联版本并核验」，先补齐缺少存证的关联旧报告。如需核验下载的 JSON，可选入文件再点「核验所选文件」。如需核验源码，请选择包含 Go 文件的合约目录。核验随包预载的 8 份 `r79` 历史报告时，请选择「本地模拟账本」并勾选「核对当前程序的规则与引擎」。账本里还没有这份报告时，先点结果旁的「模拟存证并核验」。完成后报告完整性应匹配，规则与引擎会因当前程序使用 `r80` 而显示「不匹配」。只看到「未核验」时，请先查看本地账本是否已有存证。
- 完整性核验按文件的原始字节比对。核验工作台存证时，优先选「使用当前报告 JSON」，也可以选择从同一份工作台报告下载的 JSON。工程包里的 4 份历史 Web 报告在 `reports/` 保留归档原件，部分 JSON 排版与工作台预载副本有区别。报告 ID 相同的两个文件也可能有不同摘要。
- 系统文件窗口等待期间可点击「取消文件选择」。也可展开「使用浏览器选择」上传文件。正在核验的文件和已显示的结果会在取消时保留，选入新文件后可重新核验。

静态风险样例
------------

「项目本地目录」可选择 37 份独立的长安链 Go 合约工程，包括 28 份业务样例、8 份静态规则回归合约和 1 份配对修复合约。每个目录都有 `main.go`、`go.mod`、`go.sum` 和 `audit-policy.json`。

在「项目本地目录」选择名称以 risk- 开头的目录，分析方式选「仅静态规则」。risk-single-clock 对应单条告警，risk-repeat-number 对应两条同类告警，risk-mixed-overview 对应六条告警和四类规则编号。其余样例与逐份实测结果见 [样例目录](examples/FIXTURES.md)。

9 份回归合约于 R91 r24-fixtures 中改为独立工程。它们共享采集登记业务，提供 `Record` 和 `Read` 两个入口。管理员可用 `id`、`observed_at`（Unix 秒）和 `quantity` 写入记录。静态候选来自 `main.go` 末尾的检查片段，合约业务入口不会调用这些片段。这批合约均使用长安链 Go SDK v2.3.6 离线编译，静态扫描回执见 [回归样例清单](examples/risk-fixture-manifest.json)。使用新版样例演示自动复扫时，请先扫描新版 `risk-mixed-clock-number` 并做本地登记，演示入口按源码快照匹配。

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
(cd source/engine/app-unified && go test -count=1 ./audit ./registry ./chainbridge)
(cd bridge-source/chain-sdk && go test -count=1 ./...)
python3 -B -m unittest discover -s chain/local -p 'test_*.py'
```

前两条命令覆盖交付入口、审计内核、披露注册和链桥。第三条覆盖长安链 SDK 工具，最后一条覆盖交易准备、回执读取和中断恢复。运行这些测试无需启动工作台或测试链。

归档回放按原实验数据运行。缺少路径时，测试会明确标为跳过；设置了路径但数据不符会报告失败。

| 环境变量 | 对应数据 |
| --- | --- |
| `AUDIT_NESTED_SOURCE_FIXTURES` | 历史嵌套模块 SDK 的源码快照 |
| `AUDIT_NESTED_CONTEXT_ROOT` | 历史上下文预算实验记录 |
| `AUDIT_DELIVERY_R02_FIXTURE` | 早期交付版本的冻结请求与响应 |

常见问题
--------

- `go: command not found`。先在 Linux 或 WSL 中安装 Go 1.18.10；若已解压至 `/usr/local/go`，可先执行 `export PATH="/usr/local/go/bin:$PATH"`（或写入 `~/.profile` / `~/.bashrc`），再确认 `go version` 可运行。
- `build/audit-linux` 找不到。从源码下载的用户需要完成构建及复制命令，工程包用户需要完整解压。
- 8787 端口在使用中。停掉之前启动的工作台，或运行 `bash ./run-web.sh --listen 127.0.0.1:8788`（Windows PowerShell 可运行 `.\start-web.ps1 --listen 127.0.0.1:8788`），然后打开对应地址；脚本不会自动结束占用端口的进程。DeepSeek 模式同样可在 Bash 启动命令末尾添加 `--listen` 参数。
- 工作台重启后，旧页面会提示会话失效。点击「刷新工作台」后，可以重新查询当前已输入的披露编号并继续操作。
- 审计报告显示 `PARTIAL`。打开报告里的诊断，查看未通过的源码引用、类别证据或模型阶段。

目录
----

- `source/delivery/` 为 CLI 与 Web 入口。
- `source/engine/` 包含审计规则、证据校验和 Eino 运行时分支。
- `examples/` 放置 37 份 `SYNTHETIC_ENGINEERING_FIXTURE` 目录（28 份业务合约、8 份静态规则回归合约和 1 份配对修复合约 `repair-mixed-clock-number`）。
- `demo-project/` 提供命令行默认示例，运行记录位于 `demo-project/outputs/`。

工程内保留 Eino 分支、Go x/mod 和长安链 SDK 源码参考的原有许可与归属说明。
