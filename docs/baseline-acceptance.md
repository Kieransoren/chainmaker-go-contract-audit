R91 历史模型报告与验收记录
==========================

这份记录对应最初的 R91 工程原型验收。四份合约均标注为 `SYNTHETIC_ENGINEERING_FIXTURE`。本页的扫描结论和构建摘要属于早期基线，当前工程包的版本和摘要见 [VERSION.json](../VERSION.json)。

预载报告索引
------------

| 合成案例 | 入口 | 审计状态 | 报告 ID |
| --- | --- | --- | --- |
| `notification-before` | CLI | `PARTIAL` | `c9cb3ededd3d55894b8386946b80deca` |
| `notification-before` | WEB | `PARTIAL` | `885f9f34c68888fdbedc68946a22a30a` |
| `notification-after` | CLI | `PARTIAL` | `4d594e4bcd0367f241582a6782e07903` |
| `notification-after` | WEB | `PARTIAL` | `2e32b7a37647cd12b73458736a5729f4` |
| `registry-open` | CLI | `COMPLETE` | `481acd5c8ccbe0739b01b2cc0ff9e447` |
| `registry-open` | WEB | `COMPLETE` | `f6e702c528d9c48efce2e89c3f53cb42` |
| `registry-guarded` | CLI | `PARTIAL` | `a8ebf86477c1d69831465fe2a797f4a7` |
| `registry-guarded` | WEB | `PARTIAL` | `b32893fc4bdf6d2a92885849fbf40005` |

在已解压的工程包中，`reports/index.json` 记录每份报告的相对路径。也可以启动工作台，在「审计历史」中按案例或报告 ID 打开。GitHub 源码页可直接阅读上表。历史 Web 报告的归档原件与工作台预载副本保留各自的原始字节。核验从工作台完成的存证时，请使用当前报告或它的下载件。

基线验收记录
------------

- 使用 Go 1.18.10 独立重建，得到与早期基线相同的程序字节。基线程序 SHA-256 为 `80ca7528bacfdfb61323a59bf82cd3e8a1b70abced077b14dbb081c6596b1956`。
- 四份合成合约均使用 SDK v2.3.6 编译通过。本组验收只做了编译和源码审计。
- 早期规则 `0.5.0-detection-r79` 下，`registry-open` 有一条 `CM-G06`，其他三案为零条规则发现。CLI 和 Web 结果一致。r28 工程包的 `r80` 会对 `notification-before` 报告一条带运行时前提的 `CM-G07`。
- 使用 `qwen2.5-coder:7b` 完成 8 个历史任务，有效请求共 10 次。审计完成度见上表。包含保留试次的调用数为 14，归档回放使用既有响应。
- ERC721 与公告栏的归档回放分别读回 4/4 项。104 份历史报告均可回读。

工程包中的 `evidence/acceptance.json` 保存原始计数、报告摘要和验收结果。当前四节点链启动、交易恢复与线上回查的验收见 [r28 本地链恢复记录](../evidence/workbench-r28-recovery.json)。
