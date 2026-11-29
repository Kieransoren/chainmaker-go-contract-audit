# 合约审计报告

阅读版：delivery-reading-view/4；导出程序：delivery-shell-r04-chain-bound-r02

原始 JSON 摘要：7737fc5859f603968054acd1376b75a7e6bc2e6da58944f4f08aa5edfb8e53b6

报告修订：1

父报告 ID：a9bf0349834ee568172f44335892e166

审计管线：0.5.0

交付标识：unified-audit-v2.4.4-delivery-r09-delegation-r04-store-r02

引擎源码摘要：c18236f491de77b20a457fb2279730997cd61418d4508ce29442db076a4fef18

逐字段内容复核：尚未登记。当前模型文字仅作待复核草稿，机器门禁通过不代表内容正确。

诊断历史隔离：0 项。风险候选数量、源码事实和门禁状态保留；原始 JSON 可单独下载。

项目：de5d2fcec0f5（r04-repaired）

报告 ID：0d7e919aac76383bb9916ce3f8eccd1c

分析：PATTERN_SCAN_COMPLETE；AI：OFF；预警：REVIEW_REQUIRED。

源码摘要：403ab708766c8447fa4881222b595cadbca6b92b387b84775fa6acb184a25f8c

规则摘要：7c0162c97735c572dbb2c730ef3147beda6163dd49e2ebc029f0d9789dc21df1

模式：rule。

规则/模型发现均为候选；完整性存证不证明审计结论正确。未发现项只适用于本次有限模式。

## 覆盖与诊断

- CM-G01：EXECUTED；AST patterns only; no general control/data-flow proof
- CM-G02：EXECUTED；AST patterns only; no general control/data-flow proof
- CM-G03：EXECUTED；AST patterns only; no general control/data-flow proof
- CM-G04：EXECUTED；AST patterns only; no general control/data-flow proof
- CM-G05：EXECUTED；AST patterns only; no general control/data-flow proof
- CM-G06：NEEDS_POLICY；provide protected_methods in audit-policy.json; public writes are not automatically vulnerabilities
