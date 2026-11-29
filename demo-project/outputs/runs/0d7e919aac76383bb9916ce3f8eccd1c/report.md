# 合约审计报告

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
