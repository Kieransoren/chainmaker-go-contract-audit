# 合约审计报告

项目：origin237-pinned-source（source-origin-http）

报告 ID：968cd775d0684cc3955f803970114c38

分析：PATTERN_SCAN_COMPLETE；AI：OFF；预警：REVIEW_REQUIRED。

源码摘要：d5e5aa746f241b948f33440e6d9b08aa36802892f1dbb05f99329498a29360d1

规则摘要：7463978178ef3b4c0df46d15803b68040efc5ebe2bc43fc23c541c339e4cb6b9

模式：audit。

统一审计：unified-audit-v2.3.7；流程：RULES_ONLY；内容：UNREVIEWED；修复：NOT_TESTED。

AI 候选复核是模型建议，人工确认和补丁执行验证分别记录。原始候选及拟撤销理由保留在 JSON 的 quality.candidates 中。


## 业务约束与审计范围

- BIZ-R01 / claimNote：SOURCE_ONLY；源码形状：DECLARED_GUARD_MISSING；限定：Explicit duplicate rejection before state API invocation; direct SDK or one transparent GetState wrapper. No source execution, chain commit/rollback, caller trust or complete business safety proof. Checked marker-only writes are included. Direct immutable string-parameter markers require a source nonempty guard or a finite admitted empty-value countermodel. Fresh modeled reads and nil SDK errors do not prove external reachability, repeated exploitability, persistence/rollback or complete replay security.
  程序源码事实 EMPTY_MARKER_INPUT_PATH：源码条件求值找到字符串输入为空、相关状态读取为空且SDK错误为nil时，写入空标记并到达成功返回的有界路径；未建立声明的非空标记。不证明外部路由可达、所有输入重复成功或链上提交。；对应修复方向：WRITE_NONEMPTY_MARKER；未证明完整建议或补丁。
- 范围 six_source_risk_categories：HEURISTIC_REVIEW；只覆盖已声明的六类源码风险；完成不等于合约整体安全
- 范围 arithmetic_and_statement_claims：BOUNDED_SOURCE_SUBSET；仅核算受支持语法的整数和语句顺序，不能证明任意自然语言或所有执行路径
- 范围 business_replay：BOUNDED_SOURCE_CHECK；显式防重放规则已检查；仅可展开单层透明 GetState 包装，其他辅助调用和复杂控制流保持未知，未验证链上提交或回滚
- 范围 transfer_arithmetic：NOT_ESTABLISHED；未建立受支持的转账形状，不表示不存在转账或资金风险
- 范围 financial_conservation：NOT_AUTOMATICALLY_VERIFIED；需要额外业务规则、专项工具和独立执行/人工验证；基础风险未发现不能代替此项验收
- 范围 state_machine_transitions：NOT_AUTOMATICALLY_VERIFIED；需要额外业务规则、专项工具和独立执行/人工验证；基础风险未发现不能代替此项验收
- 范围 cross_contract_atomicity：NOT_AUTOMATICALLY_VERIFIED；需要额外业务规则、专项工具和独立执行/人工验证；基础风险未发现不能代替此项验收
- 范围 upgrade_and_migration：NOT_AUTOMATICALLY_VERIFIED；需要额外业务规则、专项工具和独立执行/人工验证；基础风险未发现不能代替此项验收
- 范围 privacy_and_cryptography：NOT_AUTOMATICALLY_VERIFIED；需要额外业务规则、专项工具和独立执行/人工验证；基础风险未发现不能代替此项验收
- 范围 availability_and_resource_exhaustion：NOT_AUTOMATICALLY_VERIFIED；需要额外业务规则、专项工具和独立执行/人工验证；基础风险未发现不能代替此项验收
- 范围 source_stated_return_contract：NOT_ESTABLISHED；未建立受支持的源码自述返回约束；不表示符合外部业务需求，未确认外部策略。

规则/模型发现均为候选；完整性存证不证明审计结论正确。未发现项只适用于本次有限模式。

## 覆盖与诊断

- CM-G01：EXECUTED；AST patterns only; no general control/data-flow proof
- CM-G02：EXECUTED；AST patterns only; no general control/data-flow proof
- CM-G03：EXECUTED；AST patterns only; no general control/data-flow proof
- CM-G04：EXECUTED；AST patterns only; no general control/data-flow proof
- CM-G05：EXECUTED；AST patterns only; no general control/data-flow proof
- CM-G06：NEEDS_POLICY；provide protected_methods in audit-policy.json; public writes are not automatically vulnerabilities
