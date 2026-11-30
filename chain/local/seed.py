"""Deploy and populate the disclosure registry on the local demonstration chain."""

import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import subprocess

from network import json_bytes, put

TARGET = "audit_byns_disclose_r01"
ORIGINAL = "a9bf0349834ee568172f44335892e166"
REPAIR = "0d7e919aac76383bb9916ce3f8eccd1c"
FINDING = "0fd18811617e36d8441a7e22cd5a4fcfdc095fc785c6ef0991bdcf94f896e673"
REVIEW = "d6f12238955408fee7a3587e57a439c5ae310d29ceaf2aaaa7cbbcb78dcfb061"
DISCLOSURE = sha256(f"disclosure/v1\0{ORIGINAL}\0{FINDING}".encode()).hexdigest()
ENGINE = "c18236f491de77b20a457fb2279730997cd61418d4508ce29442db076a4fef18"
CONTRACT_HASH = "d102731792b632239d018eb5ad29b8f4dbe21e3ac996e51353de765ae7f8c494"
BRIEF = "教学示例已修正状态写入错误的传播，修复复扫报告的摘要可在本链核验。"
STATES = ["REGISTERED", "ACKNOWLEDGED", "FIXED", "DISCLOSED"]
ROLES = ["reporter", "maintainer", "maintainer", "disclosure_admin"]


def call(args, timeout=80, env=None):
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=env)
    try:
        result = json.loads(proc.stdout)
    except ValueError:
        raise RuntimeError(f"{Path(args[0]).name} 未返回 JSON（退出码 {proc.returncode}）。") from None
    return proc.returncode == 0, result


def acceptance(helper, config, mode, *args):
    return call([helper, "-allow-rpc", "-config", config, "-mode", mode, *args])


def select_report(project, report_id):
    path = project / "demo-project/outputs/runs" / report_id / "report.json"
    raw = path.read_bytes()
    report = json.loads(raw)
    required = ("report_id", "source_digest", "ruleset_id", "ruleset_version", "rule_digest",
                "schema_version", "analysis_status")
    anchor = {field: report[field] for field in required}
    if report.get("parent_report_id"):
        anchor["parent_report_id"] = report["parent_report_id"]
    if anchor["report_id"] != report_id:
        raise RuntimeError("报告目录与报告 ID 不符。")
    return dict(anchor, report_hash=sha256(raw).hexdigest())


def subject(helper, config):
    ok, wire = acceptance(helper, config, "query", "-method", "whoAmI")
    result = wire.get("response", {}).get("contract_result", {})
    value = base64.b64decode(result.get("result", ""), validate=True).decode("ascii")
    if not ok or result.get("code", 0) != 0 or not re.fullmatch("[a-f0-9]{64}", value):
        raise RuntimeError("无法读取实际签名账户。")
    return value


def transact(folder, helper, config, name, method, request=None, contract=None, deploy_probe=None):
    entry = folder / f"{name}.json"
    previous = entry.is_file()
    saved = json.loads(entry.read_bytes()) if previous else {"method": method, "tx_id": secrets.token_hex(32)}
    tx_id = saved.get("tx_id")
    if saved.get("method") != method or not isinstance(tx_id, str) or not re.fullmatch(r"[a-f0-9]{64}", tx_id):
        raise RuntimeError(f"事务日志 {name} 与当前步骤不符。")

    if request is not None:
        payload = folder / f"{name}-payload.json"
        raw = json_bytes(request)
        if not previous:
            put(payload, request)
        elif not payload.is_file() or payload.read_bytes() != raw:
            raise RuntimeError(f"事务日志 {name} 的请求内容已经变化，请恢复原文件。")
        mode = "invoke"
        args = ["-method", method, "-payload", payload]
        parameters = {"payload": sha256(raw).hexdigest()}
    else:
        binary_hash = sha256(contract.read_bytes()).hexdigest()
        mode = "deploy"
        args = ["-code", contract, "-sha256", binary_hash]
        parameters = {"CONTRACT_BYTECODE": binary_hash,
                      "CONTRACT_NAME": sha256(TARGET.encode()).hexdigest()}

    if saved.get("parameter_sha256", parameters) != parameters:
        raise RuntimeError(f"事务日志 {name} 的请求摘要不符。")
    saved["parameter_sha256"] = parameters

    if "receipt" in saved:
        receipt = saved["receipt"]
        require_receipt(name, tx_id, parameters, receipt)
        return receipt

    # Record the exact request (and its ID) before any write call.
    put(entry, saved)
    tx_args = ["-tx-id", tx_id]
    probe_args = ["-method", method, *tx_args]

    def read_receipt():
        try:
            observed, result = acceptance(helper, config, "probe", *probe_args)
        except subprocess.TimeoutExpired:
            if deploy_probe is None:
                raise
            observed, result = False, {"status": "DEPLOY_RECEIPT_TIMEOUT"}
        if deploy_probe is None or (observed and (result.get("evidence") or
                                                  result.get("status") == "TRANSACTION_NOT_FOUND")):
            return observed, result
        recovered, alternate = deploy_probe(tx_id)
        if recovered and alternate.get("evidence"):
            return recovered, alternate
        # The alternate path only contributes confirmed receipts. An unknown or
        # absent result from it cannot make a new submission eligible.
        return False, alternate

    retryable = not previous
    if previous:
        ok, result = read_receipt()
        retryable = ok and result.get("status") == "TRANSACTION_NOT_FOUND"
    if retryable:
        try:
            ok, result = acceptance(helper, config, mode, *args, *tx_args)
        except subprocess.TimeoutExpired:
            if deploy_probe is None:
                raise
            ok, result = deploy_probe(tx_id)
        else:
            if not result.get("evidence"):
                # A response can be lost even after the transaction lands.
                observed, probe = read_receipt()
                if observed and probe.get("evidence"):
                    ok, result = observed, probe
    receipt = result.get("evidence")
    if ok and receipt:
        put(folder / f"{name}-last-response.json", result)
        require_receipt(name, tx_id, parameters, receipt)
        put(entry, dict(saved, receipt=receipt))
        return receipt
    put(folder / f"{name}-last-response.json", result)
    detail = (result.get("acknowledgement") or {}).get("message")
    reason = f" 原因：{detail}" if detail else ""
    raise RuntimeError(f"交易 {name} 尚未确认，编号 {tx_id}，状态 {result.get('status')}。"
                       f"{reason} 再次启动会先查询同一笔交易。")


def require_receipt(name, tx_id, parameters, receipt):
    bound = receipt.get("parameter_sha256", {})
    if receipt.get("tx_id") != tx_id or any(bound.get(key) != value for key, value in parameters.items()):
        raise RuntimeError(f"交易 {name} 的区块回执与事务日志不符。")
    contract_result = receipt.get("contract_result")
    if not isinstance(contract_result, dict):
        raise RuntimeError(f"交易 {name} 的区块回执缺少合约执行结果。")
    if receipt.get("execution_code") != 0 or contract_result.get("code", 0) != 0:
        detail = contract_result.get("message", "查看本地交易回执")
        raise RuntimeError(f"交易 {name} 已落块但执行失败，编号 {tx_id}。{detail}。"
                           "可修复环境后用 --instance 新建演示实例。")


def readback(bridge, config, project, signer_ids, transactions):
    options = [bridge, "--allow-chain-rpc", "--config", config, "--contract", TARGET]
    ok, record = call(options + ["--command", "disclosure-query", "--id", DISCLOSURE])
    events = record.get("events", [])
    if (not ok or record.get("id") != DISCLOSURE or
            [event["state"] for event in events] != STATES or [event["role"] for event in events] != ROLES or
            [event["subject"] for event in events] != signer_ids or [event["tx_id"] for event in events] != transactions):
        raise RuntimeError("链上读回的四阶段记录与本次交易、身份不一致。")
    verified = []
    for report_id in (ORIGINAL, REPAIR):
        report = project / "demo-project/outputs/runs" / report_id / "report.json"
        ok, result = call(options + ["--command", "verify", "--report", report, "--id", report_id])
        if not ok or result.get("status") != "MATCH":
            raise RuntimeError(f"报告 {report_id} 的链上摘要核验失败。")
        verified.append(report_id)
    return dict(record=record, verified_reports=verified)


def register_current_rules(journal, helper, admin, project, bridge, reporter):
    binary = project / "build/audit-linux"
    env = dict(os.environ, AUDIT_PROJECT_ROOT=str(project / "demo-project"))
    rule_ok, rules = call([binary, "rules"], env=env)
    version_ok, version = call([binary, "version"], env=env)
    if not rule_ok or not version_ok:
        raise RuntimeError("无法读取当前工作台规则及引擎信息。")
    current = {"id": rules["id"], "version": rules["version"], "rule_digest": rules["rule_digest"],
               "engine_digest": version["engine_source_digest"]}
    identity = sha256(f"{current['id']}\0{current['version']}".encode()).hexdigest()[:12]
    transact(journal, helper, admin, f"11-current-rule-{identity}", "registerRuleSet", request=current)
    ok, registered = call([bridge, "--allow-chain-rpc", "--config", reporter, "--contract", TARGET,
                           "--command", "rules", "--ruleset-version", current["version"]])
    if not ok or not registered.get("active") or any(registered.get(key) != value for key, value in current.items()):
        raise RuntimeError("当前工作台规则在链上的登记信息不一致。")
    return current


def populate(state, helper, bridge, project, contract, deploy_probe=None):
    journal = state / "transactions"
    journal.mkdir(exist_ok=True)
    # The checked-in package has a known digest. A source build is packed independently
    # and its actual byte digest is checked by the deploy helper.
    if contract == project / "chain/audit-disclosure-registry.7z" and sha256(contract.read_bytes()).hexdigest() != CONTRACT_HASH:
        raise RuntimeError("工程包中的披露合约摘要不符。")
    original, repair = (select_report(project, report_id) for report_id in (ORIGINAL, REPAIR))
    if (repair.get("parent_report_id") != ORIGINAL or any(original[key] != repair[key] for key in
            ("ruleset_id", "ruleset_version", "rule_digest"))):
        raise RuntimeError("原报告、修复报告和规则绑定不符。")
    admin, reporter, maintainer = (state / f"sdk-{role}.yml" for role in ("admin", "reporter", "maintainer"))
    deployment = transact(journal, helper, admin, "01-deploy", "INIT_CONTRACT",
                          contract=contract, deploy_probe=deploy_probe)
    admin_id, reporter_id, maintainer_id = [subject(helper, config) for config in (admin, reporter, maintainer)]
    if len({admin_id, reporter_id, maintainer_id}) != 3:
        raise RuntimeError("演示需要三个独立签名账户。")
    rule = {"id": original["ruleset_id"], "version": original["ruleset_version"],
            "rule_digest": original["rule_digest"], "engine_digest": ENGINE}
    registration = {"report_id": ORIGINAL, "report_digest": original["report_hash"],
                    "finding_digest": FINDING, "review_digest": REVIEW}
    steps = [
        ("02-publisher", admin, "setPublisher", {"subject": reporter_id, "enabled": True}),
        ("03-maintainer", admin, "setDisclosureMaintainer", {"subject": maintainer_id}),
        ("04-rule", admin, "registerRuleSet", rule),
        ("05-original", reporter, "anchorReport", {"anchor": original}),
        ("06-register", reporter, "registerDisclosure", registration),
        ("07-ack", maintainer, "advanceDisclosure",
         {"id": DISCLOSURE, "state": STATES[1], "evidence_digest": sha256(b"Local demonstration acknowledged").hexdigest()}),
        ("08-repair", reporter, "anchorReport", {"anchor": repair}),
        ("09-fix", maintainer, "advanceDisclosure",
         {"id": DISCLOSURE, "state": STATES[2], "fix_report_id": REPAIR, "evidence_digest": repair["report_hash"]}),
        ("10-publish", admin, "advanceDisclosure",
         {"id": DISCLOSURE, "state": STATES[3], "public_brief": BRIEF, "evidence_digest": sha256(BRIEF.encode()).hexdigest()}),
    ]
    committed = {}
    for name, config, method, payload in steps:
        print(f"检查本地链交易 {name}", flush=True)
        committed[name] = transact(journal, helper, config, name, method, request=payload)
    event_receipts = [committed[name] for name in ("06-register", "07-ack", "09-fix", "10-publish")]
    wire = readback(bridge, reporter, project,
                    [reporter_id, maintainer_id, maintainer_id, admin_id],
                    [receipt["tx_id"] for receipt in event_receipts])
    current = register_current_rules(journal, helper, admin, project, bridge, reporter)
    result = {**wire, "current_rules": current, "deployment_height": deployment["block_height"], "stages": [
        {key: receipt[key] for key in ("tx_id", "block_height", "block_hash", "block_timestamp")}
        for receipt in event_receipts], "disclosure_id": DISCLOSURE}
    put(state / "demo.json", result)
    return result
