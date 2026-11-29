"""Deploy and populate the disclosure registry on the local demonstration chain."""

import base64
from hashlib import sha256
import json
import re
import secrets
import subprocess

from network import put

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


def call(args, timeout=80):
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    try:
        result = json.loads(proc.stdout)
    except ValueError:
        raise RuntimeError(f"{args[0].name} 未返回 JSON（退出码 {proc.returncode}）。") from None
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


def transact(folder, helper, config, name, method, request=None, contract=None):
    entry = folder / f"{name}.json"
    if entry.exists():
        saved = json.loads(entry.read_bytes())
        if "receipt" in saved:
            return saved["receipt"]
        args = ["-method", method, "-tx-id", saved["tx_id"]]
        ok, result = acceptance(helper, config, "evidence", *args)
    else:
        tx = secrets.token_hex(32)
        saved = {"method": method, "tx_id": tx}
        if request is not None:
            payload = folder / f"{name}-payload.json"
            put(payload, request)
            mode, args = "invoke", ["-method", method, "-payload", payload]
        else:
            mode, args = "deploy", ["-code", contract, "-sha256", sha256(contract.read_bytes()).hexdigest()]
        put(entry, saved)
        ok, result = acceptance(helper, config, mode, *args, "-tx-id", tx)
    receipt = result.get("evidence", {})
    contract_result = receipt.get("contract_result") or {}
    if (not ok or receipt.get("execution_code") != 0 or contract_result.get("code", 0) != 0
            or receipt.get("tx_id") != saved["tx_id"]):
        put(folder / f"{name}-last-response.json", result)
        detail = contract_result.get("message") or (result.get("acknowledgement") or {}).get("message")
        reason = f" 原因：{detail}" if detail else ""
        raise RuntimeError(f"交易 {name} 尚未确认成功，编号 {saved['tx_id']}，状态 {result.get('status')}。"
                           f"{reason} 再次启动会先核对这个交易的回执。")
    put(entry, dict(saved, receipt=receipt))
    return receipt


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


def populate(state, helper, bridge, project, contract):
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
    deployment = transact(journal, helper, admin, "01-deploy", "INIT_CONTRACT", contract=contract)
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
    result = {**wire, "deployment_height": deployment["block_height"], "stages": [
        {key: receipt[key] for key in ("tx_id", "block_height", "block_hash", "block_timestamp")}
        for receipt in event_receipts], "disclosure_id": DISCLOSURE}
    put(state / "demo.json", result)
    return result
