"""Build the private, four-organization ChainMaker demonstration network."""

import json
from pathlib import Path
import re
import secrets
import subprocess

NODE_IMAGE = "chainmakerofficial/chainmaker@sha256:1547ecdae261540fe13120dd1ad905e36b375134b1ed307f16bdb60045e95497"
VM_IMAGE = "chainmakerofficial/chainmaker-vm-engine@sha256:5ca82f59995724fb1a3943638f426fb9f93fc903b4e67f19777aa050b3372c5b"
ORGS = [f"audit-demo-org{i}.chainmaker.org" for i in range(1, 5)]
AUTH = "permissionedWithCert"
CONFIG = "/audit-config"


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def write_atomic(path, raw):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(raw)
    temporary.replace(path)


def put(path, value):
    write_atomic(path, json_bytes(value))


def genesis(peers):
    return {
        "chain_id": "chain1", "version": "2030100", "sequence": 0, "auth_type": AUTH,
        "crypto": {"hash": "SHA256"},
        "contract": {"enable_sql_support": False},
        "vm": {"addr_type": 2, "support_list": ["dockergo"], "native": {"multisign": {"enable_manual_run": True}}},
        "block": {"tx_timestamp_verify": True, "tx_timeout": 600, "block_tx_capacity": 100,
                  "block_size": 10, "block_interval": 10},
        "core": {"tx_scheduler_timeout": 60, "tx_scheduler_validate_timeout": 60},
        "account_config": {"enable_gas": False},
        "consensus": {"type": 1, "nodes": [
            {"org_id": org, "node_id": [peer]} for org, peer in zip(ORGS, peers)
        ]},
        "trust_roots": [{"org_id": org, "root": [f"{CONFIG}/ca/{org}/ca.crt"]} for org in ORGS],
        "resource_policies": [{"resource_name": "CONTRACT_MANAGE-INIT_CONTRACT",
                               "policy": {"rule": "ANY", "role_list": ["admin"]}}],
    }


def node_config(org, peers, number):
    cert = f"{CONFIG}/credentials/node/consensus1/consensus1"
    local_tls = {"priv_key_file": f"{cert}.tls.key", "cert_file": f"{cert}.tls.crt"}
    return {
        "auth_type": AUTH, "crypto_engine": "tjfoc",
        "log": {"config_file": f"{CONFIG}/node/log.yml"},
        "blockchain": [{"chainId": "chain1", "genesis": f"{CONFIG}/node/genesis.yml"}],
        "node": {"org_id": org, "priv_key_file": f"{cert}.sign.key", "cert_file": f"{cert}.sign.crt",
                 "cert_key_usage_check": True, "cert_cache_size": 1000},
        "net": {"provider": "LibP2P", "listen_addr": "/ip4/0.0.0.0/tcp/11301",
                "seeds": [f"/dns/node{i}/tcp/11301/p2p/{peer}" for i, peer in enumerate(peers, 1) if i != number],
                "tls": dict(local_tls, enabled=True)},
        "rpc": {"host": "0.0.0.0", "port": 12301, "tls": dict(local_tls, mode="twoway"),
                "sync_tx_result_timeout": 60, "max_send_msg_size": 100, "max_recv_msg_size": 100},
        "txpool": {"pool_type": "normal", "is_dump_txs_in_queue": True, "common_queue_num": 8},
        "storage": {"store_path": "/chain-data/ledger", "disable_contract_eventdb": True,
                    **{f"{kind}db_config": {"provider": "leveldb",
                                           "leveldb_config": {"store_path": f"/chain-data/{kind}"}}
                       for kind in ("block", "state", "history", "result")}},
        "vm": {"go": {"enable": True, "data_mount_path": "/vm-data", "log_mount_path": "/vm-log",
                      "protocol": "tcp", "dial_timeout": 10, "tx_timeout": 120, "process_timeout": 60,
                      "slow_disable": False, "slow_step_time": 3, "slow_tx_time": 120,
                      "max_send_msg_size": 100, "max_recv_msg_size": 100, "max_concurrency": 8,
                      "runtime_server": {"host": "0.0.0.0", "port": 32351},
                      "contract_engine": {"host": f"vm{number}", "port": 22351, "max_connection": 3}}},
    }


def validate_crypto(crypto):
    paths = [Path("ca/ca.crt")]
    for prefix in ("node/consensus1/consensus1", "user/admin1/admin1", "user/client1/client1",
                   "user/client2/client2"):
        paths.extend(Path(prefix + suffix) for suffix in (".tls.key", ".tls.crt", ".sign.key", ".sign.crt"))
    for org in ORGS:
        if any(not (crypto / org / path).is_file() or not (crypto / org / path).stat().st_size for path in paths):
            raise RuntimeError(f"{org} 的链证书或密钥文件缺失。")
    peers = [(crypto / org / "node/consensus1/consensus1.nodeid").read_text().strip() for org in ORGS]
    if len(set(peers)) != 4 or not all(re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{46}", peer) for peer in peers):
        raise RuntimeError("四个共识节点的身份文件无效。")
    return peers


def initialize(state, cryptogen, config):
    crypto = state / "crypto"
    if not crypto.exists():
        if any((state / name).exists() for name in ("compose.json", "transactions")):
            raise RuntimeError("此实例已有链配置或交易记录，但缺少原证书。请恢复证书，或使用 --instance 创建新实例。")
        staged = state / "crypto-initializing"
        if staged.exists():
            backup = state / f"crypto-interrupted-{secrets.token_hex(6)}"
            staged.rename(backup)
            print(f"已保留上次中断的证书生成记录，重新初始化本实例。目录为 {backup}", flush=True)
        subprocess.run([cryptogen, "generate", "-c", config, "-o", staged], check=True,
                       stdout=subprocess.DEVNULL, timeout=30)
        validate_crypto(staged)
        staged.rename(crypto)
    peers = validate_crypto(crypto)

    services, volumes = {}, {}
    ca_dir = state / "ca"
    ca_dir.mkdir(exist_ok=True)
    for org in ORGS:
        (ca_dir / org).mkdir(exist_ok=True)
        root_cert = ca_dir / org / "ca.crt"
        new_cert = (crypto / org / "ca/ca.crt").read_bytes()
        if not root_cert.is_file() or root_cert.read_bytes() != new_cert:
            write_atomic(root_cert, new_cert)

    for number, org in enumerate(ORGS, 1):
        node, vm = f"node{number}", f"vm{number}"
        folder = state / node
        folder.mkdir(exist_ok=True)
        put(folder / "genesis.yml", genesis(peers))
        put(folder / "node.yml", node_config(org, peers, number))
        put(folder / "log.yml", {"log": {section: {
            "log_level_default": "INFO", "file_path": f"/chain-log/{section}.log",
            "max_age": 7, "rotation_size": 20, "rotation_time": 24,
            "log_in_console": section == "system", "show_color": False,
        } for section in ("system", "event", "brief")}})
        for name in ("chain-data", "chain-log", "vm-data", "vm-log"):
            volumes[f"{name}{number}"] = {}
        services[node] = {
            "image": NODE_IMAGE, "platform": "linux/amd64",
            "command": ["./chainmaker", "start", "-c", f"{CONFIG}/node/node.yml"],
            "ports": ["127.0.0.1::12301"],
            "volumes": [
                bind(folder, f"{CONFIG}/node"), bind(ca_dir, f"{CONFIG}/ca"),
                bind(crypto / org / "node", f"{CONFIG}/credentials/node"),
                *[f"{name}{number}:/{name}" for name in ("chain-data", "chain-log", "vm-data", "vm-log")],
            ],
            "depends_on": [vm],
        }
        services[vm] = {
            "image": VM_IMAGE, "platform": "linux/amd64",
            # The vendor VM zeros its private IPC limits and starts contracts in a PID namespace.
            "ipc": "private", "security_opt": ["systempaths=unconfined"],
            "cap_add": ["SYS_ADMIN"],
            "volumes": [f"vm-data{number}:/mount", f"vm-log{number}:/log"],
            "environment": {"CHAIN_HOST": node, "CHAIN_RPC_PROTOCOL": "1", "CHAIN_RPC_PORT": "22351",
                            "SANDBOX_RPC_PORT": "32351", "PROCESS_TIMEOUT": "60", "CGROUP_DISABLE": "true",
                            "MAX_ORIGINAL_PROCESS_NUM": "8", "MAX_CONN_TIMEOUT": "10",
                            "MAX_RECV_MSG_SIZE": "100", "MAX_SEND_MSG_SIZE": "100", "SLOW_TX_TIME": "120",
                            "SLOW_DISABLE": "false", "SLOW_STEP_TIME": "3", "DOCKERVM_LOG_IN_CONSOLE": "true"},
        }

    put(state / "compose.json", {"services": services, "volumes": volumes})


def bind(source, target):
    return {"type": "bind", "source": str(source).replace("$", "$$"), "target": target, "read_only": True}


def sdk_config(state, user, node_url):
    org = ORGS[0]
    cert = state / "crypto" / org / "user" / user / user
    return {"chain_client": {
        "chain_id": "chain1", "org_id": org,
        "user_key_file_path": f"{cert}.tls.key", "user_crt_file_path": f"{cert}.tls.crt",
        "user_sign_key_file_path": f"{cert}.sign.key", "user_sign_crt_file_path": f"{cert}.sign.crt",
        "nodes": [{"node_addr": node_url, "conn_cnt": 1, "enable_tls": True,
                   "trust_root_paths": [str(state / "ca" / name) for name in ORGS], "tls_host_name": "chainmaker.org"}],
        "rpc_client": {"max_receive_message_size": 100, "max_send_message_size": 100},
    }}
