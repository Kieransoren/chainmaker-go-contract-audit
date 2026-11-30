"""Start, seed, and serve the demonstration ChainMaker deployment."""

import argparse
from datetime import datetime, timezone
import fcntl
from hashlib import sha256
from pathlib import Path
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import network
import seed

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
BUILD = PROJECT / "build"
NODES = [f"node{i}" for i in range(1, 5)]
TOOLS = ("audit-linux", "chain-sdk-linux", "chainmaker-cryptogen-linux", "disclosure-acceptance-linux")


def compose(state, *args, **options):
    return subprocess.run(["docker", "compose", "-p", state.name, "-f", state / "compose.json",
                           *args], check=True, timeout=600, **options)


def capture(args):
    return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL, timeout=15).strip()


def preflight():
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise RuntimeError("请在 Linux amd64 或 Windows x64 的 WSL2 Ubuntu 中执行。")
    if not shutil.which("docker"):
        raise RuntimeError("请先安装本机 Docker、Compose v2。Windows 需开启该 Ubuntu 的 Docker Desktop WSL 集成。")
    try:
        endpoint = capture(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"])
        if not endpoint.startswith("unix://"):
            raise RuntimeError("请切换到本机 Docker context，链上演练需要能够访问本机回环端口。")
        docker_type = capture(["docker", "info", "--format", "{{.OSType}} {{.Architecture}}"])
        capture(["docker", "compose", "version"])
    except (subprocess.SubprocessError, OSError):
        raise RuntimeError("Docker 或 Compose 不可用。请启动 Docker 并在当前终端确认 docker compose version。") from None
    if docker_type not in ("linux x86_64", "linux amd64"):
        raise RuntimeError(f"需要本机 Linux amd64 Docker，当前引擎为 {docker_type}。")


def check_port(port):
    with socket.socket() as probe:
        # Match Go's listener so recently closed HTTP connections can age out.
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", port))
            probe.listen(1)
        except OSError:
            raise RuntimeError(f"工作台端口 {port} 已被当前 Linux 环境占用。可用 --port 指定其他端口。") from None

    # In WSL2 NAT mode a Windows-only listener does not block the Linux bind.
    powershell = shutil.which("powershell.exe") if "microsoft" in platform.release().lower() else None
    if powershell:
        command = (
            "try { $endpoints = [Net.NetworkInformation.IPGlobalProperties]::"
            "GetIPGlobalProperties().GetActiveTcpListeners(); "
            f"if ($endpoints | Where-Object {{ $_.Port -eq {port} -and "
            "$_.Address.ToString() -in @('127.0.0.1','0.0.0.0','::') }) { exit 17 }; exit 0 "
            "} catch { exit 2 }"
        )
        check = subprocess.run([powershell, "-NoProfile", "-NonInteractive", "-Command", command],
                               capture_output=True, timeout=12)
        if check.returncode == 17:
            raise RuntimeError(f"工作台端口 {port} 已被 Windows 占用。可用 --port 指定其他端口。")


def ready(state):
    containers = {}
    for node in NODES:
        cid = compose(state, "ps", "-q", node, capture_output=True, text=True).stdout.strip()
        if not cid:
            raise RuntimeError(f"{node} 未启动。请执行 logs 查看错误。")
        containers[cid] = capture(["docker", "inspect", "--format", "{{.State.StartedAt}}", cid])
    # RPC can answer read-only requests before the VM-backed transaction pool starts.
    deadline = time.monotonic() + 120
    while containers and time.monotonic() < deadline:
        for cid, started in list(containers.items()):
            if capture(["docker", "inspect", "--format", "{{.State.Status}}", cid]) != "running":
                subprocess.run(["docker", "logs", "--tail", "30", cid], timeout=15, check=False)
                raise RuntimeError("长安链节点已退出，详细原因见上方节点日志。")
            logs = subprocess.run(["docker", "logs", "--since", started, cid], text=True,
                                  stderr=subprocess.STDOUT, stdout=subprocess.PIPE, timeout=15, check=True).stdout
            if "start normal pool success" in logs and "all necessary peers connected" in logs:
                del containers[cid]
        if containers:
            time.sleep(2)
    if containers:
        raise RuntimeError("四个节点尚未建立共识连接，或交易池未能随 Docker-Go VM 启动。请执行 logs 查看原因。")


def node_deploy_receipt(state, helper, tx_id):
    # Probe the same transaction from inside the first node's network namespace.
    # Docker Desktop's published port can time out on the large deployment reply.
    print("正在从节点内部查询同一笔部署交易的回执。", flush=True)
    try:
        node = capture(["docker", "compose", "-p", state.name, "-f", state / "compose.json", "ps", "-q", "node1"])
        if not re.fullmatch(r"[a-f0-9]{12,64}", node):
            raise RuntimeError("找不到当前实例的首节点。")
        config = network.sdk_config(state, "client1", "127.0.0.1:12301")
        credentials = Path(config["chain_client"]["user_sign_key_file_path"]).parent
        with TemporaryDirectory(prefix="deployment-probe-", dir=state) as folder:
            path = Path(folder) / "sdk.yml"
            network.put(path, config)
            mounts = [(state / "ca", state / "ca"), (credentials, credentials),
                      (path, "/receipt-sdk.yml"), (helper, "/receipt-probe")]
            # Create a separate read-only helper with a regular query account.
            args = ["docker", "run", "--rm", "--pull=never", "--read-only", "--tmpfs", "/tmp:rw",
                    "--workdir", "/tmp", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                    "--user", f"{os.getuid()}:{os.getgid()}", "--network", f"container:{node}"]
            for source, target in mounts:
                args += ["--mount", f"type=bind,src={source},dst={target},readonly"]
            args += ["--entrypoint", "/receipt-probe", network.NODE_IMAGE, "-allow-rpc",
                     "-config", "/receipt-sdk.yml", "-mode", "probe", "-method", "INIT_CONTRACT",
                     "-tx-id", tx_id]
            observed, result = seed.call(args, timeout=30)
            if observed and result.get("write_requests") == 0:
                return observed, result
    except (subprocess.SubprocessError, OSError, RuntimeError):
        pass
    return False, {"status": "NODE_RECEIPT_UNAVAILABLE"}


def populate(state):
    bundled_contract = PROJECT / "chain/audit-disclosure-registry.7z"
    contract = bundled_contract if bundled_contract.is_file() else BUILD / bundled_contract.name
    if not bundled_contract.is_file() or not all((BUILD / tool).is_file() for tool in TOOLS):
        subprocess.run(["bash", HERE / "build-tools.sh", BUILD], check=True)
    for tool in TOOLS:
        build_tool = BUILD / tool
        build_tool.chmod(build_tool.stat().st_mode | 0o100)
    if not (state / "crypto").is_dir():
        volumes = capture(["docker", "volume", "ls", "-q", "--filter",
                           f"label=com.docker.compose.project={state.name}"])
        if volumes:
            raise RuntimeError("Docker 中已有此实例的数据卷，但原证书目录缺失。请恢复证书，或使用 --instance 创建新实例。")
    network.initialize(state, BUILD / "chainmaker-cryptogen-linux", HERE / "cryptogen.yml")
    print("启动四个长安链节点与四个 Docker-Go VM。首次运行会下载镜像。", flush=True)
    compose(state, "up", "-d")
    print("等待四个节点建立连接并启动交易池。", flush=True)
    ready(state)

    for index, node in enumerate(NODES, 1):
        address = compose(state, "port", node, "12301", capture_output=True, text=True).stdout.strip()
        if not re.fullmatch(r"127\.0\.0\.1:[1-9]\d{0,4}", address):
            raise RuntimeError(f"{node} 缺少本机回环 RPC 端口映射。")
        network.put(state / f"sdk-node{index}.yml", network.sdk_config(state, "client1", address))
        if index == 1:
            for role, user in (("admin", "admin1"), ("reporter", "client1"), ("maintainer", "client2")):
                network.put(state / f"sdk-{role}.yml", network.sdk_config(state, user, address))

    print("检查披露合约部署及演示交易。", flush=True)
    helper = BUILD / "disclosure-acceptance-linux"
    return seed.populate(state, helper, BUILD / "chain-sdk-linux", PROJECT, contract,
                         deploy_probe=lambda tx_id: node_deploy_receipt(state, helper, tx_id))


def deployment_state(base, instance):
    base = base.resolve()
    if base.is_relative_to(PROJECT):
        raise RuntimeError("请将链状态保存在工程目录之外。")
    # Derive the Compose project name from both folder and instance to isolate parallel runs.
    tag = sha256(f"{PROJECT}\0{base}\0{instance}".encode()).hexdigest()[:16]
    return base / f"r91-audit-{tag}"


def locked(state):
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
        raise RuntimeError("链状态目录必须仅对当前用户开放。WSL 中请使用 Linux 文件系统，例如默认的 ~/.local/share/chainmaker-audit。")
    descriptor = (state / "deployment.lock").open("a")
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        descriptor.close()
        raise RuntimeError("该部署正在启动或停止。请等待当前操作结束。") from None
    return descriptor


def main():
    parser = argparse.ArgumentParser(description="部署长安链四节点本地演示并打开在线工作台")
    parser.add_argument("action", nargs="?", choices=("start", "up", "stop", "status", "logs"), default="start")
    parser.add_argument("--port", "-port", type=int, default=8793, help="本机工作台端口（默认 8793）")
    parser.add_argument("--instance", default="default", help="同一工程中的独立演示实例名称")
    parser.add_argument("--state-home", type=Path, default=Path.home() / ".local/share/chainmaker-audit",
                        help="保存新生成的证书和部署记录的本机目录")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port 须位于 1 到 65535")
    os.umask(0o077)
    os.environ.setdefault("COMPOSE_ANSI", "never")
    state = deployment_state(args.state_home, args.instance)
    if args.action in ("stop", "status", "logs") and not (state / "compose.json").is_file():
        print("此工程还没有本地四节点部署。")
        return
    preflight()
    if args.action == "start":
        check_port(args.port)
    if args.action in ("status", "logs"):
        compose(state, "ps" if args.action == "status" else "logs",
                *(["--tail", "60"] if args.action == "logs" else ["--all"]))
        return
    with locked(state):
        if args.action == "stop":
            compose(state, "stop")
            print("本地演示节点已停止，证书和链数据已保存。")
            return
        result = populate(state)
    stages = "、".join(str(stage["block_height"]) for stage in result["stages"])
    print(f"已从本地链读回四个阶段，区块高度为 {stages}。原报告及修复报告摘要均核验一致。", flush=True)
    print(f"部署记录：{state / 'demo.json'}", flush=True)
    if args.action == "start":
        check_port(args.port)
        checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        host = f"127.0.0.1:{args.port}"
        print(f"在线链上演示 http://{host}/?ledger=online&report={seed.ORIGINAL}"
              f"&disclosure={seed.DISCLOSURE}#disclosure-panel", flush=True)
        os.execvp("bash", ["bash", str(PROJECT / "run-web.sh"), "--disclosure-chain", "--chain-config",
                          str(state / "sdk-reporter.yml"), "--listen", host,
                          "--local-chain-startup-checked-at", checked_at, "--local-disclosure-signing"])


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, KeyError, ValueError) as exc:
        print(f"本地链启动失败：{exc}", file=sys.stderr)
        sys.exit(4)
