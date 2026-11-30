from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import socket
import subprocess
import unittest
from unittest.mock import Mock, patch

from network import json_bytes, put
from deploy import check_port
import seed


class TransactionRecovery(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.entry = self.folder / "step.json"
        self.request = {"id": "teaching-example", "note": "四阶段演示"}
        self.tx = "0" * 63 + "1"
        self.parameters = {"payload": sha256(json_bytes(self.request)).hexdigest()}
        self.record = {"method": "advanceDisclosure", "tx_id": self.tx,
                       "parameter_sha256": self.parameters}
        self.receipt = {"tx_id": self.tx, "execution_code": 0, "parameter_sha256": self.parameters,
                        "contract_result": {}}
        self.committed = (True, {"status": "COMMITTED_RESULT_OBSERVED", "evidence": self.receipt})
        put(self.entry, self.record)
        put(self.folder / "step-payload.json", self.request)

    def execute(self):
        return seed.transact(self.folder, Path("helper"), Path("config"), "step",
                             "advanceDisclosure", request=self.request)

    def test_prepare_only_resume_reuses_id(self):
        with patch("seed.acceptance", side_effect=[(True, {"status": "TRANSACTION_NOT_FOUND"}), self.committed]) as rpc:
            self.assertEqual(self.receipt, self.execute())
        calls = rpc.call_args_list
        self.assertEqual(["probe", "invoke"], [call.args[2] for call in calls])
        self.assertTrue(all(call.args[-2:] == ("-tx-id", self.tx) for call in calls))
        self.assertEqual(self.receipt, json.loads(self.entry.read_bytes())["receipt"])

    def test_committed_receipt_is_read_without_writing_again(self):
        with patch("seed.acceptance", return_value=self.committed) as rpc:
            self.assertEqual(self.receipt, self.execute())
            self.assertEqual(self.receipt, self.execute())
        rpc.assert_called_once_with(Path("helper"), Path("config"), "probe",
                                    "-method", "advanceDisclosure", "-tx-id", self.tx)

    def test_uncertain_status_does_not_send(self):
        with patch("seed.acceptance", return_value=(False, {"status": "COMMIT_UNKNOWN_NO_RETRY"})) as rpc:
            with self.assertRaisesRegex(RuntimeError, self.tx):
                self.execute()
        self.assertEqual(["probe"], [call.args[2] for call in rpc.call_args_list])

    def test_changed_input_does_not_send(self):
        self.request["note"] = "modified after journaling"
        with patch("seed.acceptance") as rpc:
            with self.assertRaises(RuntimeError):
                self.execute()
        rpc.assert_not_called()

    def test_receipt_for_another_request_is_rejected(self):
        self.receipt["parameter_sha256"] = {"payload": "bad"}
        with patch("seed.acceptance", return_value=self.committed) as rpc:
            with self.assertRaises(RuntimeError):
                self.execute()
        self.assertEqual(["probe"], [call.args[2] for call in rpc.call_args_list])

    def test_committed_failure_retains_proof_and_does_not_send(self):
        self.receipt["execution_code"] = 4
        with patch("seed.acceptance", return_value=self.committed) as rpc:
            with self.assertRaisesRegex(RuntimeError, "--instance"):
                self.execute()
        self.assertEqual(["probe"], [call.args[2] for call in rpc.call_args_list])
        self.assertEqual(self.receipt, json.loads((self.folder / "step-last-response.json").read_bytes())["evidence"])


class DeploymentReadback(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.entry = self.folder / "01-deploy.json"
        self.contract = self.folder / "contract.7z"
        self.contract.write_bytes(b"demo contract")
        self.tx = "1" * 64
        self.parameters = {"CONTRACT_BYTECODE": sha256(self.contract.read_bytes()).hexdigest(),
                           "CONTRACT_NAME": sha256(seed.TARGET.encode()).hexdigest()}
        self.record = {"method": "INIT_CONTRACT", "tx_id": self.tx, "parameter_sha256": self.parameters}
        self.receipt = {"tx_id": self.tx, "execution_code": 0, "parameter_sha256": self.parameters,
                        "contract_result": {}}
        self.committed = (True, {"status": "COMMITTED_RESULT_OBSERVED", "evidence": self.receipt})

    def execute(self, alternate):
        return seed.transact(self.folder, Path("helper"), Path("config"), "01-deploy", "INIT_CONTRACT",
                             contract=self.contract, deploy_probe=alternate)

    def test_deploy_timeout_recovers_same_receipt_without_a_second_write(self):
        alternate = Mock(return_value=self.committed)
        timeout = subprocess.TimeoutExpired(["helper"], 80)
        with patch("seed.secrets.token_hex", return_value=self.tx), patch("seed.acceptance", side_effect=timeout) as rpc:
            self.assertEqual(self.receipt, self.execute(alternate))
            self.assertEqual(self.receipt, self.execute(alternate))
        alternate.assert_called_once_with(self.tx)
        self.assertEqual(["deploy"], [call.args[2] for call in rpc.call_args_list])
        self.assertEqual(self.receipt, json.loads(self.entry.read_bytes())["receipt"])

    def test_resume_recovers_receipt_after_an_unknown_host_read(self):
        put(self.entry, self.record)
        alternate = Mock(return_value=self.committed)
        with patch("seed.acceptance", return_value=(False, {"status": "COMMIT_UNKNOWN_NO_RETRY"})) as rpc:
            self.assertEqual(self.receipt, self.execute(alternate))
        alternate.assert_called_once_with(self.tx)
        self.assertEqual(["probe"], [call.args[2] for call in rpc.call_args_list])

    def test_absent_alternate_result_does_not_make_the_write_retryable(self):
        put(self.entry, self.record)
        alternate = Mock(return_value=(True, {"status": "TRANSACTION_NOT_FOUND"}))
        with patch("seed.acceptance", return_value=(False, {"status": "COMMIT_UNKNOWN_NO_RETRY"})) as rpc:
            with self.assertRaisesRegex(RuntimeError, self.tx):
                self.execute(alternate)
        self.assertEqual(["probe"], [call.args[2] for call in rpc.call_args_list])
        self.assertEqual(self.record, json.loads(self.entry.read_bytes()))


class PortPreflight(unittest.TestCase):
    @patch("deploy.shutil.which", return_value=None)
    def test_port_is_available_after_listener_closes_with_a_recent_connection(self, _):
        with socket.socket() as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 0))
            server.listen()
            address = server.getsockname()
            with socket.create_connection(address, timeout=2) as client:
                connection, _ = server.accept()
                with connection:
                    connection.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1), b"")
        check_port(address[1])

    def test_port_is_rejected_while_listener_is_running(self):
        with socket.socket() as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 0))
            server.listen()
            with self.assertRaisesRegex(RuntimeError, "已被当前 Linux 环境占用"):
                check_port(server.getsockname()[1])


if __name__ == "__main__":
    unittest.main()
