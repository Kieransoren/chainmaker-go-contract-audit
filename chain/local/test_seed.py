from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
from unittest.mock import patch

from network import json_bytes, put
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


if __name__ == "__main__":
    unittest.main()
