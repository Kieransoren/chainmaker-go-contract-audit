package web

import (
	"encoding/json"
	"testing"
)

func TestSourceInvocationObservationSeparatesResponseAndSDKEvents(t *testing.T) {
	base := map[string]interface{}{"version": "source-invocation-observation/1.0", "probe_id": "p1", "application_policy": "APPLY_SUCCESSFUL_WRITES_TO_ISOLATED_MAP", "real_ledger_semantics": "UNVERIFIED_NOT_A_CHAIN_OR_SDK_PERSISTENCE_PROOF", "invocations": []interface{}{map[string]interface{}{"probe_id": "p1", "step": 0, "success": true, "status": 0, "payload": "x", "message": "", "write_attempts": 1, "applied_stub_writes": 1, "apply_writes_model": true, "matched": true, "events": []interface{}{map[string]interface{}{"operation": "GetArgs", "applied": false}, map[string]interface{}{"operation": "PutState", "applied": true}}}}}
	for _, variant := range []string{"valid", "no_application", "early_dispatch_reject", "foreign_probe", "wrong_status", "wrong_count", "unexpected_call", "fake_terminal_event", "applied_error", "fake_ledger", "missing_status", "nonmatching_probe", "excess_steps"} {
		t.Run(variant, func(t *testing.T) {
			raw, _ := json.Marshal(base)
			var obj map[string]interface{}
			json.Unmarshal(raw, &obj)
			row := obj["invocations"].([]interface{})[0].(map[string]interface{})
			events := row["events"].([]interface{})
			switch variant {
			case "no_application":
				obj["application_policy"] = "RETURN_ONLY_NO_APPLICATION"
				row["apply_writes_model"] = false
				row["applied_stub_writes"] = 0
				events[1].(map[string]interface{})["applied"] = false
			case "early_dispatch_reject":
				row["success"] = false
				row["status"] = 1
				row["write_attempts"] = 0
				row["applied_stub_writes"] = 0
				row["events"] = []interface{}{}
			case "foreign_probe":
				row["probe_id"] = "foreign"
			case "wrong_status":
				row["status"] = 1
			case "wrong_count":
				row["write_attempts"] = 2
			case "unexpected_call":
				events[0].(map[string]interface{})["operation"] = "DeployContract"
			case "fake_terminal_event":
				events[0].(map[string]interface{})["operation"] = "Success"
			case "applied_error":
				events[1].(map[string]interface{})["error"] = "write_error"
			case "fake_ledger":
				obj["real_ledger_semantics"] = "COMMITTED"
			case "missing_status":
				delete(row, "status")
			case "nonmatching_probe":
				row["matched"] = false
			case "excess_steps":
				obj["invocations"] = []interface{}{row, row, row}
			}
			out, _ := json.Marshal(obj)
			want := variant == "valid" || variant == "no_application" || variant == "early_dispatch_reject"
			if got := behaviorObservation(out, "p1"); got != want {
				t.Fatalf("%s got%v want%v", variant, got, want)
			}
		})
	}
}
