package web

import "encoding/json"

// The newer owned driver records the returned Response separately from SDK
// events. Do not invent Success/Error events to fit the older F9 envelope.
func behaviorSourceInvocation(raw json.RawMessage, id string) bool {
	var o struct {
		Version     string `json:"version"`
		ID          string `json:"probe_id"`
		Policy      string `json:"application_policy"`
		Ledger      string `json:"real_ledger_semantics"`
		Invocations []struct {
			ID      string  `json:"probe_id"`
			Step    int     `json:"step"`
			Success *bool   `json:"success"`
			Status  *int    `json:"status"`
			Payload *string `json:"payload"`
			Message *string `json:"message"`
			Writes  *int    `json:"write_attempts"`
			Applied *int    `json:"applied_stub_writes"`
			Apply   *bool   `json:"apply_writes_model"`
			Matched *bool   `json:"matched"`
			Events  []struct {
				Operation string `json:"operation"`
				Applied   bool   `json:"applied"`
				Error     string `json:"error"`
			} `json:"events"`
		} `json:"invocations"`
	}
	if json.Unmarshal(raw, &o) != nil || o.Version != "source-invocation-observation/1.0" || o.ID != id || o.Ledger != "UNVERIFIED_NOT_A_CHAIN_OR_SDK_PERSISTENCE_PROOF" || len(o.Invocations) < 1 || len(o.Invocations) > 2 {
		return false
	}
	apply := o.Policy == "APPLY_SUCCESSFUL_WRITES_TO_ISOLATED_MAP"
	if !apply && o.Policy != "RETURN_ONLY_NO_APPLICATION" {
		return false
	}
	for index, row := range o.Invocations {
		if row.ID != id || row.Step != index || row.Success == nil || row.Status == nil || row.Payload == nil || row.Message == nil || row.Writes == nil || row.Applied == nil || row.Apply == nil || row.Matched == nil || !*row.Matched || *row.Apply != apply || (*row.Status != 0 && *row.Status != 1) || *row.Success != (*row.Status == 0) || len(row.Events) > 8 {
			return false
		}
		writes, applied := 0, 0
		for _, event := range row.Events {
			switch event.Operation {
			case "GetArgs", "GetState", "GetSenderPk", "GetSenderOrgId", "Log", "Infof":
				if event.Applied {
					return false
				}
			case "PutState":
				writes++
				if event.Applied {
					if !apply || event.Error != "" {
						return false
					}
					applied++
				}
			default:
				return false
			}
		}
		if writes != *row.Writes || applied != *row.Applied {
			return false
		}
		// Dispatch can reject an unknown method before calling the SDK subset.
		if len(row.Events) == 0 && *row.Success {
			return false
		}
	}
	return true
}
