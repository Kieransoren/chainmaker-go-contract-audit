package audit

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestObjectModelProtocol(t *testing.T) {
	policy, _ := parseStoreMapRole("@storemap-role/v2 Origin catalog/publisher catalog/$account")
	finding := Finding{ID: "source", Origin: "RULE", Category: "CM-G06"}
	role := StoreRoleProof{Policy: policy, ObjectInput: &Evidence{Quote: "account"}, Scope: storeRoleScope}
	path := SecurityPath{Entry: "publish", FindingID: finding.ID, Category: finding.Category, Status: storeRolePathMissing,
		Route: []Evidence{{}}, Effects: []Evidence{{}}, StoreRole: &role}
	candidate := map[string]interface{}{"candidate_id": "candidate-0001", "finding": finding, "host_security_paths": []SecurityPath{path},
		"required_claim_facts": []map[string]string{}, "required_transfer_facts": []map[string]string{}}
	input := map[string]interface{}{"candidates": []map[string]interface{}{candidate}, "storemap_role_scope": storeRoleScope,
		"source_facts": &SourceFacts{},
		"storemap_role_policies": map[string]StoreMapRolePolicy{"publish": policy}}
	if ids, order := localPathReviewIDs(input); len(ids) != 1 || order {
		t.Fatalf("owned role path rejected: %v", ids)
	}
	candidate["required_transfer_facts"] = []map[string]string{{"id": "required"}}
	if ids, _ := localPathReviewIDs(input); len(ids) != 0 {
		t.Fatal("typed obligation lost")
	}
	candidate["required_transfer_facts"] = []map[string]string{}
	role.ObjectInput = nil
	if ids, _ := localPathReviewIDs(input); len(ids) != 0 {
		t.Fatal("accepted unbound policy")
	}
	raw, err := json.Marshal(pathResponseFormat(context.WithValue(context.Background(), objectDiscoveryFormatKey{}, []string{"CM-G01", "CM-G06"})))
	if err != nil || !strings.Contains(string(raw), "chainmaker_object_discovery") ||
		strings.Contains(string(raw), "candidate_id") || strings.Contains(string(raw), "minItems") ||
		!strings.Contains(string(raw), "\"enum\":[\"CM-G01\",\"CM-G06\"]") {
		t.Fatalf("unexpected discovery schema: %s, %v", raw, err)
	}
}
