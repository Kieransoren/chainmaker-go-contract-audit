package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const senderAttributeGuardFixture = `func requireWriter() error {
	org, err := sdk.Instance.GetSenderOrgId()
	if err != nil { return err }
	role, err := sdk.Instance.GetSenderRole()
	if err != nil { return err }
	if org != "partners" || role != "WRITER" { return errors.New("restricted") }
	return nil
}
`

func TestR18SenderAttributeAuthority(t *testing.T) {
	const policy = `{"protected_methods":{"refresh":"requireWriter"}}`
	prefix := strings.Split(detectionFixture, "func requireWriter()")[0]
	prefix = strings.Replace(prefix, "PLACE_GUARD",
		`if err := requireWriter(); err != nil { return sdk.Error("restricted") }`, 1)
	const valid = storeRoleSDK + " v2.3.10 " + sdkModule2310Sum + "\n" +
		storeRoleSDK + " v2.3.10/go.mod " + sdkGoMod2310Sum + "\n"
	for _, tt := range []struct {
		name, guard, sum string
		want             int
	}{
		{"reject-either-mismatch", senderAttributeGuardFixture, valid, 2},
		{"reject-both-mismatches", strings.Replace(senderAttributeGuardFixture, " || ", " && ", 1), valid, 0},
		{"unchecked-role-read", strings.Replace(senderAttributeGuardFixture,
			"role, err := sdk.Instance.GetSenderRole()\n\tif err != nil { return err }", "role, err := sdk.Instance.GetSenderRole()", 1), valid, 0},
		{"unchecked-sdk-module", senderAttributeGuardFixture, strings.Replace(valid, sdkGoMod2310Sum, "h1:different", 1), 0},
		{"empty-role", strings.Replace(senderAttributeGuardFixture, `"WRITER"`, `""`, 1), valid, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir, _ := testDetectionSnapshot(t, prefix+tt.guard, policy, "v2.3.10")
			if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte(tt.sum), 0600); err != nil {
				t.Fatal(err)
			}
			s, err := SnapshotDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			var got []AuthorityBinding
			for _, row := range Scan(s).SecurityPaths {
				if row.Status == "AUTHORITY_BOUND_TO_WRITE" {
					got = append(got, row.Authorities...)
					if row.SDKVersion != "v2.3.10" || row.Entry != "refresh" || len(row.Effects) != 1 {
						t.Fatalf("incorrect source effect: %+v", row)
					}
				}
			}
			if len(got) != tt.want {
				t.Fatalf("want %d checked attributes, got %+v", tt.want, got)
			}
			if tt.want == 0 {
				return
			}
			if got[0].IdentityScope != "TRANSACTION_SENDER_ORGANIZATION" || got[0].Authority.Quote != `"partners"` ||
				got[1].IdentityScope != "TRANSACTION_SENDER_ROLE" || got[1].Authority.Quote != `"WRITER"` {
				t.Fatalf("incorrect attribute proof: %+v", got)
			}
			for _, item := range got {
				if item.Kind != senderAttributeMatch || !strings.Contains(item.Decision.Quote, " || ") ||
					ValidateEvidence(s, item.Identity) != nil || ValidateEvidence(s, item.Authority) != nil ||
					ValidateEvidence(s, item.Decision) != nil {
					t.Fatalf("incorrect source binding: %+v", item)
				}
			}
			for _, row := range scan(s, legacyDetectionRulesR17).SecurityPaths {
				if len(row.Authorities) != 0 {
					t.Fatal("historical scan inherited the new attribute checks")
				}
			}
			checkSenderAttributesInScopedReview(t, s)
		})
	}
}

func checkSenderAttributesInScopedReview(t *testing.T, s Snapshot) {
	t.Helper()
	rows := Scan(s).SecurityPaths
	for _, row := range rows {
		if row.Status != "AUTHORITY_BOUND_TO_WRITE" {
			continue
		}
		write := row.Effects[0]
		var raw string
		for _, file := range s.Manifest.Files {
			if file.Path == write.File {
				raw = string(file.Data)
				break
			}
		}
		start := strings.LastIndexByte(raw[:write.Start], '\n') + 1
		end := write.End + strings.IndexByte(raw[write.End:], '\n')
		finding := Finding{Category: "CM-G06", Evidence: Evidence{
			File: write.File, Start: start, End: end, StartLine: write.StartLine, EndLine: write.EndLine,
			Quote: raw[start:end],
		}}
		finding.ID = FindingID(finding)
		candidate := CandidateRecord{ID: "candidate-0001", Original: finding, Draft: finding}
		q := &QualityReport{SecurityPaths: rows, SDK: detectionSDKForSnapshot(s)}
		packet, ok := buildScopedSecurityInput(s, q, candidate, discoveryUnits(s))
		if !ok || len(packet.Paths) != 1 || len(packet.Paths[0].Authorities) != 2 {
			t.Fatal("full-line finding did not receive both checked attributes")
		}
		finding.Evidence.File = "unrelated.go"
		finding.ID = FindingID(finding)
		if len(pathsForFinding(rows, finding)) != 0 {
			t.Fatal("unrelated line received sender-attribute proofs")
		}
		return
	}
	t.Fatal("fixture did not produce an authority path")
}
