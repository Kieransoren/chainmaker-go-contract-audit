package audit

import "testing"

// Local factual correctness is not positive return-dependence evidence. These
// controls concern template eligibility only, not whole-contract safety.
func TestLocalStringEligibility(t *testing.T) {
	for _, tc := range []struct {
		name, code string
		offer      bool
	}{
		{"pure-return", `package contract;func decorate(body string)string{return body}`, false},
		{"write-current-only", `package contract;var last string;func decorate(body string)string{last=body;return body}`, false},
		{"equal-returns", `package contract;var last string;func decorate(body string)string{if last=="A"{return body};return body}`, false},
		{"contradictory-guard", `package contract;var last string;func decorate(body string)string{if last=="A"{if last=="B"{return last+body}};return body}`, false},
		{"overwritten-entry", `package contract;var last string;func decorate(body string)string{last=body;if last==""{return body};return last+":"+body}`, false},
		{"history-return", `package contract;var last string;func decorate(body string)string{old:=last;last=body;return old+body}`, true},
		{"history-selects-return", `package contract;var last string;func decorate(body string)string{if last=="A"{return "special"};return body}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := localStringFixture(t, tc.code)
			if sourceLocalStringProof(s, f) == nil {
				t.Fatal("control unexpectedly outside symbolic language")
			}
			offered := false
			for _, field := range sourceFieldRegistry242(s, f) {
				offered = offered || field.Kind == "local_string_symbolic_paths"
			}
			if offered != tc.offer {
				t.Fatalf("positive source-field offer=%v want=%v", offered, tc.offer)
			}
		})
	}
}
