package audit

import "testing"

func TestTransferReviewContextPreservesFactsAndEveryCandidate(t *testing.T) {
	s := transferFixture(t, transferTestSource(false, false))
	s.qualityFacts = buildSourceFacts(s)
	tr := s.qualityFacts.Transfers[0]
	f := Finding{Category: "CM-G05", Evidence: tr.Evidence}
	before := string(JSON(s.qualityFacts))
	view, p := transferBranchReviewInput(s, []CandidateRecord{{ID: "candidate-0001", Draft: f}, {ID: "candidate-0002", Draft: f}, {ID: "candidate-0001", Draft: f}})
	if len(p) != 1 || len(p[0].CandidateIDs) != 2 || p[0].CandidateIDs[0] != "candidate-0001" || p[0].CandidateIDs[1] != "candidate-0002" {
		t.Fatal(p)
	}
	if len(view.Transfers) != 1 || len(view.Transfers[0].Cases) != 0 || len(s.qualityFacts.Transfers[0].Cases) == 0 || before != string(JSON(s.qualityFacts)) {
		t.Fatal("model view changed host facts")
	}
	if len(JSON(view))+len(JSON(p)) >= len(JSON(s.qualityFacts))+len(JSON(transferBranchPackets(s, []CandidateRecord{{ID: "candidate-0001", Draft: f}}))) {
		t.Fatal("context did not shrink")
	}
	// The original kernel still validates a held-out 32-bit overflow example.
	r := s.qualityFacts.Transfers[0].kernel.evaluate(32, "100", "2147483642", "10", false)
	if !r.Allows || !r.Wrap || r.ToAfter != "-2147483644" {
		t.Fatal(r)
	}
	plain, empty := transferBranchReviewInput(s, nil)
	if len(empty) != 0 || plain != s.qualityFacts || before != string(JSON(plain)) {
		t.Fatal("unrelated context changed")
	}
}
