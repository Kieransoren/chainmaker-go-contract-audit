package web

import (
	"byns/audit/audit"
	"context"
	"errors"
)

// mockAnchorWithRelated records the missing ancestors before anchoring a revision.
// Only this explicit mock-ledger action may write multiple versions.
func (s *Server) mockAnchorWithRelated(ctx context.Context, report audit.Report) (audit.Receipt, error) {
	ledger := s.ledger()
	visiting, visited := map[string]bool{}, map[string]bool{}
	var order []string
	var visit func(string) error
	visit = func(id string) error {
		if id == "" || visited[id] {
			return nil
		}
		if !audit.ValidID(id) || visiting[id] {
			return errors.New("INVALID_RELATED_REPORTS")
		}
		if len(visiting)+len(visited) >= 64 {
			return errors.New("RELATED_REPORT_LIMIT")
		}
		row := report
		if id != report.ID {
			if _, err := ledger.Query(ctx, id); err == nil {
				visited[id] = true
				return nil
			} else if err.Error() != "NOT_FOUND" {
				return errors.New("MOCK_LEDGER_UNAVAILABLE")
			}
			var err error
			row, _, err = s.Store.Load(id)
			if err != nil {
				return errors.New("RELATED_REPORT_NOT_FOUND")
			}
		}
		visiting[id] = true
		for _, related := range []string{row.Parent, row.Supersedes} {
			if err := visit(related); err != nil {
				return err
			}
		}
		delete(visiting, id)
		visited[id] = true
		order = append(order, id)
		return nil
	}
	if err := visit(report.ID); err != nil {
		return audit.Receipt{}, err
	}
	for _, id := range order[:len(order)-1] {
		receipt, err := audit.Submit(ctx, s.Store, id, ledger)
		if err != nil || receipt.Status != "MOCK_CONFIRMED" {
			return audit.Receipt{}, errors.New("RELATED_REPORT_ANCHOR_FAILED")
		}
	}
	receipt, err := audit.Submit(ctx, s.Store, report.ID, ledger)
	if err != nil {
		return audit.Receipt{}, errors.New("MOCK_ANCHOR_FAILED")
	}
	return receipt, nil
}
