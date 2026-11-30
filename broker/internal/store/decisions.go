package store

import (
	"fmt"
	"maps"
	"slices"
	"time"
)

// Approvals, pending rows and cooldowns share one commit record so a process
// exit during a decision cannot leave any subset of the decision applied.
type decisionState struct {
	Approvals []Approval
	Pending   []Pending
	Denies    []deny
}

func (s *Store) writeDecisions(approvals []Approval, pending []Pending, denies []deny) error {
	return s.write(fileDecisions, decisionState{approvals, pending, denies})
}

// ResolvePending validates every selected row and applies the decision in one
// critical section and one atomic replacement. cooldown is zero for approval.
func (s *Store) ResolvePending(ids []string, approvals []Approval, cooldown time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	selected := make(map[string]Pending, len(ids))
	for _, id := range ids {
		selected[id] = Pending{}
	}
	var pending []Pending
	for _, row := range s.pending {
		_, requested := selected[row.ID]
		if !requested || (row.Admin != nil && row.Admin.Status != AdminPending) {
			pending = append(pending, row)
			continue
		}
		selected[row.ID] = row
		if row.Admin != nil {
			row = copyPending(row)
			row.Admin.Status = AdminApproved
			if cooldown > 0 {
				row.Admin.Status = AdminDenied
			}
			pending = append(pending, row)
		}
	}
	for id, row := range selected {
		if row.ID == "" {
			return fmt.Errorf("store: request %q is no longer pending", id)
		}
	}
	nextApprovals := slices.Clone(s.approvals)
	for _, a := range approvals {
		nextApprovals = slices.DeleteFunc(nextApprovals, func(x Approval) bool {
			return x.Project == a.Project && x.Ref == a.Ref && x.Account == a.Account
		})
		nextApprovals = append(nextApprovals, a)
	}
	denies := s.denies
	if cooldown > 0 {
		now := time.Now()
		type key struct{ project, ref string }
		updates := map[key]deny{}
		for row := range maps.Values(selected) {
			if row.DenyKey != "" {
				updates[key{row.Project, row.DenyKey}] = deny{row.Project, row.DenyKey, now.Add(cooldown)}
			}
		}
		denies = nil
		for _, prior := range s.denies {
			if _, replaced := updates[key{prior.Project, prior.Ref}]; !replaced && prior.Until.After(now) {
				denies = append(denies, prior)
			}
		}
		denies = append(denies, slices.Collect(maps.Values(updates))...)
	}
	if len(ids) == 0 && len(approvals) == 0 {
		return nil
	}
	if err := s.writeDecisions(nextApprovals, pending, denies); err != nil {
		return err
	}
	s.approvals, s.pending, s.denies = nextApprovals, pending, denies
	return nil
}

func (s *Store) RevokeApprovals(approvals []Approval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.Clone(s.approvals)
	for _, a := range approvals {
		i := slices.Index(next, a)
		if i < 0 {
			return fmt.Errorf("store: approval changed")
		}
		next = slices.Delete(next, i, i+1)
	}
	if err := s.writeDecisions(next, s.pending, s.denies); err != nil {
		return err
	}
	s.approvals = next
	return nil
}

// ConsumeAdmin removes an approved row and requires durable publication.
// published reports whether memory and the current directory entry have changed.
func (s *Store) ConsumeAdmin(id string) (published bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.Clone(s.pending)
	i := slices.IndexFunc(next, func(row Pending) bool {
		return row.ID == id && row.Admin != nil && row.Admin.Status == AdminApproved
	})
	if i < 0 {
		return false, fmt.Errorf("store: no approved admin request")
	}
	next = slices.Delete(next, i, i+1)
	err = s.writeSnapshot(fileDecisions, decisionState{s.approvals, next, s.denies}, func() {
		s.pending = next
		published = true
	})
	return published, err
}

// AdjustWaiting changes a live count without requiring a disk write. Open
// clears counts after a restart.
func (s *Store) AdjustWaiting(id string, delta int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.pending {
		if s.pending[i].ID == id {
			s.pending[i].Waiting += delta
			return
		}
	}
}
