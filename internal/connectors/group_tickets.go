package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

// GroupTicketStore is what the group half of the ticket sweeper needs (docs/16 D90).
type GroupTicketStore interface {
	TicketStore
	store.GroupTicketOutbox
	GetFindingGroup(ctx context.Context, tenantID, id uuid.UUID) (*domain.FindingGroup, error)
	ListGroupFindings(ctx context.Context, tenantID, groupID uuid.UUID) ([]uuid.UUID, error)
}

// maxGroupTicketLines is how many members the ticket body lists; the rest are counted.
const maxGroupTicketLines = 50

// GroupIssue builds the finding a tracker turns into the group's ticket. Its ID is the group's, so the label the
// retry searches for (FindingLabel) names the group, never one member that may have its own ticket. Severity is the
// worst of the members; the description lists them, worst first.
func GroupIssue(g *domain.FindingGroup, members []*domain.Finding) *domain.Finding {
	sort.SliceStable(members, func(i, j int) bool {
		if members[i].Severity.Rank() != members[j].Severity.Rank() {
			return members[i].Severity.Rank() > members[j].Severity.Rank()
		}
		return members[i].RiskScore > members[j].RiskScore
	})
	lead := *members[0]
	lead.ID = g.ID
	lead.Title = fmt.Sprintf("%s (%d findings)", g.Name, len(members))
	lead.Notice = groupNotice
	lead.RuleID = ""
	lead.Location = domain.Location{}
	var b strings.Builder
	if g.Description != "" {
		b.WriteString(g.Description)
		b.WriteString("\n\n")
	}
	for i, m := range members {
		if i == maxGroupTicketLines {
			fmt.Fprintf(&b, "... and %d more\n", len(members)-maxGroupTicketLines)
			break
		}
		where := m.Location.PrimaryPath()
		if where != "" {
			where = " (" + truncateRunes(where, 200) + ")"
		}
		fmt.Fprintf(&b, "- [%s] %s%s, finding %s\n", strings.ToUpper(string(m.Severity)), truncateRunes(m.Title, 200), where, m.ID)
	}
	lead.Description = b.String()
	return &lead
}

// ProcessGroupTickets opens the group tickets that were requested (POST /groups/{id}/ticket). As for single
// tickets, the tracker is called outside any transaction, a retry first looks for the issue by its label, and a
// failure is retried with backoff until MaxTicketAttempts.
func ProcessGroupTickets(ctx context.Context, st GroupTicketStore, tr domain.TrackerResolver, now time.Time, log *slog.Logger) (opened, failed int) {
	p := NewTicketing(st, tr, log).newPass(now)
	return p.groupTickets(ctx, st)
}

func (p *ticketPass) groupTickets(ctx context.Context, st GroupTicketStore) (opened, failed int) {
	now, log := p.now, p.log
	pending, err := st.ListPendingGroupTickets(ctx, now, ticketBatch)
	if err != nil {
		log.Warn("group tickets: listing the pending ones failed", "error", err)
		schedule.Fail(ctx, err)
		return 0, 0
	}
	for _, w := range pending {
		if ctx.Err() != nil {
			return
		}
		var s *ticketSession
		giveUp := func(err error, fatal bool) {
			failed++
			done := fatal || w.Attempts+1 >= MaxTicketAttempts
			msg := SanitizeTrackerError(err)
			if s != nil {
				msg = s.sanitizeErr(err)
			}
			if serr := st.RetryGroupTicket(ctx, w.TenantID, w.GroupID, msg, now.Add(ticketBackoff(w.Attempts+1)), done); serr != nil {
				log.Warn("group tickets: recording the failure failed", "error", serr)
			}
		}
		g, err := st.GetFindingGroup(ctx, w.TenantID, w.GroupID)
		if err != nil || g == nil {
			continue // the group was deleted: its reservation went with it
		}
		ids, err := st.ListGroupFindings(ctx, w.TenantID, w.GroupID)
		if err != nil {
			giveUp(err, false)
			continue
		}
		var members []*domain.Finding
		readFailed := false
		for _, id := range ids {
			f, _, ferr := st.GetFinding(ctx, w.TenantID, id)
			if ferr != nil && !errors.Is(ferr, store.ErrNotFound) {
				giveUp(ferr, false)
				readFailed = true
				break
			}
			if ferr == nil && f != nil && f.State.IsActive() {
				members = append(members, f)
			}
		}
		if readFailed {
			continue
		}
		if len(members) == 0 {
			giveUp(fmt.Errorf("the group has no open findings"), true)
			continue
		}
		s = p.session(ctx, w.TenantID)
		if s.stopped {
			continue // it waits with the tracker and loses no attempt
		}
		if s.tracker == nil {
			giveUp(fmt.Errorf("no tracker is configured"), true)
			continue
		}
		issue := GroupIssue(g, members)
		var ref, url string
		if w.Called {
			if ref, url, err = s.tracker.FindIssueByLabel(ctx, FindingLabel(g.ID)); err != nil {
				if errors.Is(err, domain.ErrTrackerCannot) {
					giveUp(errors.New("manual reconciliation required: tracker does not support label lookup"), true)
					continue
				}
				if s.blame(ctx, err) {
					giveUp(fmt.Errorf("checking for an existing issue failed: %w", err), final(err))
				}
				continue
			}
		}
		if ref == "" {
			appName := "several applications"
			if g.ApplicationID != nil {
				appName = p.appName(ctx, w.TenantID, *g.ApplicationID)
			}
			if claimer, ok := st.(interface {
				MarkGroupTicketCalledOnce(ctx context.Context, tenantID, groupID uuid.UUID, at time.Time) (bool, error)
			}); ok {
				claimed, cerr := claimer.MarkGroupTicketCalledOnce(ctx, w.TenantID, w.GroupID, now)
				if cerr != nil {
					log.Warn("group tickets: recording the call failed; it is made later", "error", cerr)
					continue
				}
				if !claimed {
					continue // another concurrent pass already claimed this create attempt
				}
			} else if err := st.MarkGroupTicketCalled(ctx, w.TenantID, w.GroupID, now); err != nil {
				log.Warn("group tickets: recording the call failed; it is made later", "error", err)
				continue
			}
			if ref, url, err = s.tracker.CreateIssue(ctx, issue, appName); err != nil {
				if s.blameCreate(ctx, err) {
					giveUp(err, final(err))
				}
				continue
			}
			s.worked(ctx, true)
		}
		s.worked(ctx, false)
		if err := st.CompleteGroupTicket(ctx, w.TenantID, w.GroupID, s.name, ref, url); err != nil {
			log.Error("group tickets: the ticket was opened but could not be recorded", "tenant", w.TenantID, "group", w.GroupID, "ticket", ref, "error", err)
			continue
		}
		opened++
		to, _ := json.Marshal(map[string]string{"action": "create_ticket", "status": "created", "group_id": g.ID.String(), "ticket_id": ref, "url": url, "connector": s.name})
		events := make([]*domain.FindingEvent, 0, len(members))
		for _, m := range members {
			events = append(events, &domain.FindingEvent{
				ID: domain.NewID(), FindingID: m.ID, At: now, Actor: "system:policy", Type: "ticket_created",
				Note: fmt.Sprintf("Ticket %s opened for group %q", ref, g.Name), To: to,
			})
		}
		_ = st.RecordFindingEvents(ctx, w.TenantID, events)
	}
	return
}
