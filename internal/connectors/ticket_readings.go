package connectors

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

const (
	// readBatch is how many tickets of a tenant are read in a pass. A pass comes every minute, so this keeps within 3600 calls an hour on a
	// platform that needs one for each ticket.
	readBatch = 60
	// answerBatch is how many people get an answer in a pass.
	answerBatch = 20
	// ticketAcceptance is how long an acceptance that a ticket asks for runs, unless the tenant allows less.
	ticketAcceptance = 90 * 24 * time.Hour
)

// read asks the platform how the tickets are whose turn it is (docs/58, D287). It is the way in which everything comes back, with a webhook or
// without: a webhook only says which ticket to read.
func (s *ticketSession) read(ctx context.Context) int {
	r, can := s.tracker.(domain.TicketReader)
	if s.tracker == nil || s.stopped || s.p.reads == nil {
		return 0
	}
	if !can {
		s.cannotRead(ctx)
		return 0
	}
	due, open, err := s.p.reads.TicketsToRead(ctx, s.tenant, s.name, s.p.now, readBatch)
	if err != nil {
		s.p.log.Warn("tickets: listing the ones to read failed", "tenant", s.tenant, "error", err)
		schedule.FailFor(ctx, s.tenant, err)
		return 0
	}
	if len(due) == 0 {
		return 0
	}
	keys := make([]domain.TicketKey, 0, len(due))
	for _, t := range due {
		keys = append(keys, domain.TicketKey{Ref: t.Ref, PlatformID: t.PlatformID})
	}
	got, err := r.ReadTickets(ctx, keys)
	if errors.Is(err, domain.ErrTrackerCannot) {
		s.cannotRead(ctx)
		return 0
	}
	if err != nil && !s.blame(ctx, err) && len(got) == 0 {
		return 0 // the tracker does not work, and all of them are read when it does
	}
	if err == nil {
		s.checked, s.checkErr = true, nil // it needs the address and the token to be right, as a check does
		s.worked(ctx, false)
	} else {
		s.p.log.Warn("tickets: not all could be read", "tenant", s.tenant, "tracker", s.name, "asked", len(keys), "read", len(got), "error", s.sanitizeErr(err))
	}

	saved, saws := make([]store.SeenTicket, 0, len(due)), make([][]string, 0, len(due))
	read := 0
	for _, t := range due {
		n, saw := t, []string(nil)
		i := slices.IndexFunc(got, func(x domain.TicketSeen) bool { return x.Ref == t.Ref })
		switch {
		case i >= 0:
			n, saw = t.See(got[i], s.p.now)
			read++
		case err != nil:
			continue // omitted from a partial failed read: leave due for retry instead of advancing NextRead
		}
		saved, saws = append(saved, store.SeenTicket{TicketReading: n, Was: t.State, Next: n.NextRead(open, s.p.now)}), append(saws, saw)
	}
	if len(saved) == 0 {
		return 0
	}
	if err := s.p.reads.SaveTicketReadings(ctx, s.tenant, s.name, s.p.now, saved); err != nil {
		s.p.log.Warn("tickets: recording what was read failed; it is read again", "tenant", s.tenant, "error", err)
		schedule.FailFor(ctx, s.tenant, err)
		return 0
	}
	for i, t := range saved {
		for _, what := range saws[i] {
			s.recordSeen(ctx, t.TicketReading, what)
		}
	}
	return read
}

func (s *ticketSession) cannotRead(ctx context.Context) {
	if err := s.p.reads.TrackerCannotRead(ctx, s.tenant, s.name); err != nil {
		s.p.log.Warn("tickets: noting that the tracker cannot read its tickets failed", "tenant", s.tenant, "error", err)
	}
}

// recordSeen writes what a person did to the ticket on the timeline of its findings.
func (s *ticketSession) recordSeen(ctx context.Context, t domain.TicketReading, what string) {
	w := domain.TicketWork{Ref: t.Ref, URL: t.URL, Findings: t.Findings}
	switch what {
	case domain.SawClosed:
		note := fmt.Sprintf("Ticket %s was closed in %s", t.Ref, s.name)
		if t.ClosedBy != "" {
			note += " by " + t.ClosedBy
		}
		if t.Status != "" {
			note += ": " + t.Status
		}
		s.record(ctx, w, "ticket_closed_there", "read_ticket", note)
	case domain.SawReopened:
		s.record(ctx, w, "ticket_reopened_there", "read_ticket", fmt.Sprintf("Ticket %s was opened again in %s", t.Ref, s.name))
	case domain.SawLeft:
		s.record(ctx, w, "ticket_reopened_there", "read_ticket", fmt.Sprintf("Ticket %s was opened again in %s although this finding is closed. Rampart leaves it open", t.Ref, s.name))
		s.notify(ctx, "ticket_question", fmt.Sprintf("Ticket %s was opened again", t.Ref),
			"Its finding is closed in Rampart. If the fault is still there, open the finding again. The ticket is left as it is.", s.link(t))
	case domain.SawMissing:
		s.missingNoted(ctx, w)
	case domain.SawFound:
		s.record(ctx, w, "ticket_found", "read_ticket", fmt.Sprintf("Ticket %s is there again", t.Ref))
	}
}

// link leads to what a person decides about: the finding, or the queue when the ticket has several.
func (s *ticketSession) link(t domain.TicketReading) string {
	if len(t.Findings) == 1 {
		return "/findings?sel=" + t.Findings[0].ID.String()
	}
	return "/ticketing?tab=queue"
}

// answer does what follows from a ticket that a person closed while its finding is open (docs/58 section 3). A ticket never decides about a
// finding: a scan does, or a person in Rampart (D27).
func (s *ticketSession) answer(ctx context.Context) {
	if s.tracker == nil || s.stopped || s.p.reads == nil {
		return
	}
	list, err := s.p.reads.TicketsToAnswer(ctx, s.tenant, s.name, answerBatch)
	if err != nil {
		s.p.log.Warn("tickets: listing the ones to answer failed", "tenant", s.tenant, "error", err)
		schedule.FailFor(ctx, s.tenant, err)
		return
	}
	for _, a := range list {
		if ctx.Err() != nil {
			return
		}
		switch {
		case a.Answer == domain.AnswerRequested:
			s.sendBack(ctx, a, false, refusedBecause(a.Decision))
		case a.Answer == domain.AnswerWaiting && a.SentBack >= domain.MaxSentBack:
			if s.answered(ctx, a, domain.AnswerStopped, "") {
				note := fmt.Sprintf("Ticket %s was closed %d times and scans still report the finding. Rampart does not open it again", a.Ref, a.SentBack+1)
				s.record(ctx, workOf(a), "ticket_stopped", "read_ticket", note)
				s.notify(ctx, "ticket_question", fmt.Sprintf("Ticket %s is closed again and again", a.Ref),
					"Scans still report its finding. Agree on it with whoever closes the ticket, or decide about the finding.", s.link(a.TicketReading))
			}
		case a.Answer == domain.AnswerWaiting:
			s.sendBack(ctx, a, true, "A scan that was made after this ticket was closed still reports the finding.")
		case a.Reason == domain.DoneWontDo:
			s.requestAcceptance(ctx, a)
		default: // a false positive, or not affected
			s.askPerson(ctx, a, "Review the finding and decide.")
		}
	}
}

func workOf(a domain.TicketAnswer) domain.TicketWork {
	return domain.TicketWork{Ref: a.Ref, URL: a.URL, Findings: a.Findings}
}

func (s *ticketSession) answered(ctx context.Context, a domain.TicketAnswer, answer, note string) bool {
	if err := s.p.reads.AnswerTicket(ctx, s.tenant, a.ID, answer, note); err != nil {
		s.p.log.Warn("tickets: recording the answer failed; it is given again", "tenant", s.tenant, "ticket", a.Ref, "error", err)
		return false
	}
	return true
}

// sendBack has the ticket opened again, with a comment that says why. follow does it, and tries until it is done.
func (s *ticketSession) sendBack(ctx context.Context, a domain.TicketAnswer, count bool, why string) {
	if err := s.p.reads.SendTicketBack(ctx, s.tenant, a.ID, why, count); err != nil {
		s.p.log.Warn("tickets: sending a ticket back failed; it is tried again", "tenant", s.tenant, "ticket", a.Ref, "error", err)
	}
}

func refusedBecause(d *domain.RiskAcceptance) string {
	why := "The risk was not accepted in Rampart"
	if d != nil {
		switch d.Status {
		case domain.AcceptanceExpired:
			why = "The acceptance of the risk that was asked for has ended in Rampart"
		case domain.AcceptanceApproved:
			return "The risk was accepted in Rampart, and a finding of this ticket is open again."
		}
		if n := strings.TrimSpace(d.DecisionNote); n != "" {
			why += ": " + truncateRunes(n, 300)
		}
	}
	return strings.TrimSuffix(why, ".") + ". The finding is still open."
}

// closedAs is what a ticket says, for a person.
func closedAs(a domain.TicketAnswer) string {
	by := firstNonEmpty(a.ClosedBy, "somebody")
	return fmt.Sprintf("Ticket %s was closed as %q by %s", a.Ref, truncateRunes(firstNonEmpty(a.Status, strings.ReplaceAll(a.Reason, "_", " ")), 80), truncateRunes(by, 80))
}

func (s *ticketSession) askPerson(ctx context.Context, a domain.TicketAnswer, what string) {
	if !s.answered(ctx, a, domain.AnswerAsked, what) {
		return
	}
	title := "A ticket says a finding is a false positive"
	switch a.Reason {
	case domain.DoneNotAffected:
		title = "A ticket says a finding does not affect you"
	case domain.DoneWontDo:
		title = "A ticket was closed without a fix"
	}
	s.notify(ctx, "ticket_question", title, closedAs(a)+". "+what, s.link(a.TicketReading))
}

// requestAcceptance asks for the risk to be accepted. The tenant's approval decides, as for a request of a person.
func (s *ticketSession) requestAcceptance(ctx context.Context, a domain.TicketAnswer) {
	if a.Decision != nil { // it was asked for, and the answer to the ticket was lost
		s.answered(ctx, a, domain.AnswerRequested, "")
		return
	}
	var open []uuid.UUID
	for _, f := range a.Findings {
		if f.State.IsActive() {
			open = append(open, f.ID)
		}
	}
	if s.p.ask == nil || len(open) == 0 {
		s.askPerson(ctx, a, "Fix the finding or accept its risk.")
		return
	}
	_, err := s.p.ask.Request(ctx, s.tenant, domain.TicketRequester(s.name), domain.RiskAcceptanceRequest{
		FindingIDs: open, Justification: closedAs(a) + ".", ExpiresAt: s.acceptUntil(ctx),
	})
	var refused *domain.TriageError
	switch {
	case errors.As(err, &refused):
		s.askPerson(ctx, a, "An acceptance of the risk could not be asked for: "+refused.Error()+".")
	case err != nil:
		s.p.log.Warn("tickets: asking for an acceptance failed; it is tried again", "tenant", s.tenant, "ticket", a.Ref, "error", err)
		schedule.FailFor(ctx, s.tenant, err)
	default:
		if s.answered(ctx, a, domain.AnswerRequested, "") {
			s.record(ctx, workOf(a), "ticket_answered", "request_acceptance", closedAs(a)+". An acceptance of the risk was asked for")
		}
	}
}

// acceptUntil is when an acceptance that a ticket asks for ends: in 90 days, or sooner when the tenant allows less.
func (s *ticketSession) acceptUntil(ctx context.Context) time.Time {
	d := ticketAcceptance
	if st, ok := s.p.st.(interface {
		GetTenantSettings(ctx context.Context, tenantID uuid.UUID) (domain.TenantSettings, error)
	}); ok {
		if t, err := st.GetTenantSettings(ctx, s.tenant); err == nil && t.RiskAcceptanceMaxDays > 0 {
			// A minute less: the request is checked against a clock that has gone on.
			d = min(d, time.Duration(t.RiskAcceptanceMaxDays)*24*time.Hour-time.Minute)
		}
	}
	return time.Now().UTC().Add(d)
}
