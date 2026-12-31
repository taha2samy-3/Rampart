package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"rampart/internal/domain"
	"rampart/internal/schedule"
	"rampart/internal/store"
	"rampart/internal/telemetry"
)

// Ticket outbox policy (docs/16 D70).
const (
	// MaxTicketAttempts is how many times a ticket is tried before it is given up and a person is told.
	MaxTicketAttempts = 8
	// TicketGrace is how long a reservation waits for a tracker to be configured. A tracker added long after a
	// finding was reserved does not get a ticket for every critical finding there ever was.
	TicketGrace = 24 * time.Hour
	// ticketBatch is how many tickets one pass opens.
	ticketBatch = 50
)

// TicketStore is what the ticket sweeper needs.
type TicketStore interface {
	store.TicketOutbox
	GetFinding(ctx context.Context, tenantID, id uuid.UUID) (*domain.Finding, []*domain.Occurrence, error)
	GetApplication(ctx context.Context, tenantID, id uuid.UUID) (*domain.Application, error)
	RecordFindingEvents(ctx context.Context, tenantID uuid.UUID, events []*domain.FindingEvent) error
}

// ticketBackoff is the wait after the n-th failed attempt: 1, 2, 4 ... minutes, at most six hours.
func ticketBackoff(attempts int) time.Duration {
	d := time.Minute << min(attempts, 9)
	if d > 6*time.Hour {
		d = 6 * time.Hour
	}
	return d
}

// ProcessTickets opens the tickets that are due. A reservation is made in the merge transaction; this is the
// other half, outside any transaction: it calls the tracker once per attempt, records the ticket on success, and
// on failure schedules another attempt. It returns how many tickets were opened and how many attempts failed.
// A failure that belongs to the tracker and not to the ticket counts for neither (D281).
func ProcessTickets(ctx context.Context, st TicketStore, tr domain.TrackerResolver, now time.Time, log *slog.Logger) (opened, failed int) {
	p := NewTicketing(st, tr, log).newPass(now)
	defer p.finish(ctx)
	return p.openTickets(ctx, st)
}

func (p *ticketPass) openTickets(ctx context.Context, st TicketStore) (opened, failed int) {
	now, log := p.now, p.log
	pending, err := st.ListPendingTickets(ctx, now, ticketBatch)
	if err != nil {
		log.Warn("tickets: listing the pending ones failed", "error", err)
		schedule.Fail(ctx, err)
		return 0, 0
	}
	for _, w := range fairly(pending) {
		if ctx.Err() != nil {
			return
		}
		f, _, err := st.GetFinding(ctx, w.TenantID, w.FindingID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			log.Warn("tickets: reading the finding failed; the ticket waits", "finding", w.FindingID, "error", err)
			continue
		}
		s := p.session(ctx, w.TenantID)
		if f == nil || !f.State.IsActive() { // gone, fixed, accepted or decided since: nobody needs a ticket for it
			if w.Called && s.tracker != nil {
				// The answer to an earlier call may have been lost, and then there is a ticket. It is recorded, and the loop closes it.
				if s.stopped {
					continue
				}
				ref, url, ferr := s.tracker.FindIssueByLabel(ctx, FindingLabel(w.FindingID))
				if ferr != nil { // letting go now could leave a ticket open that nobody knows of
					if s.blame(ctx, ferr) {
						_ = st.RetryTicket(ctx, w.TenantID, w.FindingID, SanitizeTrackerError(ferr), now.Add(ticketBackoff(w.Attempts+1)), false)
					}
					continue
				}
				if ref != "" && f == nil { // nothing is left that the ticket could be recorded for
					if cerr := s.tracker.Close(ctx, ref); cerr != nil && !errors.Is(cerr, domain.ErrTrackerCannot) {
						if s.blame(ctx, cerr) {
							_ = st.RetryTicket(ctx, w.TenantID, w.FindingID, SanitizeTrackerError(cerr), now.Add(ticketBackoff(w.Attempts+1)), w.Attempts+1 >= MaxTicketAttempts)
						}
						log.Warn("tickets: the ticket of a deleted finding could not be closed", "tenant", w.TenantID, "ticket", ref, "error", SanitizeTrackerError(cerr))
						continue
					}
				}
				if ref != "" && f != nil {
					if cerr := st.CompleteTicket(ctx, w.TenantID, w.FindingID, s.name, ref, url); cerr != nil {
						log.Error("tickets: a ticket was found but could not be recorded", "tenant", w.TenantID, "finding", w.FindingID, "ticket", ref, "error", cerr)
					}
					continue
				}
			}
			_ = st.SkipTicket(ctx, w.TenantID, w.FindingID, domain.TicketSkipNotOpen)
			continue
		}
		if s.stopped {
			continue // the ticket waits with the tracker and loses no attempt
		}
		if s.tracker == nil {
			if now.Sub(w.Reserved) > TicketGrace {
				_ = st.SkipTicket(ctx, w.TenantID, w.FindingID, "no tracker was configured")
			} else {
				_ = st.DeferTicket(ctx, w.TenantID, w.FindingID, now.Add(10*time.Minute))
			}
			continue
		}
		record := func(ref, url, status, note string) {
			s.worked(ctx, status == "created")
			if err := st.CompleteTicket(ctx, w.TenantID, w.FindingID, s.name, ref, url); err != nil {
				// The ticket exists and its record could not be written: say so loudly. The next attempt finds it by its label.
				log.Error("tickets: the ticket is there but could not be recorded", "tenant", w.TenantID, "finding", w.FindingID, "ticket", ref, "error", err)
				return
			}
			opened++
			to, _ := json.Marshal(map[string]string{"action": "create_ticket", "status": status, "ticket_id": ref, "url": url, "connector": s.name})
			_ = st.RecordFindingEvents(ctx, w.TenantID, []*domain.FindingEvent{{
				ID: domain.NewID(), FindingID: w.FindingID, At: now, Actor: "system:policy", Type: "ticket_created", Note: note, To: to,
			}})
		}

		// D70 B2: before a second call, search for the ticket by its label: the first may have made it.
		if w.Called {
			ref, url, ferr := s.tracker.FindIssueByLabel(ctx, FindingLabel(f.ID))
			if ferr != nil {
				if s.blame(ctx, ferr) {
					failed++
					s.retryTicket(ctx, st, w, fmt.Errorf("checking for existing issue failed: %w", ferr), f)
				}
				continue
			}
			if ref != "" {
				record(ref, url, "linked_existing", fmt.Sprintf("Existing ticket %s linked for this finding", ref))
				continue
			}
		}

		// D90: one ticket per correlation group. A group this finding is in, or another finding with the same correlation key in the same
		// application, already has an open ticket on this tracker: link this finding to it instead of opening a second.
		if co, ok := st.(store.GroupTicketOutbox); ok { // the store reads the key itself: GetFinding does not load it
			if ref, url, cerr := co.CorrelatedTicket(ctx, w.TenantID, w.FindingID, s.name); cerr == nil && ref != "" {
				record(ref, url, "linked_correlated", fmt.Sprintf("Linked to ticket %s, which covers the same issue", ref))
				continue
			}
		}
		if s.capReached(ctx) {
			_ = st.DeferTicket(ctx, w.TenantID, w.FindingID, now.Add(1*time.Hour))
			continue
		}
		if err := st.MarkTicketCalled(ctx, w.TenantID, w.FindingID, now); err != nil {
			log.Warn("tickets: recording the call failed; it is made later", "finding", w.FindingID, "error", err)
			continue
		}
		ref, url, err := s.tracker.CreateIssue(ctx, f, p.appName(ctx, w.TenantID, f.ApplicationID))
		if err != nil {
			telemetry.RecordTicketDispatch(ctx, s.name, "failed")
			if s.blameCreate(ctx, err) {
				failed++
				s.retryTicket(ctx, st, w, err, f)
			}
			continue
		}
		telemetry.RecordTicketDispatch(ctx, s.name, "opened")
		s.created++
		record(ref, url, "created", fmt.Sprintf("Ticket %s opened for this finding", ref))
	}
	return
}

// fairly puts the tickets in an order in which every tenant gets its turn (D70 B3).
func fairly(pending []store.PendingTicket) []store.PendingTicket {
	byTenant := map[uuid.UUID][]store.PendingTicket{}
	var tenants []uuid.UUID
	for _, p := range pending {
		if _, ok := byTenant[p.TenantID]; !ok {
			tenants = append(tenants, p.TenantID)
		}
		byTenant[p.TenantID] = append(byTenant[p.TenantID], p)
	}
	out := make([]store.PendingTicket, 0, len(pending))
	for i := 0; len(out) < len(pending); i++ {
		for _, t := range tenants {
			if i < len(byTenant[t]) {
				out = append(out, byTenant[t][i])
			}
		}
	}
	return out
}

// SanitizeTrackerError keeps what is useful of a tracker error and none of what may be a secret or a finding's text.
func SanitizeTrackerError(err error) string {
	if err == nil {
		return ""
	}
	return truncateRunes(err.Error(), 300)
}

// retryTicket schedules another attempt of a ticket whose failure is its own, or gives it up.
func (s *ticketSession) retryTicket(ctx context.Context, st TicketStore, w store.PendingTicket, err error, f *domain.Finding) {
	fatal := final(err)
	giveUp := fatal || w.Attempts+1 >= MaxTicketAttempts
	msg := SanitizeTrackerError(err)
	if serr := st.RetryTicket(ctx, w.TenantID, w.FindingID, msg, s.p.now.Add(ticketBackoff(w.Attempts+1)), giveUp); serr != nil {
		s.p.log.Warn("tickets: recording the failure failed", "error", serr)
		return
	}
	if !giveUp {
		return
	}
	s.p.log.Warn("tickets: giving up", "tenant", w.TenantID, "finding", w.FindingID, "fatal", fatal, "error", msg)
	to, _ := json.Marshal(map[string]string{"action": "create_ticket", "status": "failed", "fatal": fmt.Sprintf("%t", fatal)})
	_ = st.RecordFindingEvents(ctx, w.TenantID, []*domain.FindingEvent{{
		ID: domain.NewID(), FindingID: w.FindingID, At: s.p.now, Actor: "system:policy", Type: "ticket_failed",
		Note: fmt.Sprintf("A ticket could not be opened: %s", msg), To: to,
	}})
	s.gaveUp = append(s.gaveUp, gaveUpTicket{title: f.Title, link: "/findings?sel=" + w.FindingID.String(), why: msg})
}

// RunTicketSweeper opens due tickets and keeps the opened ones as they should be, every interval. One replica works at a time (an advisory lock).
func RunTicketSweeper(ctx context.Context, st TicketStore, tr domain.TrackerResolver, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	k := NewTicketing(st, tr, log)
	t := schedule.Task{ID: schedule.Tickets, Lock: 0x52414d50_5449434b, Every: interval, Pool: pool, Log: log} // "RAMPTICK"
	t.Loop(ctx, func(ctx context.Context) {
		if r := k.Pass(ctx, time.Now().UTC()); r != (PassResult{}) {
			log.Info("tickets processed", "opened", r.Opened, "closed", r.Closed, "reopened", r.Reopened, "failed", r.Failed)
		}
	})
}

type notificationCreator interface {
	CreateNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) error
}

// StoreTenantNotifier writes an in-app notification to the tenant (docs/16 D45).
type StoreTenantNotifier struct{ S notificationCreator }

// NotifyTenant implements TenantNotifier.
func (n StoreTenantNotifier) NotifyTenant(ctx context.Context, tenantID uuid.UUID, title, body, link string) error {
	return n.S.CreateNotification(ctx, tenantID, &domain.Notification{Kind: "ticket_resolved", Title: title, Body: body, Link: link, CreatedAt: time.Now().UTC()})
}
