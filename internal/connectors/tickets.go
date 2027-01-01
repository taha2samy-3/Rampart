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
		if s.stopped {
			continue // the ticket waits with the tracker and loses no attempt
		}
		if f == nil || !f.State.IsActive() { // gone, fixed, accepted or decided since: nobody needs a ticket for it
			if w.Called {
				if s.tracker == nil {
					if now.Sub(w.Reserved) > TicketGrace {
						_ = st.RetryTicket(ctx, w.TenantID, w.FindingID, "manual reconciliation required: previously attempted ticket cannot be checked without a configured tracker", now, true)
					} else {
						_ = st.DeferTicket(ctx, w.TenantID, w.FindingID, now.Add(10*time.Minute))
					}
					continue
				}
				// The answer to an earlier call may have been lost, and then there is a ticket. It is recorded, and the loop closes it.
				ref, url, ferr := s.tracker.FindIssueByLabel(ctx, FindingLabel(w.FindingID))
				if ferr != nil { // letting go now could leave a ticket open that nobody knows of
					if errors.Is(ferr, domain.ErrTrackerCannot) {
						_ = st.RetryTicket(ctx, w.TenantID, w.FindingID, "manual reconciliation required: tracker does not support label lookup", now, true)
						log.Warn("tickets: manual reconciliation required for inactive finding", "tenant", w.TenantID, "finding", w.FindingID)
						continue
					}
					if s.blame(ctx, ferr) {
						_ = st.RetryTicket(ctx, w.TenantID, w.FindingID, s.sanitizeErr(ferr), now.Add(ticketBackoff(w.Attempts+1)), false)
					}
					continue
				}
				if ref != "" && f == nil { // nothing is left that the ticket could be recorded for
					if cerr := s.tracker.Close(ctx, ref); cerr != nil && !errors.Is(cerr, domain.ErrTrackerCannot) {
						if s.blame(ctx, cerr) {
							_ = st.RetryTicket(ctx, w.TenantID, w.FindingID, s.sanitizeErr(cerr), now.Add(ticketBackoff(w.Attempts+1)), w.Attempts+1 >= MaxTicketAttempts)
						}
						log.Warn("tickets: the ticket of a deleted finding could not be closed", "tenant", w.TenantID, "ticket", ref, "error", s.sanitizeErr(cerr))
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
		if s.tracker == nil {
			if now.Sub(w.Reserved) > TicketGrace {
				if w.Called {
					_ = st.RetryTicket(ctx, w.TenantID, w.FindingID, "manual reconciliation required: previously attempted ticket cannot be checked without a configured tracker", now, true)
				} else {
					_ = st.SkipTicket(ctx, w.TenantID, w.FindingID, "no tracker was configured")
				}
			} else {
				_ = st.DeferTicket(ctx, w.TenantID, w.FindingID, now.Add(10*time.Minute))
			}
			continue
		}
		record := func(ref, url, status, note string) bool {
			s.worked(ctx, status == "created")
			if err := st.CompleteTicket(ctx, w.TenantID, w.FindingID, s.name, ref, url); err != nil {
				// The ticket exists and its record could not be written: say so loudly. The next attempt finds it by its label.
				log.Error("tickets: the ticket is there but could not be recorded", "tenant", w.TenantID, "finding", w.FindingID, "ticket", ref, "error", err)
				return false
			}
			opened++
			to, _ := json.Marshal(map[string]string{"action": "create_ticket", "status": status, "ticket_id": ref, "url": url, "connector": s.name})
			_ = st.RecordFindingEvents(ctx, w.TenantID, []*domain.FindingEvent{{
				ID: domain.NewID(), FindingID: w.FindingID, At: now, Actor: "system:policy", Type: "ticket_created", Note: note, To: to,
			}})
			return true
		}

		// D70 B2: before a second call, search for the ticket by its label: the first may have made it.
		if w.Called {
			ref, url, ferr := s.tracker.FindIssueByLabel(ctx, FindingLabel(f.ID))
			if ferr != nil {
				if errors.Is(ferr, domain.ErrTrackerCannot) {
					failed++
					s.retryTicketManual(ctx, st, w, "manual reconciliation required: tracker does not support label lookup", f)
					continue
				}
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
			ref, url, cerr := co.CorrelatedTicket(ctx, w.TenantID, w.FindingID, s.name)
			if cerr != nil {
				log.Warn("tickets: checking for a correlated ticket failed; deferring creation", "tenant", w.TenantID, "finding", w.FindingID, "error", cerr)
				_ = st.DeferTicket(ctx, w.TenantID, w.FindingID, now.Add(5*time.Minute))
				continue
			}
			if ref != "" {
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
		if !record(ref, url, "created", fmt.Sprintf("Ticket %s opened for this finding", ref)) {
			s.unrecorded++
		}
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
	return SanitizeTrackerErrorWithSecrets(err)
}

// SanitizeTrackerErrorWithSecrets redacts URL credentials, query strings, and any known binding secrets from err.
func SanitizeTrackerErrorWithSecrets(err error, secretVals ...string) string {
	if err == nil {
		return ""
	}
	msg := domain.SanitizeFeedError(err)
	if len(secretVals) > 0 {
		vals := make([]string, 0, len(secretVals))
		for _, v := range secretVals {
			if t := strings.TrimSpace(v); t != "" {
				vals = append(vals, t)
			}
		}
		sort.Slice(vals, func(i, j int) bool { return len(vals[i]) > len(vals[j]) })
		pairs := make([]string, 0, len(vals)*2)
		for _, v := range vals {
			pairs = append(pairs, v, "[redacted]")
		}
		if len(pairs) > 0 {
			msg = strings.NewReplacer(pairs...).Replace(msg)
		}
	}
	return truncateRunes(msg, 300)
}

func secretValues(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for _, v := range m {
		if t := strings.TrimSpace(v); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func (s *ticketSession) sanitizeErr(err error) string {
	if sv, ok := s.tracker.(interface{ SecretValues() []string }); ok {
		return SanitizeTrackerErrorWithSecrets(err, sv.SecretValues()...)
	}
	return SanitizeTrackerError(err)
}

func (s *ticketSession) retryTicketManual(ctx context.Context, st TicketStore, w store.PendingTicket, msg string, f *domain.Finding) {
	if serr := st.RetryTicket(ctx, w.TenantID, w.FindingID, msg, s.p.now, true); serr != nil {
		s.p.log.Warn("tickets: recording manual reconciliation state failed", "error", serr)
		return
	}
	s.p.log.Warn("tickets: giving up for manual reconciliation", "tenant", w.TenantID, "finding", w.FindingID, "error", msg)
	to, _ := json.Marshal(map[string]string{"action": "create_ticket", "status": "failed", "fatal": "true"})
	_ = st.RecordFindingEvents(ctx, w.TenantID, []*domain.FindingEvent{{
		ID: domain.NewID(), FindingID: w.FindingID, At: s.p.now, Actor: "system:policy", Type: "ticket_failed",
		Note: fmt.Sprintf("A ticket could not be opened: %s", msg), To: to,
	}})
	s.gaveUp = append(s.gaveUp, gaveUpTicket{title: f.Title, link: "/findings?sel=" + w.FindingID.String(), why: msg})
}

// retryTicket schedules another attempt of a ticket whose failure is its own, or gives it up.
func (s *ticketSession) retryTicket(ctx context.Context, st TicketStore, w store.PendingTicket, err error, f *domain.Finding) {
	fatal := final(err)
	giveUp := fatal || w.Attempts+1 >= MaxTicketAttempts
	msg := s.sanitizeErr(err)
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
func RunTicketSweeper(ctx context.Context, st TicketStore, tr domain.TrackerResolver, ask AcceptanceRequester, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	k := NewTicketing(st, tr, log).SetAcceptances(ask)
	t := schedule.Task{ID: schedule.Tickets, Lock: 0x52414d50_5449434b, Every: interval, Pool: pool, Log: log} // "RAMPTICK"
	t.Loop(ctx, func(ctx context.Context) {
		if r := k.Pass(ctx, time.Now().UTC()); r != (PassResult{}) {
			log.Info("tickets processed", "opened", r.Opened, "closed", r.Closed, "reopened", r.Reopened, "failed", r.Failed, "read", r.Read)
		}
	})
}

type notificationCreator interface {
	CreateNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) error
}
