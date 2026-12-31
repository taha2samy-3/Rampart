package connectors

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"rampart/internal/domain"
)

var (
	_ domain.TicketFinder   = (*GrpcTracker)(nil)
	_ domain.TicketAssigner = (*GrpcTracker)(nil)
)

// notedFindings is how many findings a comment names. Many can be linked to one ticket.
const notedFindings = 20

// FindTicket finds a ticket that is on the platform already, and says whether it is closed there. Only the container knows which projects this
// connection works with, so one without this call finds nothing: PollStates would read every ticket that the token reaches, and Rampart would
// close it one day.
func (g *GrpcTracker) FindTicket(ctx context.Context, text string) (domain.FoundTicket, error) {
	res, err := g.client.FindTicket(ctx, g.targetContext(), text, g.places())
	if err := screenErr(err, res.GetError()); err != nil {
		return domain.FoundTicket{}, err
	}
	if !res.GetFound() {
		if why := screenText(res.GetReason()); why != "" {
			return domain.FoundTicket{}, fmt.Errorf("%w: %s", domain.ErrTicketNotFound, why)
		}
		return domain.FoundTicket{}, domain.ErrTicketNotFound
	}
	out := domain.FoundTicket{Ref: strings.TrimSpace(res.GetTicketId()), URL: webLink(res.GetTicketUrl()), Title: screenText(res.GetTitle())}
	if out.Ref == "" || len(out.Ref) > domain.MaxMappingValue {
		return domain.FoundTicket{}, domain.ErrTicketNotFound
	}
	seen, err := g.ReadTickets(ctx, []domain.TicketKey{{Ref: out.Ref}})
	if errors.Is(err, domain.ErrTrackerCannot) {
		return out, nil // it cannot say how a ticket is, and then nobody asks it later either
	}
	if err != nil {
		return domain.FoundTicket{}, err
	}
	if len(seen) == 0 || seen[0].Missing {
		return domain.FoundTicket{}, domain.ErrTicketNotFound
	}
	s := seen[0]
	if s.NewRef != "" {
		out.Ref = s.NewRef
	}
	if s.URL != "" {
		out.URL = s.URL
	}
	out.PlatformID, out.Closed, out.Status = s.PlatformID, s.Phase == domain.SeenDone, s.Status
	return out, nil
}

// LinkNote tells the people of the platform that Rampart follows their ticket now, and what it will do to it.
func (g *GrpcTracker) LinkNote(findings []*domain.Finding) string {
	var b strings.Builder
	b.WriteString("This ticket was linked in Rampart. Rampart closes it when all of this is fixed, and opens it again when it comes back:\n")
	for i, f := range findings {
		if i == notedFindings {
			fmt.Fprintf(&b, "\n- and %d more", len(findings)-i)
			break
		}
		fmt.Fprintf(&b, "\n- %s", ticketText(f).Title)
		if link := findingLink(g.publicURL, g.tenantSlug, f); link != "" {
			b.WriteString(" " + link)
		}
	}
	return b.String()
}

// AssignTicket gives a ticket to a member, or to nobody. What was chosen for the person on the screen counts before the address.
func (g *GrpcTracker) AssignTicket(ctx context.Context, ref, email string) (domain.TicketAssignment, error) {
	account := ""
	if email != "" {
		var chosen bool
		if account, chosen = g.mappings[domain.MapPerson][domain.MappingKey(domain.MapPerson, email)]; chosen && account == "" {
			return domain.TicketAssignment{Why: "On the page of this connection it says that this person has no account there."}, nil
		}
	}
	res, err := g.client.Assign(ctx, g.targetContext(), ref, email, account)
	if err := screenErr(err, res.GetError()); err != nil {
		return domain.TicketAssignment{}, err
	}
	out := domain.TicketAssignment{Assigned: res.GetAssigned(), Name: screenText(res.GetAssigneeName())}
	if !out.Assigned {
		if out.Why = screenText(res.GetReason()); out.Why == "" {
			out.Why = "The tracker did not say why."
		}
	}
	return out, nil
}
