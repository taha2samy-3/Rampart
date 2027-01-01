package workflow

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// Router sends a notification through the connectors whose routing takes it.
type Router interface {
	RoutePolicyNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification, severity, appName string, connectors []string) []error
}

// SetNotificationRouter lets the service tell people outside the app what waits for them (D251).
func (s *Service) SetNotificationRouter(r Router) { s.router = r }

// announceAsked tells the tenant that a risk acceptance waits for a decision. It is called after the request was stored, so
// nobody is told of one that was not. A message that cannot be sent does not undo the request.
func (s *Service) announceAsked(ctx context.Context, ra *domain.RiskAcceptance) {
	severity, app := s.about(ctx, ra)
	who := strings.TrimPrefix(ra.Requester, "user:")
	title := fmt.Sprintf("%s asks to accept the risk of %s", who, countOf(len(ra.FindingIDs)))
	if ra.ExceptionRef != "" {
		title = fmt.Sprintf("The exception %s asks to accept the risk of %s", ra.ExceptionRef, countOf(len(ra.FindingIDs)))
	}
	if app != "" {
		title += " in " + app
	}
	s.send(ctx, ra.TenantID, &domain.Notification{Kind: domain.NotifyAcceptanceAsked, Title: title,
		Body: ra.Justification + ". Until " + ra.ExpiresAt.UTC().Format("2006-01-02") + ". It waits for somebody to approve or reject it.",
		Link: acceptanceLink(ra)}, severity, app)
}

// announceEnded tells the tenant that an acceptance ended and what happened to its findings.
func (s *Service) announceEnded(ctx context.Context, ra *domain.RiskAcceptance) {
	body := "Its findings stay accepted; look at them again."
	if ra.OnExpiry == domain.OnExpiryReactivate {
		body = "Its findings are back in the queue."
	}
	severity, app := s.about(ctx, ra)
	s.send(ctx, ra.TenantID, &domain.Notification{Kind: domain.NotifyAcceptanceEnded, Title: "A risk acceptance ended",
		Body: ra.Justification + ". " + body, Link: acceptanceLink(ra)}, severity, app)
}

// tellRequester tells the person who asked what somebody else decided. It is for them alone, so it goes to no connector.
func (s *Service) tellRequester(ctx context.Context, ra *domain.RiskAcceptance, by, reason string) {
	email, isUser := strings.CutPrefix(ra.Requester, "user:")
	if !isUser || !strings.Contains(email, "@") || strings.EqualFold(ra.Requester, by) {
		return // a token has no list to read, and nobody needs to be told what they did themselves
	}
	body := ra.Justification + "."
	if reason != "" {
		body += " Reason: " + reason
	}
	s.keep(ctx, ra.TenantID, &domain.Notification{Kind: domain.NotifyAcceptanceDecided, Recipient: domain.NotificationRecipient(email),
		Title: fmt.Sprintf("Your risk acceptance was %s by %s", ra.Status, strings.TrimPrefix(by, "user:")), Body: body, Link: acceptanceLink(ra)})
}

// send keeps a notification for the tenant and gives it to the connectors whose routing takes it.
func (s *Service) send(ctx context.Context, tenantID uuid.UUID, n *domain.Notification, severity, app string) {
	s.keep(ctx, tenantID, n)
	if s.router == nil {
		return
	}
	for _, err := range s.router.RoutePolicyNotification(ctx, tenantID, n, severity, app, nil) {
		slog.WarnContext(ctx, "a message about a risk acceptance was not sent", "kind", n.Kind, "tenant", tenantID, "error", err)
	}
}

func (s *Service) keep(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) {
	n.ID, n.TenantID, n.CreatedAt = domain.NewID(), tenantID, s.now()
	st, ok := s.store.(store.Notifications)
	if !ok {
		return
	}
	if err := st.CreateNotification(ctx, tenantID, n); err != nil {
		slog.WarnContext(ctx, "a notification about a risk acceptance was not stored", "kind", n.Kind, "tenant", tenantID, "error", err)
	}
}

// about returns the highest severity of the findings of an acceptance, and the name of their application when they are all of
// one. Without a known severity it is medium, as for every notification that has none.
func (s *Service) about(ctx context.Context, ra *domain.RiskAcceptance) (severity, app string) {
	highest := domain.SeverityUnknown
	apps := map[uuid.UUID]bool{}
	for _, id := range ra.FindingIDs {
		f, _, err := s.store.GetFinding(ctx, ra.TenantID, id)
		if err != nil || f == nil {
			continue
		}
		if f.Severity.Rank() > highest.Rank() {
			highest = f.Severity
		}
		apps[f.ApplicationID] = true
	}
	if highest.Rank() == 0 {
		highest = domain.SeverityMedium
	}
	if len(apps) == 1 {
		for id := range apps {
			if a, err := s.store.GetApplication(ctx, ra.TenantID, id); err == nil && a != nil {
				app = a.Name
			}
		}
	}
	return strings.ToLower(string(highest)), app
}

func countOf(n int) string {
	if n == 1 {
		return "1 finding"
	}
	return fmt.Sprintf("%d findings", n)
}

func acceptanceLink(ra *domain.RiskAcceptance) string { return "/workflow?sel=" + ra.ID.String() }
