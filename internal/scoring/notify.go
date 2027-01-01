package scoring

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// WarnWindow is how long before its deadline a finding is announced (docs/06: beforeBreach).
const WarnWindow = 24 * time.Hour

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func findingsLink(q string) string { return "/findings?q=" + url.QueryEscape(q) }

func (s *Scorer) logRouteErrors(ctx context.Context, tenantID uuid.UUID, notif *domain.Notification, errs []error) {
	if notif == nil {
		return
	}
	for _, err := range errs {
		if err != nil {
			slog.WarnContext(ctx, "notification routing failed", "tenant", tenantID, "kind", notif.Kind, "err", err)
		}
	}
}

func (s *Scorer) breachNotification(n int, now time.Time) *domain.Notification {
	title := fmt.Sprintf("%d %s passed their deadline", n, plural(n, "finding", "findings"))
	if n == 1 {
		title = "A finding passed its deadline"
	}
	return &domain.Notification{Kind: domain.NotifySLABreached, Title: title, Link: findingsLink("sla:breached"), CreatedAt: now}
}

// notifyBreaches routes an already-persisted breach notification to external connectors.
func (s *Scorer) notifyBreaches(ctx context.Context, tenantID uuid.UUID, notif *domain.Notification) {
	if notif == nil || s.router == nil {
		return
	}
	s.logRouteErrors(ctx, tenantID, notif, s.router.RouteInAppNotification(ctx, tenantID, notif))
}

func dueSoonNotification(due []domain.DueSoon, now time.Time) *domain.Notification {
	title := fmt.Sprintf("%d findings are due within a day", len(due))
	body := ""
	if len(due) == 1 {
		title = "A finding is due within a day"
		body = due[0].Title
	} else {
		var names []string
		for i, d := range due {
			if i == 3 {
				break
			}
			names = append(names, d.Title)
		}
		body = strings.Join(names, "; ")
	}
	return &domain.Notification{Kind: domain.NotifySLADueSoon, Title: title, Body: body, Link: findingsLink("sla:due:1d"), CreatedAt: now}
}

// WarnDueSoon announces the findings whose deadline falls within WarnWindow, once each. It returns how many.
func (s *Scorer) WarnDueSoon(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error) {
	nt, ok := s.store.(store.Notifications)
	if !ok {
		return 0, nil
	}
	if tx, ok := s.store.(interface {
		WarnSLADueSoonTx(ctx context.Context, tenantID uuid.UUID, now time.Time, within time.Duration, build func([]domain.DueSoon) *domain.Notification) ([]domain.DueSoon, *domain.Notification, error)
	}); ok {
		due, notif, err := tx.WarnSLADueSoonTx(ctx, tenantID, now, WarnWindow, func(list []domain.DueSoon) *domain.Notification {
			return dueSoonNotification(list, now)
		})
		if err != nil {
			return 0, err
		}
		if notif != nil && s.router != nil {
			s.logRouteErrors(ctx, tenantID, notif, s.router.RouteInAppNotification(ctx, tenantID, notif))
		}
		return len(due), nil
	}
	due, err := nt.WarnSLADueSoon(ctx, tenantID, now, WarnWindow)
	if err != nil || len(due) == 0 {
		return 0, err
	}
	notif := dueSoonNotification(due, now)
	if err = nt.CreateNotification(ctx, tenantID, notif); err != nil {
		slog.WarnContext(ctx, "creating due-soon notification failed", "tenant", tenantID, "kind", notif.Kind, "err", err)
		return len(due), err
	}
	if s.router != nil {
		s.logRouteErrors(ctx, tenantID, notif, s.router.RouteInAppNotification(ctx, tenantID, notif))
	}
	return len(due), nil
}

func expiringAcceptanceNotification(e domain.ExpiringAcceptance, now time.Time) *domain.Notification {
	title := fmt.Sprintf("A risk acceptance ends in %d %s", e.DaysLeft, plural(e.DaysLeft, "day", "days"))
	body := fmt.Sprintf("%s. Owner: %s. %d %s will return to the queue.", e.Justification, strings.TrimPrefix(e.Owner, "user:"), e.Findings, plural(e.Findings, "finding", "findings"))
	return &domain.Notification{Kind: domain.NotifyAcceptanceEnding, Title: title, Body: body, Link: "/workflow?sel=" + e.ID.String(), CreatedAt: now}
}

// WarnExpiringAcceptances announces the risk acceptances that end in 14 days, then in 1 day.
func (s *Scorer) WarnExpiringAcceptances(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error) {
	nt, ok := s.store.(store.Notifications)
	if !ok {
		return 0, nil
	}
	if tx, ok := s.store.(interface {
		WarnExpiringAcceptancesTx(ctx context.Context, tenantID uuid.UUID, now time.Time, build func(domain.ExpiringAcceptance) *domain.Notification) ([]domain.ExpiringAcceptance, []*domain.Notification, error)
	}); ok {
		list, notifs, err := tx.WarnExpiringAcceptancesTx(ctx, tenantID, now, func(e domain.ExpiringAcceptance) *domain.Notification {
			return expiringAcceptanceNotification(e, now)
		})
		if err != nil {
			return 0, err
		}
		if s.router != nil {
			for _, notif := range notifs {
				s.logRouteErrors(ctx, tenantID, notif, s.router.RouteInAppNotification(ctx, tenantID, notif))
			}
		}
		return len(list), nil
	}
	list, err := nt.WarnExpiringAcceptances(ctx, tenantID, now)
	for _, e := range list {
		notif := expiringAcceptanceNotification(e, now)
		if cerr := nt.CreateNotification(ctx, tenantID, notif); cerr != nil {
			slog.WarnContext(ctx, "creating expiring-acceptance notification failed", "tenant", tenantID, "kind", notif.Kind, "err", cerr)
			if err == nil {
				err = cerr
			}
			continue
		}
		if s.router != nil {
			s.logRouteErrors(ctx, tenantID, notif, s.router.RouteInAppNotification(ctx, tenantID, notif))
		}
	}
	return len(list), err
}

// WarnExpiringAttestations announces the attestations of manual controls that end in 14 days, then in 1 day. One
// message for the sweep's finds, so a tenant with many controls gets one, not one each. The store writes it in the
// same transaction as the "announced" marker, so a reminder is never marked sent without being written.
func (s *Scorer) WarnExpiringAttestations(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error) {
	nt, ok := s.store.(store.Notifications)
	if !ok {
		return 0, nil
	}
	list, notif, err := nt.WarnExpiringAttestations(ctx, tenantID, now, func(list []domain.ExpiringAttestation) *domain.Notification {
		soonest := list[0].DaysLeft
		lines := make([]string, 0, len(list))
		for _, e := range list {
			soonest = min(soonest, e.DaysLeft)
			where := ""
			if e.Application != "" {
				where = " (" + e.Application + ")"
			}
			lines = append(lines, fmt.Sprintf("%s / %s%s: ends %s. Owner: %s.", e.FrameworkID, e.ControlID, where, e.ExpiresAt.UTC().Format("2 Jan 2006"), strings.TrimPrefix(e.Owner, "user:")))
		}
		title := fmt.Sprintf("%d %s within 14 days", len(list), plural(len(list), "attestation ends", "attestations end"))
		if soonest <= 1 {
			title = fmt.Sprintf("%d %s within 1 day", len(list), plural(len(list), "attestation ends", "attestations end"))
			for _, e := range list {
				if e.DaysLeft > 1 {
					title = fmt.Sprintf("%d %s within 14 days, the soonest within 1 day", len(list), plural(len(list), "attestation ends", "attestations end"))
					break
				}
			}
		}
		return &domain.Notification{Kind: domain.NotifyAttestationEnding, Title: title, Body: strings.Join(lines, "\n"), Link: "/compliance", CreatedAt: now}
	})
	if notif != nil && s.router != nil {
		s.logRouteErrors(ctx, tenantID, notif, s.router.RouteInAppNotification(ctx, tenantID, notif))
	}
	return len(list), err
}

// AnnounceCampaigns tells the tenant about its campaigns: one that started, one that ends within 7 days, then within 1 day, and one that is
// late (D240). Each once.
func (s *Scorer) AnnounceCampaigns(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error) {
	cs, ok := s.store.(store.Campaigns)
	if !ok {
		return 0, nil
	}
	sent, err := cs.AnnounceCampaigns(ctx, tenantID, now, func(n domain.CampaignNotice) *domain.Notification {
		return campaignMessage(n, now)
	})
	if s.router != nil && err == nil {
		for _, m := range sent {
			s.logRouteErrors(ctx, tenantID, m, s.router.RouteInAppNotification(ctx, tenantID, m))
		}
	}
	return len(sent), err
}

func campaignMessage(n domain.CampaignNotice, now time.Time) *domain.Notification {
	left := n.Group.Progress.Open + n.Group.Progress.InProgress
	title := fmt.Sprintf("The campaign %q ends in %d days", n.Group.Name, n.DaysLeft)
	switch {
	case n.Started:
		title = fmt.Sprintf("A campaign started: %s", n.Group.Name)
	case n.Late:
		title = fmt.Sprintf("The campaign %q is late", n.Group.Name)
	case n.DaysLeft == 1:
		title = fmt.Sprintf("The campaign %q ends tomorrow", n.Group.Name)
	case n.DaysLeft == 0:
		title = fmt.Sprintf("The campaign %q ends today", n.Group.Name)
	}
	day := n.Group.DueOn
	if d, err := time.Parse(time.DateOnly, day); err == nil {
		day = d.Format("2 January 2006")
	}
	body := fmt.Sprintf("%d %s in %d %s to fix by %s.", left, plural(left, "finding", "findings"), n.Applications, plural(n.Applications, "application", "applications"), day)
	if owner := strings.TrimPrefix(n.Group.Owner, "user:"); owner != "" {
		body += " Led by " + owner + "."
	}
	return &domain.Notification{Kind: domain.NotifyCampaign, Title: title, Body: body, Link: "/workflow?tab=groups&sel=" + n.Group.ID.String(), CreatedAt: now}
}

// announceCampaigns tells every tenant that has something to be told.
func announceCampaigns(ctx context.Context, sc *Scorer, sys store.Store, log *slog.Logger) {
	cs, ok := sys.(store.Campaigns)
	if !ok {
		return
	}
	now := time.Now().UTC()
	tenants, err := cs.TenantsWithCampaignNews(ctx, now)
	if err != nil {
		log.Warn("campaigns: looking for news failed", "error", err)
		return
	}
	for _, t := range tenants {
		if _, err := sc.AnnounceCampaigns(ctx, t, now); err != nil {
			log.Warn("campaigns: telling people failed", "tenant", t, "error", err)
		}
	}
}
