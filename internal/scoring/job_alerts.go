package scoring

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

// maxNamed is how many tools a message names. The count is of all.
const maxNamed = 20

// announceTasks tells every tenant for which a scheduled task keeps failing, or works again (D267).
func announceTasks(ctx context.Context, sc *Scorer, sys store.Store, log *slog.Logger) {
	al, ok := sys.(store.JobAlerts)
	if !ok {
		return
	}
	tenants, err := al.TenantsWithTaskNews(ctx)
	if err != nil {
		log.Warn("scheduled tasks: looking for news failed", "error", err)
		return
	}
	for _, t := range tenants {
		if _, err := sc.AnnounceTasks(ctx, t); err != nil {
			log.Warn("scheduled tasks: telling people failed", "tenant", t, "error", err)
		}
	}
}

// AnnounceTasks tells one tenant.
func (s *Scorer) AnnounceTasks(ctx context.Context, tenantID uuid.UUID) (int, error) {
	al, ok := s.store.(store.JobAlerts)
	if !ok {
		return 0, nil
	}
	sent, err := al.AnnounceTasks(ctx, tenantID, taskMessage)
	return s.routeAll(ctx, tenantID, sent, err)
}

// WarnSilentSources tells the tenant about the tools that stopped reporting, each once until it reports again (D267).
func (s *Scorer) WarnSilentSources(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error) {
	al, ok := s.store.(store.JobAlerts)
	if !ok {
		return 0, nil
	}
	sent, err := al.WarnSilentSources(ctx, tenantID, now, func(l []domain.SilentSource) *domain.Notification { return silentMessage(l, now) })
	return s.routeAll(ctx, tenantID, sent, err)
}

func (s *Scorer) routeAll(ctx context.Context, tenantID uuid.UUID, sent []*domain.Notification, err error) (int, error) {
	if err != nil {
		return 0, err
	}
	for _, m := range sent {
		if s.router != nil {
			s.logRouteErrors(ctx, tenantID, m, s.router.RouteInAppNotification(ctx, tenantID, m))
		}
	}
	return len(sent), nil
}

func taskMessage(works bool, tasks []domain.TaskNews) *domain.Notification {
	names := make([]string, len(tasks))
	lines := make([]string, len(tasks))
	for i, t := range tasks {
		if names[i] = schedule.Names[t.ID]; names[i] == "" {
			names[i] = t.ID
		}
		why := "The cause is in the server's log."
		if t.Reason == schedule.ReasonDatabase {
			why = "The database did not answer in time."
		}
		lines[i] = fmt.Sprintf("%s: failed %d times in a row. %s", names[i], t.Failures, why)
	}
	n := &domain.Notification{Kind: domain.NotifyTaskFailing, Title: "A scheduled task keeps failing: " + names[0], Body: strings.Join(lines, "\n"), Link: "/jobs?tab=schedule"}
	if len(tasks) > 1 {
		n.Title = fmt.Sprintf("%d scheduled tasks keep failing", len(tasks))
	}
	if works {
		n.Kind, n.Title, n.Body = domain.NotifyTaskRecovered, "A scheduled task works again: "+names[0], ""
		if len(tasks) > 1 {
			n.Title, n.Body = fmt.Sprintf("%d scheduled tasks work again", len(tasks)), strings.Join(names, "\n")
		}
	}
	return n
}

func silentMessage(list []domain.SilentSource, now time.Time) *domain.Notification {
	var lines []string
	for _, x := range list[:min(len(list), maxNamed)] {
		days := int(now.Sub(x.LastReportAt).Hours() / 24)
		lines = append(lines, fmt.Sprintf("%s on %s: the last report was %d %s ago, on %s. The source %s allows %d.",
			x.Tool, x.ApplicationName, days, plural(days, "day", "days"), x.LastReportAt.UTC().Format("2 January 2006"), x.Source, x.Days))
	}
	if more := len(list) - maxNamed; more > 0 {
		lines = append(lines, fmt.Sprintf("And %d more.", more))
	}
	n := &domain.Notification{Kind: domain.NotifySourceSilent, Title: fmt.Sprintf("%s stopped reporting on %s", list[0].Tool, list[0].ApplicationName),
		Body: strings.Join(lines, "\n"), Link: "/applications/" + list[0].ApplicationID.String(), CreatedAt: now}
	if len(list) > 1 {
		n.Title, n.Link = fmt.Sprintf("%d scanners stopped reporting", len(list)), "/ingestion"
	}
	return n
}
