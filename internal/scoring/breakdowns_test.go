package scoring

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/store"
)

type lookups struct {
	asked [][]string
	feeds *enrich.FeedStore
	err   error
}

func (l *lookups) Lookup(_ context.Context, ids []string) (*enrich.FeedStore, error) {
	l.asked = append(l.asked, ids)
	return l.feeds, l.err
}

type oneApp struct {
	store.Store
	asked int
}

func (s *oneApp) GetApplication(_ context.Context, _, id uuid.UUID) (*domain.Application, error) {
	s.asked++
	return &domain.Application{ID: id, BusinessCriticality: "critical"}, nil
}

// Many scores are explained with one look at the intelligence and one at each application, and as one alone would be.
func TestBreakdowns(t *testing.T) {
	ctx, tenant, app := context.Background(), uuid.New(), uuid.New()
	cve, empty := "CVE-2026-1", ""
	known := &domain.Finding{ID: uuid.New(), ApplicationID: app, Severity: domain.SeverityHigh, VulnerabilityID: &cve}
	code := &domain.Finding{ID: uuid.New(), ApplicationID: app, Severity: domain.SeverityLow}
	blank := &domain.Finding{ID: uuid.New(), ApplicationID: app, Severity: domain.SeverityLow, VulnerabilityID: &empty}
	in := &lookups{feeds: enrich.NewFeedStore()}
	in.feeds.SetKEV(enrich.KEVEntry{CVEID: cve})
	st := &oneApp{}
	s := New(st, in, nil)

	got, err := s.Breakdowns(ctx, tenant, []*domain.Finding{known, code, blank, known})
	if err != nil || len(got) != 3 {
		t.Fatalf("%d explained, %v", len(got), err)
	}
	if len(in.asked) != 1 || !slices.Equal(slices.Compact(in.asked[0]), []string{cve}) || st.asked != 1 {
		t.Errorf("asked %v about vulnerabilities, %d times about the application", in.asked, st.asked)
	}
	if !got[known.ID].HasKEV || got[code.ID].HasKEV {
		t.Error("what is known about the vulnerability does not count")
	}
	alone := s.Explain(ctx, tenant, known, in.feeds, map[uuid.UUID]*domain.Application{})
	if got[known.ID].TotalScore != alone.TotalScore {
		t.Errorf("%d together, %d alone", got[known.ID].TotalScore, alone.TotalScore)
	}

	in.asked = nil
	if _, err := s.Breakdowns(ctx, tenant, []*domain.Finding{code, blank}); err != nil || len(in.asked) != 0 {
		t.Errorf("without a vulnerability: asked %v, %v", in.asked, err)
	}
	in.err = errors.New("no database")
	if _, err := s.Breakdowns(ctx, tenant, []*domain.Finding{known}); !errors.Is(err, in.err) {
		t.Errorf("the error is lost: %v", err)
	}
	if got, err := New(st, nil, nil).Breakdowns(ctx, tenant, []*domain.Finding{known}); err != nil || got[known.ID].HasKEV || got[known.ID].TotalScore == 0 {
		t.Errorf("without intelligence: %+v, %v", got[known.ID], err)
	}
}
