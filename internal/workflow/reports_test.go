package workflow

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/report"
	"rampart/internal/risk"
)

type scorer struct {
	ReportScorer
	of    map[uuid.UUID]risk.ScoreBreakdown
	err   error
	asked int
}

func (s *scorer) Breakdowns(_ context.Context, _ uuid.UUID, fs []*domain.Finding) (map[uuid.UUID]risk.ScoreBreakdown, error) {
	s.asked += len(fs)
	return s.of, s.err
}

// Points stand beside a score only when they add up to it.
func TestExplain(t *testing.T) {
	right, stale, unknown := uuid.New(), uuid.New(), uuid.New()
	finding := func(id uuid.UUID, score int) domain.ReportFinding {
		return domain.ReportFinding{ID: id, Score: score, Stored: &domain.Finding{ID: id}}
	}
	d := &report.Data{ReportFacts: domain.ReportFacts{
		Top:          []domain.ReportFinding{finding(right, 700), finding(stale, 400), finding(unknown, 1)},
		Exploited:    []domain.ReportFinding{finding(right, 700)},
		Applications: []domain.ReportApplication{{Findings: []domain.ReportFinding{finding(right, 700), {ID: uuid.New(), Score: 700}}}},
	}}
	b := risk.ScoreBreakdown{BaseSeverity: domain.SeverityHigh, BasePoints: 600, TotalScore: 700, Factors: []risk.Factor{{Name: "INTERNET_FACING", Points: 100}}}
	sc := &scorer{of: map[uuid.UUID]risk.ScoreBreakdown{right: b, stale: b}}
	if err := explain(context.Background(), sc, uuid.New(), d); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]domain.ReportFinding{"top": d.Top[0], "exploited": d.Exploited[0], "application": d.ReportFacts.Applications[0].Findings[0]} {
		if len(f.Points) != 2 || f.Points[0].Points+f.Points[1].Points != 700 {
			t.Errorf("%s: %+v", name, f.Points)
		}
	}
	for name, f := range map[string]domain.ReportFinding{"a score of before": d.Top[1], "one that nobody explained": d.Top[2], "one that is not stored": d.ReportFacts.Applications[0].Findings[1]} {
		if len(f.Points) != 0 {
			t.Errorf("%s has points: %+v", name, f.Points)
		}
	}
	if sc.asked != 5 {
		t.Errorf("asked about %d findings", sc.asked)
	}

	sc.err = errors.New("no database")
	if err := explain(context.Background(), sc, uuid.New(), d); !errors.Is(err, sc.err) {
		t.Errorf("the error is lost: %v", err)
	}
	sc.asked = 0
	if err := explain(context.Background(), sc, uuid.New(), &report.Data{}); err != nil || sc.asked != 0 {
		t.Errorf("a report without findings asks: %d, %v", sc.asked, err)
	}
}

type standings struct {
	asked []uuid.UUID
	err   error
}

func (s *standings) ReportFrameworks(_ context.Context, _ uuid.UUID, apps []uuid.UUID, _ time.Time) (map[uuid.UUID]*domain.ReportCompliance, error) {
	s.asked = append(s.asked, apps...)
	out := map[uuid.UUID]*domain.ReportCompliance{}
	for _, a := range apps {
		out[a] = &domain.ReportCompliance{Scope: []string{a.String()}}
	}
	return out, s.err
}

// Each application gets its own standing, and those that the report does not describe are not asked about.
func TestFrameworks(t *testing.T) {
	a, b, left := domain.ReportApplication{Listed: true}, domain.ReportApplication{Listed: true}, domain.ReportApplication{}
	a.ID, b.ID, left.ID = uuid.New(), uuid.New(), uuid.New()
	d := &report.Data{ReportFacts: domain.ReportFacts{Applications: []domain.ReportApplication{a, b, left}}}
	st := &standings{}
	if err := frameworks(context.Background(), st, uuid.New(), d, time.Now()); err != nil {
		t.Fatal(err)
	}
	apps := d.ReportFacts.Applications
	if !slices.Equal(st.asked, []uuid.UUID{a.ID, b.ID}) || apps[0].Compliance.Scope[0] != a.ID.String() || apps[1].Compliance.Scope[0] != b.ID.String() || apps[2].Compliance != nil {
		t.Errorf("asked about %v: %+v", st.asked, apps)
	}
	st.err = errors.New("no database")
	if err := frameworks(context.Background(), st, uuid.New(), d, time.Now()); !errors.Is(err, st.err) {
		t.Errorf("the error is lost: %v", err)
	}
	st.asked = nil
	if err := frameworks(context.Background(), st, uuid.New(), &report.Data{}, time.Now()); err != nil || st.asked != nil {
		t.Errorf("asked without an application: %v", err)
	}
	if err := frameworks(context.Background(), nil, uuid.New(), d, time.Now()); err != nil {
		t.Error(err)
	}
}
