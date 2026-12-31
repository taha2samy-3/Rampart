package connectors

import (
	"context"
	"maps"
	"slices"
	"strings"

	"rampart/internal/domain"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

// Pages of a container's own (D282). Everything that a container sends for them is shown as text. More than this is cut.
const (
	maxPages       = 8
	maxPageBlocks  = 20
	maxPageFacts   = 40
	maxPageColumns = 10
	maxPageRows    = 200
	maxPageActions = 20
	maxPageFields  = 20
	maxPageText    = 4000
)

// places are the projects that a finding can go to: those chosen for teams and applications, and those of the policy. Each is there once.
func (g *GrpcTracker) places() []string {
	var out []string
	for _, kind := range []string{domain.MapApplication, domain.MapTeam} {
		for _, target := range g.mappings[kind] {
			if target != "" {
				out = append(out, target)
			}
		}
	}
	// Where issuePayload sends what has no mapping. A container knows its own first project, and not these.
	for _, p := range append(slices.Collect(maps.Values(g.policy.Projects)), g.policy.Project, g.cfg.DefaultProject) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Show gives what is on a page of the container's own.
func (g *GrpcTracker) Show(ctx context.Context, page string) (domain.PageContent, error) {
	res, err := g.client.Show(ctx, &trackerv1.ShowRequest{Target: g.targetContext(), Page: page, Places: g.places()})
	if err := screenErr(err, res.GetError()); err != nil {
		return domain.PageContent{}, err
	}
	out := domain.PageContent{Blocks: []domain.PageBlock{}, Actions: []domain.PageAction{}}
	onRow := map[string]bool{}
	for _, a := range res.GetActions() {
		if len(out.Actions) == maxPageActions {
			break
		}
		title := screenText(a.GetTitle())
		if !domain.ScreenID(a.GetId()) || title == "" || slices.ContainsFunc(out.Actions, func(o domain.PageAction) bool { return o.ID == a.GetId() }) {
			continue
		}
		fields, ok := actionFields(a.GetFields())
		if !ok {
			continue // a form with a field that cannot be drawn would send something else than the container expects
		}
		onRow[a.GetId()] = a.GetOnRow()
		out.Actions = append(out.Actions, domain.PageAction{ID: a.GetId(), Title: title, Help: screenText(a.GetHelp()), Confirm: screenText(a.GetConfirm()), OnRow: a.GetOnRow(), Fields: fields})
	}
	for _, b := range res.GetBlocks() {
		if len(out.Blocks) == maxPageBlocks {
			break
		}
		block := domain.PageBlock{Title: screenText(b.GetTitle()), Text: longText(b.GetText()), Table: pageTable(b.GetTable(), onRow)}
		for i, f := range b.GetFacts() {
			if i == maxPageFacts {
				break
			}
			block.Facts = append(block.Facts, domain.TicketPreviewField{Name: screenText(f.GetName()), Value: screenText(f.GetValue()), Because: screenText(f.GetBecause())})
		}
		out.Blocks = append(out.Blocks, block)
	}
	return out, nil
}

// actionFields reads the form of an action. False: it has a field that Rampart cannot draw.
func actionFields(in []*trackerv1.ActionField) ([]domain.ActionField, bool) {
	out := []domain.ActionField{}
	if len(in) > maxPageFields {
		return nil, false
	}
	for _, f := range in {
		x := domain.ActionField{Name: f.GetName(), Title: screenText(f.GetTitle()), Help: screenText(f.GetHelp()), Kind: f.GetKind(), Required: f.GetRequired(), Value: longText(f.GetValue())}
		if !domain.ScreenID(x.Name) || x.Title == "" || slices.ContainsFunc(out, func(o domain.ActionField) bool { return o.Name == x.Name }) {
			return nil, false
		}
		switch x.Kind {
		case domain.FieldText, domain.FieldLongText, domain.FieldNumber, domain.FieldYesNo:
		case domain.FieldChoice:
			x.Choices, _ = choicesOf(f.GetChoices())
			if len(x.Choices) == 0 {
				return nil, false
			}
		case domain.FieldLookup:
			if x.Lookup = f.GetLookupKind(); !domain.ScreenID(x.Lookup) {
				return nil, false
			}
		default:
			return nil, false
		}
		out = append(out, x)
	}
	return out, true
}

// pageTable gives every row as many cells as there are columns, and only the actions that rows have.
func pageTable(t *trackerv1.PageTable, onRow map[string]bool) *domain.PageTable {
	columns := t.GetColumns()
	if len(columns) == 0 {
		return nil
	}
	columns = columns[:min(len(columns), maxPageColumns)]
	out := &domain.PageTable{Columns: []string{}, Rows: []domain.PageRow{}, Empty: screenText(t.GetEmpty()), More: len(t.GetRows()) > maxPageRows}
	for _, c := range columns {
		out.Columns = append(out.Columns, screenText(c))
	}
	for _, r := range t.GetRows()[:min(len(t.GetRows()), maxPageRows)] {
		row := domain.PageRow{ID: r.GetId(), Cells: make([]domain.PageCell, len(columns))}
		for i, c := range r.GetCells() {
			if i == len(columns) {
				break
			}
			row.Cells[i] = domain.PageCell{Text: screenText(c.GetText()), Link: webLink(c.GetLink())}
			if slices.Contains([]string{"good", "warning", "bad"}, c.GetTone()) {
				row.Cells[i].Tone = c.GetTone()
			}
		}
		for _, a := range r.GetActions() {
			if onRow[a] && !slices.Contains(row.Actions, a) {
				row.Actions = append(row.Actions, a)
			}
		}
		out.Rows = append(out.Rows, row)
	}
	return out
}

// Act does what a button of a page says.
func (g *GrpcTracker) Act(ctx context.Context, call domain.PageCall) (domain.PageResult, error) {
	res, err := g.client.Act(ctx, &trackerv1.ActRequest{Target: g.targetContext(), Page: call.Page, Action: call.Action, Row: call.Row, Values: call.Values, Places: g.places()})
	if err := screenErr(err, res.GetError()); err != nil {
		return domain.PageResult{}, err
	}
	return domain.PageResult{Message: screenText(res.GetMessage()), Link: webLink(res.GetLink())}, nil
}

// longText keeps the lines of a text.
func longText(s string) string {
	return truncateRunes(strings.TrimSpace(strings.ToValidUTF8(s, "")), maxPageText)
}
