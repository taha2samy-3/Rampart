package connectors

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"rampart/internal/domain"
	trackerclient "rampart/internal/tracker/client"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

var (
	_ domain.ScreenTracker = (*GrpcTracker)(nil)
	_ domain.TrackerOpener = (*DefaultTrackerResolver)(nil)
)

// What a container may send for its screen. It is shown as text, and more than this is cut.
const (
	maxScreenText    = 400
	maxPreviewBody   = 20000
	maxPreviewFields = 60
	maxLookupItems   = 100
)

// OpenTracker gives a tracker of the tenant by its name, also one that opens no tickets by itself yet: it is set up before it is switched on.
func (r *DefaultTrackerResolver) OpenTracker(ctx context.Context, tenantID uuid.UUID, name string) (domain.ScreenTracker, error) {
	t, err := r.OpenForTickets(ctx, tenantID, name)
	if err != nil {
		return nil, err
	}
	s, ok := t.(domain.ScreenTracker)
	if !ok {
		return nil, fmt.Errorf("a package of requests has no screen: %w", domain.ErrTrackerCannot)
	}
	return s, nil
}

// OpenForTickets gives a tracker of the tenant by its name, with a screen or without.
func (r *DefaultTrackerResolver) OpenForTickets(ctx context.Context, tenantID uuid.UUID, name string) (domain.Tracker, error) {
	slug := r.tenantSlug(ctx, tenantID)
	if tts, ok := r.store.(domain.TicketTrackerStore); ok {
		list, err := tts.ListTicketTrackers(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		for _, tt := range list {
			if tt.Name == name {
				return r.resolveTicketTracker(ctx, tenantID, slug, tt)
			}
		}
	}
	conns, err := r.store.ListConnectors(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, c := range conns {
		if c.Name != name {
			continue
		}
		switch c.Type {
		case domain.ConnectorTypeExternalTracker:
			return r.resolveExternalTracker(ctx, tenantID, slug, c)
		case domain.ConnectorTypePlugin:
			if spec, isTracker, err := pluginTrackerSpec(ctx, r.store, tenantID, c); isTracker {
				if err != nil {
					return nil, err
				}
				return r.resolvePluginTracker(ctx, tenantID, slug, c, spec)
			}
		}
	}
	return nil, domain.ErrNoSuchTracker
}

// setMappings takes what the resource names, and what was chosen on the screen where the resource says nothing.
func (g *GrpcTracker) setMappings(named *domain.TicketMappings, chosen []domain.TrackerMapping) {
	g.mappings, g.named = map[string]map[string]string{}, nil
	put := func(kind, source, target string) {
		if g.mappings[kind] == nil {
			g.mappings[kind] = map[string]string{}
		}
		g.mappings[kind][domain.MappingKey(kind, source)] = target
	}
	for _, m := range chosen {
		put(m.Kind, m.Source, m.Target)
	}
	name := func(kind string, values map[string]string) {
		for source, target := range values {
			source, target = domain.MappingKey(kind, source), strings.TrimSpace(target)
			if source == "" || target == "" && kind == domain.MapApplication {
				continue
			}
			put(kind, source, target)
			g.named = append(g.named, domain.TrackerMapping{Kind: kind, Source: source, Target: target, Origin: domain.MappingFromResource})
		}
	}
	name(domain.MapApplication, g.policy.Projects)
	if named != nil {
		name(domain.MapPerson, named.People)
		name(domain.MapTeam, named.Teams)
		name(domain.MapSeverity, named.Severities)
	}
	sort.Slice(g.named, func(i, j int) bool {
		a, b := g.named[i], g.named[j]
		return a.Kind < b.Kind || a.Kind == b.Kind && a.Source < b.Source
	})
}

// ResourceMappings are the counterparts that the resource names.
func (g *GrpcTracker) ResourceMappings() []domain.TrackerMapping { return g.named }

// ManyPlaces says whether tickets go to more than one project. Then a project that is refused is about its own tickets only.
func (g *GrpcTracker) ManyPlaces() bool {
	return len(g.mappings[domain.MapApplication])+len(g.mappings[domain.MapTeam]) > 0
}

// mapped gives what was chosen for this finding, by kind. A kind about which nobody decided is left out.
func (g *GrpcTracker) mapped(f *domain.Finding, appName string) map[string]string {
	out := map[string]string{}
	for kind, value := range map[string]string{
		domain.MapPerson: ownerEmail(f.Owner), domain.MapTeam: f.Team, domain.MapApplication: appName, domain.MapSeverity: string(f.Severity),
	} {
		if target, ok := g.mappings[kind][domain.MappingKey(kind, value)]; ok && value != "" {
			out[kind] = target
		}
	}
	return out
}

// ownerEmail gives the address of an owner, or nothing for one that is a team.
func ownerEmail(owner string) string {
	owner = strings.TrimPrefix(strings.TrimSpace(owner), "user:")
	if !strings.Contains(owner, "@") {
		return ""
	}
	return owner
}

// screenErr reads the two ways in which a call that a person waits for fails.
func screenErr(err error, ce *trackerv1.TrackerCallError) error {
	if status.Code(err) == codes.Unimplemented {
		return fmt.Errorf("the container has no such call: %w", domain.ErrTrackerCannot)
	}
	if status.Code(err) == codes.DeadlineExceeded {
		return fmt.Errorf("the container gave no answer in time: %w", context.DeadlineExceeded)
	}
	if err != nil {
		return SanitizeError(err)
	}
	return trackerclient.MapError(ce)
}

// Describe asks the container what its screen holds. Kinds that Rampart does not know, or that come twice, are left out.
func (g *GrpcTracker) Describe(ctx context.Context) (domain.TrackerScreen, error) {
	res, err := g.client.Describe(ctx, g.targetContext())
	if err := screenErr(err, res.GetError()); err != nil {
		return domain.TrackerScreen{}, err
	}
	out := domain.TrackerScreen{Place: screenText(res.GetPlace()), Preview: res.GetPreview(), Kinds: []domain.TrackerMappingKind{}}
	for _, kind := range domain.MappingKinds {
		for _, m := range res.GetMappings() {
			if m.GetKind() == kind {
				out.Kinds = append(out.Kinds, domain.TrackerMappingKind{Kind: kind, Title: screenText(m.GetTitle()), Help: screenText(m.GetHelp()),
					WhenEmpty: screenText(m.GetWhenEmpty()), Automatic: m.GetAutomatic()})
				break
			}
		}
	}
	out.Pages = []domain.ScreenPage{}
	for _, p := range res.GetPages() {
		if len(out.Pages) == maxPages {
			break
		}
		title := screenText(p.GetTitle())
		if !domain.ScreenID(p.GetId()) || title == "" || slices.ContainsFunc(out.Pages, func(o domain.ScreenPage) bool { return o.ID == p.GetId() }) {
			continue
		}
		out.Pages = append(out.Pages, domain.ScreenPage{ID: p.GetId(), Title: title, Help: screenText(p.GetHelp())})
	}
	return out, nil
}

// Lookup lists what can be chosen on the platform.
func (g *GrpcTracker) Lookup(ctx context.Context, kind, search, forValue string, limit int) ([]domain.TrackerChoice, bool, error) {
	res, err := g.client.Lookup(ctx, &trackerv1.LookupRequest{Target: g.targetContext(), Kind: kind, Search: search, ForValue: forValue, Limit: int32(limit)})
	if err := screenErr(err, res.GetError()); err != nil {
		return nil, false, err
	}
	out, cut := choicesOf(res.GetItems())
	return out, cut || res.GetMore(), nil
}

// choicesOf reads what can be chosen. True: there were more than a list holds.
func choicesOf(items []*trackerv1.LookupItem) ([]domain.TrackerChoice, bool) {
	out := []domain.TrackerChoice{}
	for _, it := range items {
		if len(out) == maxLookupItems {
			return out, true
		}
		if it.GetId() == "" || len(it.GetId()) > domain.MaxMappingValue {
			continue
		}
		name := truncateRunes(screenText(it.GetName()), domain.MaxMappingName)
		if name == "" {
			name = it.GetId()
		}
		out = append(out, domain.TrackerChoice{ID: it.GetId(), Name: name, Hint: screenText(it.GetHint()), Exact: it.GetExact()})
	}
	return out, false
}

// Preview gives the ticket of a finding as the platform would get it. Nothing is opened.
func (g *GrpcTracker) Preview(ctx context.Context, f *domain.Finding, appName string) (domain.TicketPreview, error) {
	res, err := g.client.Preview(ctx, g.targetContext(), g.issuePayload(f, appName, FindingLabel(f.ID)))
	if err := screenErr(err, res.GetError()); err != nil {
		return domain.TicketPreview{}, err
	}
	out := domain.TicketPreview{Title: screenText(res.GetTitle()), Body: truncateRunes(res.GetBody(), maxPreviewBody), Fields: []domain.TicketPreviewField{}, Notes: []string{}}
	for i, x := range res.GetFields() {
		if i == maxPreviewFields {
			break
		}
		out.Fields = append(out.Fields, domain.TicketPreviewField{Name: screenText(x.GetName()), Value: screenText(x.GetValue()), Because: screenText(x.GetBecause())})
	}
	for i, n := range res.GetNotes() {
		if i == maxPreviewFields {
			break
		}
		out.Notes = append(out.Notes, screenText(n))
	}
	return out, nil
}

// OpenTestTicket opens the ticket of a finding, marked as a test, and closes it at once. It has a label of its own, so that it is never taken
// for the ticket of the finding.
func (g *GrpcTracker) OpenTestTicket(ctx context.Context, f *domain.Finding, appName string) (domain.TestTicket, error) {
	test := *f
	test.Title = "Test from Rampart: " + f.Title
	test.Description = "This ticket was opened to try the connection. Rampart closes it at once. Nobody has to do anything.\n\n" + f.Description
	ref, link, err := g.CreateIssueAs(ctx, &test, appName, "rampart-test-"+uuid.NewString())
	if err != nil {
		return domain.TestTicket{}, err
	}
	out := domain.TestTicket{Ref: ref, URL: webLink(link)}
	if err := g.Close(ctx, ref); err != nil {
		out.CloseError = SanitizeTrackerError(err)
	} else {
		out.Closed = true
	}
	return out, nil
}

// webLink keeps a link of a container only when a browser may follow it.
func webLink(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	return s
}

// screenText makes one line of what a container says.
func screenText(s string) string {
	return truncateRunes(strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " "), maxScreenText)
}
