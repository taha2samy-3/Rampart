package connectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"rampart/internal/domain"
	trackerclient "rampart/internal/tracker/client"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

// GrpcTracker adapts a remote gRPC TrackerService container to Rampart's domain.Tracker interface.
// Rampart core remains responsible for outbox persistence, retries, backoff, rate limits, and approvals.
type GrpcTracker struct {
	connectorName  string
	policy         domain.ConnectorTicketingPolicy
	cfg            domain.ExternalTrackerConnectorConfig
	client         *trackerclient.Client
	secrets        map[string]string
	publicURL      string
	tenantSlug     string
	acceptedFields []string
	mappings       map[string]map[string]string // by kind and value of Rampart: what was chosen on the platform (D282)
	named          []domain.TrackerMapping      // those of the resource
	shared         bool                         // client is kept by a TrackerConnections cache, which closes it
}

// NewGrpcTracker constructs a GrpcTracker wrapping an already dialed gRPC client.
func NewGrpcTracker(cfg domain.ExternalTrackerConnectorConfig, client *trackerclient.Client, secrets map[string]string, publicURL string) (*GrpcTracker, error) {
	if client == nil {
		return nil, errors.New("grpc tracker: client is nil")
	}
	if strings.TrimSpace(cfg.TrackerRef.Name) == "" {
		return nil, errors.New("grpc tracker: trackerRef.name is required")
	}
	secCopy := make(map[string]string, len(secrets))
	for k, v := range secrets {
		secCopy[k] = v
	}
	return &GrpcTracker{
		cfg:       cfg,
		client:    client,
		secrets:   secCopy,
		publicURL: strings.TrimRight(strings.TrimSpace(publicURL), "/"),
	}, nil
}

// Name returns the connector name or the referenced tracker resource name.
func (g *GrpcTracker) Name() string {
	if g.connectorName != "" {
		return g.connectorName
	}
	if g.cfg.TrackerRef.Name != "" {
		return g.cfg.TrackerRef.Name
	}
	return "external-tracker"
}

// SetConnectorName sets the connector instance name used for outbox attribution.
func (g *GrpcTracker) SetConnectorName(name string) { g.connectorName = name }

// SetTicketingPolicy sets automated ticketing routing and hourly rate-cap settings.
func (g *GrpcTracker) SetTicketingPolicy(p domain.ConnectorTicketingPolicy) { g.policy = p }

// MaxPerHour returns the configured hourly ticket cap or 0 if unset.
func (g *GrpcTracker) MaxPerHour() int { return g.policy.MaxPerHour }

// SetTenantSlug records the tenant URL slug used in deep links.
func (g *GrpcTracker) SetTenantSlug(s string) { g.tenantSlug = s }

// SecretValues returns bound secret values so error sanitizers can redact them.
func (g *GrpcTracker) SecretValues() []string { return secretValues(g.secrets) }

// SetAcceptedFields caches create screen field IDs learned during CheckDetailed (D87).
func (g *GrpcTracker) SetAcceptedFields(fields []string) { g.acceptedFields = fields }

// CloseClient closes the underlying gRPC connection, unless it is a connection kept by a TrackerConnections cache
// (a tracker returned by DefaultTrackerResolver): that one is shared and closed by the cache.
func (g *GrpcTracker) CloseClient() error {
	if g.client != nil && !g.shared {
		return g.client.Close()
	}
	return nil
}

func (g *GrpcTracker) targetContext() *trackerv1.TargetContext {
	cfgJSON := g.cfg.Config
	if len(cfgJSON) == 0 && (len(g.cfg.StatusMapping.ClosedStatuses) > 0 || len(g.cfg.StatusMapping.ResolutionToState) > 0 || g.cfg.DefaultProject != "") {
		// Merge status mapping / defaults if config JSON wasn't already supplied
		payload := map[string]any{
			"defaultProject": g.cfg.DefaultProject,
			"statusMapping":  g.cfg.StatusMapping,
		}
		if b, err := json.Marshal(payload); err == nil {
			cfgJSON = b
		}
	}
	return &trackerv1.TargetContext{
		BindingName:    g.Name(),
		ConfigJson:     cfgJSON,
		Secrets:        g.secrets,
		TenantSlug:     g.tenantSlug,
		PublicUrl:      g.publicURL,
		AccountId:      g.cfg.AccountID,
		AcceptedFields: g.acceptedFields,
	}
}

// TicketingPolicy is the policy of the binding.
func (g *GrpcTracker) TicketingPolicy() domain.ConnectorTicketingPolicy { return g.policy }

// Fingerprint changes when the settings or the secrets of the tracker do. It is kept in memory only: a paused tracker is tried again at once
// when somebody changed what it was refused for.
func (g *GrpcTracker) Fingerprint() string {
	h := sha256.New()
	enc := json.NewEncoder(h) // the keys of a map are sorted
	_ = enc.Encode(g.cfg)
	_ = enc.Encode(g.policy)
	_ = enc.Encode(g.mappings)
	_ = enc.Encode(g.secrets)
	return hex.EncodeToString(h.Sum(nil))
}

func (g *GrpcTracker) resolveProject(appName string) string {
	if appName != "" && len(g.policy.Projects) > 0 {
		if p := strings.TrimSpace(g.policy.Projects[appName]); p != "" {
			return p
		}
	}
	if p := strings.TrimSpace(g.policy.Project); p != "" {
		return p
	}
	return strings.TrimSpace(g.cfg.DefaultProject)
}

func (g *GrpcTracker) issuePayload(f *domain.Finding, appName, label string) *trackerv1.IssuePayload {
	if f == nil {
		return &trackerv1.IssuePayload{AppName: appName, Project: g.resolveProject(appName)}
	}
	f = ticketText(f)
	kind := ticketKind(f)
	vulnID := ""
	if f.VulnerabilityID != nil {
		vulnID = *f.VulnerabilityID
	}
	purl := ""
	if f.Location.Package != nil {
		purl = f.Location.Package.Purl
	}

	var customFields []*trackerv1.CustomFieldValue
	for k, tmpl := range g.cfg.CustomFields {
		if coreJiraFields[k] {
			continue
		}
		rendered := renderCustomField(tmpl, f, appName)
		cf := &trackerv1.CustomFieldValue{Name: k}
		switch v := rendered.(type) {
		case int:
			cf.Kind = "number"
			cf.NumberValue = float64(v)
		case int64:
			cf.Kind = "number"
			cf.NumberValue = float64(v)
		case float64:
			cf.Kind = "number"
			cf.NumberValue = v
		case bool:
			cf.Kind = "bool"
			cf.BoolValue = v
		default:
			cf.Kind = "string"
			cf.StringValue = fmt.Sprint(v)
		}
		customFields = append(customFields, cf)
	}

	return &trackerv1.IssuePayload{
		Id:               f.ID.String(),
		Kind:             kind,
		Title:            f.Title,
		Description:      f.Description,
		Severity:         string(f.Severity),
		RiskScore:        float64(f.RiskScore),
		RiskBand:         string(f.RiskBand),
		RuleId:           f.RuleID,
		ScannerFamily:    f.RuleScannerFamily,
		VulnerabilityId:  vulnID,
		Notice:           f.Notice,
		LocationPath:     f.Location.PrimaryPath(),
		Purl:             purl,
		AppName:          appName,
		Project:          g.resolveProject(appName),
		FindingUrl:       findingLink(g.publicURL, g.tenantSlug, f),
		IdempotencyLabel: label,
		CustomFields:     customFields,
		OccurrenceCount:  int32(f.OccurrenceCount),
		Mapped:           g.mapped(f, appName),
		OwnerEmail:       ownerEmail(f.Owner),
		Team:             f.Team,
	}
}

// Check verifies upstream connectivity and credentials via the tracker container.
func (g *GrpcTracker) Check(ctx context.Context) error {
	_, err := g.CheckDetailed(ctx)
	return err
}

// CheckDetailed verifies credentials and returns AccountID and AcceptedFields learned by the container (D87).
func (g *GrpcTracker) CheckDetailed(ctx context.Context) (domain.ConnectorCheckInfo, error) {
	resp, err := g.client.Check(ctx, g.targetContext())
	if status.Code(err) == codes.Unimplemented {
		return domain.ConnectorCheckInfo{}, fmt.Errorf("check: %w", domain.ErrTrackerCannot)
	}
	if err != nil {
		return domain.ConnectorCheckInfo{}, SanitizeError(err)
	}
	if ce := trackerclient.MapError(resp.GetError()); ce != nil {
		return domain.ConnectorCheckInfo{
			AccountID:      resp.GetAccountId(),
			AcceptedFields: resp.GetAcceptedFields(),
		}, ce
	}
	if !resp.GetOk() {
		return domain.ConnectorCheckInfo{
			AccountID:      resp.GetAccountId(),
			AcceptedFields: resp.GetAcceptedFields(),
		}, errors.New("tracker container rejected connection check")
	}
	return domain.ConnectorCheckInfo{
		AccountID:      resp.GetAccountId(),
		AcceptedFields: resp.GetAcceptedFields(),
	}, nil
}

// CreateIssue creates an upstream ticket for finding f and returns its external reference and URL.
func (g *GrpcTracker) CreateIssue(ctx context.Context, f *domain.Finding, appName string) (string, string, error) {
	label := ""
	if f != nil {
		label = FindingLabel(f.ID)
	}
	return g.CreateIssueAs(ctx, f, appName, label)
}

// CreateIssueAs creates an upstream ticket under a label of the caller's choice.
func (g *GrpcTracker) CreateIssueAs(ctx context.Context, f *domain.Finding, appName, label string) (string, string, error) {
	resp, err := g.client.CreateIssue(ctx, g.targetContext(), g.issuePayload(f, appName, label))
	if err != nil {
		return "", "", SanitizeError(err)
	}
	if ce := trackerclient.MapError(resp.GetError()); ce != nil {
		return "", "", ce
	}
	if strings.TrimSpace(resp.GetTicketId()) == "" {
		return "", "", errors.New("tracker container returned empty ticket_id")
	}
	return resp.GetTicketId(), resp.GetTicketUrl(), nil
}

// FindIssueByLabel queries the upstream tracker for an existing issue carrying Rampart's idempotency label.
func (g *GrpcTracker) FindIssueByLabel(ctx context.Context, label string) (string, string, error) {
	resp, err := g.client.FindIssueByLabel(ctx, g.targetContext(), label, g.places())
	if status.Code(err) == codes.Unimplemented {
		return "", "", fmt.Errorf("find_issue_by_label: %w", domain.ErrTrackerCannot)
	}
	if err != nil {
		return "", "", SanitizeError(err)
	}
	if ce := trackerclient.MapError(resp.GetError()); ce != nil {
		return "", "", ce
	}
	if !resp.GetFound() {
		return "", "", nil
	}
	id := strings.TrimSpace(resp.GetTicketId())
	if id == "" {
		return "", "", errors.New("tracker container reported found=true with empty ticket_id")
	}
	return id, resp.GetTicketUrl(), nil
}

// Comment posts a comment on an upstream ticket.
func (g *GrpcTracker) Comment(ctx context.Context, ticketRef, comment string) error {
	resp, err := g.client.Comment(ctx, g.targetContext(), ticketRef, comment)
	return screenErr(err, resp.GetError())
}

// Close closes an upstream ticket.
func (g *GrpcTracker) Close(ctx context.Context, ticketRef string) error {
	resp, err := g.client.CloseIssue(ctx, g.targetContext(), ticketRef, "resolved in Rampart")
	if err != nil {
		return SanitizeError(err)
	}
	return trackerclient.MapError(resp.GetError())
}

// Reopen opens a closed upstream ticket again. A container of before D281 has no such call.
func (g *GrpcTracker) Reopen(ctx context.Context, ticketRef string) error {
	resp, err := g.client.Reopen(ctx, g.targetContext(), ticketRef)
	if status.Code(err) == codes.Unimplemented {
		return fmt.Errorf("reopen: %w", domain.ErrTrackerCannot)
	}
	if err != nil {
		return SanitizeError(err)
	}
	return trackerclient.MapError(resp.GetError())
}

// readAtOnce is how many tickets are asked about in one call.
const readAtOnce = 100

var doneReasons = []string{domain.DoneFixed, domain.DoneWontDo, domain.DoneFalsePositive, domain.DoneNotAffected, domain.DoneDuplicate}

// ReadTickets asks how these tickets are now. What the container says is shown as text, and a reason that Rampart does not know is "other".
func (g *GrpcTracker) ReadTickets(ctx context.Context, tickets []domain.TicketKey) ([]domain.TicketSeen, error) {
	var out []domain.TicketSeen
	for part := range slices.Chunk(tickets, readAtOnce) {
		refs, ids := make([]string, 0, len(part)), map[string]string{}
		for _, t := range part {
			refs = append(refs, t.Ref)
			if t.PlatformID != "" {
				ids[t.Ref] = t.PlatformID
			}
		}
		resp, err := g.client.PollStates(ctx, g.targetContext(), refs, ids)
		if status.Code(err) == codes.Unimplemented {
			return nil, fmt.Errorf("read the tickets: %w", domain.ErrTrackerCannot)
		}
		if err != nil {
			return out, SanitizeError(err)
		}
		for _, s := range resp.GetStates() {
			if !slices.Contains(refs, s.GetTicketRef()) {
				continue
			}
			x := domain.TicketSeen{Ref: s.GetTicketRef(), Missing: s.GetMissing(), Phase: domain.SeenTodo, Status: screenText(s.GetExternalStatus()),
				Assignee: screenText(s.GetAssigneeName()), ClosedBy: screenText(s.GetClosedByName()), URL: webLink(s.GetTicketUrl())}
			if id := s.GetPlatformId(); len(id) <= domain.MaxMappingValue {
				x.PlatformID = id
			}
			if ref := strings.TrimSpace(s.GetCurrentRef()); ref != x.Ref && len(ref) <= domain.MaxMappingValue {
				x.NewRef = ref
			}
			switch s.GetCategory() {
			case domain.SeenDone:
				x.Phase = domain.SeenDone
			case domain.SeenDoing:
				x.Phase = domain.SeenDoing
			case domain.SeenTodo:
			default: // it gives no category, or one that is not in the contract
				if s.GetClosed() {
					x.Phase = domain.SeenDone
				}
			}
			if x.Phase == domain.SeenDone {
				x.Reason = domain.DoneOther
				if slices.Contains(doneReasons, s.GetReason()) {
					x.Reason = s.GetReason()
				}
			}
			out = append(out, x)
		}
		if err := trackerclient.MapError(resp.GetError()); err != nil {
			return out, err
		}
	}
	return out, nil
}

// WebhookSecret is what the platform signs its webhooks with, or empty.
func (g *GrpcTracker) WebhookSecret() string { return g.secrets["webhook"] }

// ParseWebhook delegates vendor HMAC verification and payload normalization to the container.
func (g *GrpcTracker) ParseWebhook(ctx context.Context, headers map[string]string, body []byte, secret string) (*trackerv1.ParseWebhookResponse, error) {
	resp, err := g.client.ParseWebhook(ctx, g.targetContext(), headers, body, secret)
	if err != nil {
		return nil, SanitizeError(err)
	}
	return resp, nil
}
