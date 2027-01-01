package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"rampart/internal/integrations/declarative"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/secrets"
	"rampart/internal/store"
)

// SecretResolver resolves stored secret material for a connector.
type SecretResolver interface {
	GetSecretMaterial(ctx context.Context, tenantID uuid.UUID, key string) ([]byte, error)
}

// DecryptingSecretResolver wraps a SecretResolver and transparently decrypts ciphertext
// using the provided secrets.Cipher when configured (D4, D49, D69).
type DecryptingSecretResolver struct {
	Inner  SecretResolver
	Cipher *secrets.Cipher
}

// NewDecryptingSecretResolver creates a new DecryptingSecretResolver.
func NewDecryptingSecretResolver(inner SecretResolver, cipher *secrets.Cipher) *DecryptingSecretResolver {
	return &DecryptingSecretResolver{Inner: inner, Cipher: cipher}
}

// GetSecretMaterial retrieves and decrypts the secret material for key.
func (d *DecryptingSecretResolver) GetSecretMaterial(ctx context.Context, tenantID uuid.UUID, key string) ([]byte, error) {
	if d.Inner == nil {
		return nil, errors.New("inner secret resolver is nil")
	}
	raw, err := d.Inner.GetSecretMaterial(ctx, tenantID, key)
	if err != nil {
		return nil, err
	}
	if d.Cipher != nil && len(raw) > 0 {
		decrypted, err := d.Cipher.Decrypt(tenantID, key, raw)
		if err != nil {
			return nil, fmt.Errorf("decrypt secret %q: %w", key, err)
		}
		return decrypted, nil
	}
	return raw, nil
}

// RouterConfig configures the notification router options.
type RouterConfig struct {
	PublicURL string // Base URL for constructing absolute deep links (e.g. "https://rampart.example.com")
}

// NotificationRouter routes security events and findings to active connectors with D25 digests.
type NotificationRouter struct {
	store          store.Store
	secretResolver SecretResolver
	client         *SafeClient
	publicURL      string
	queue          DeliveryQueue
}

// DeliveryQueue queues one message for one connector (docs/23 K4, D97). jobs.RiverQueue implements it.
type DeliveryQueue interface {
	EnqueueDelivery(ctx context.Context, tenantID uuid.UUID, connector string, message []byte) error
}

// SetDeliveryQueue makes the router queue each (connector, message) as a job instead of sending it from the
// caller's goroutine: a slow or failing service then holds a delivery worker, not the ingest run, and a failed
// send is retried and kept, not logged and lost (K4). Without a queue (the in-memory mode) it sends inline.
func (r *NotificationRouter) SetDeliveryQueue(q DeliveryQueue) { r.queue = q }

func (r *NotificationRouter) enqueue(ctx context.Context, tenantID uuid.UUID, connector string, msg NotificationMessage) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if err := r.queue.EnqueueDelivery(ctx, tenantID, connector, b); err != nil {
		return fmt.Errorf("connector %q enqueue failed: %w", connector, err)
	}
	return nil
}

// ErrConnectorGone is returned by Deliver when the connector was deleted after the message was queued.
var ErrConnectorGone = errors.New("router: the connector no longer exists")

// Deliver sends one queued message to one connector: the delivery worker's side of SetDeliveryQueue. Secrets are
// resolved now, so a rotated secret is used and none is ever stored in the queue. A connector deleted since is
// ErrConnectorGone (nothing to retry); any other failure is returned for the queue to retry.
func (r *NotificationRouter) Deliver(ctx context.Context, tenantID uuid.UUID, connector string, msg NotificationMessage) error {
	conn, err := r.store.GetConnector(ctx, tenantID, connector)
	if errors.Is(err, store.ErrConnectorNotFound) || (err == nil && conn == nil) {
		return ErrConnectorGone
	}
	if err != nil {
		return fmt.Errorf("router: loading connector %q: %w", connector, err)
	}
	n, err := r.buildNotifier(ctx, tenantID, *conn)
	if err != nil {
		return fmt.Errorf("connector %q build error: %w", connector, err)
	}
	if n == nil {
		return ErrConnectorGone // no longer a notifier
	}
	if err := r.attach(ctx, tenantID, &msg, *conn); err != nil {
		return fmt.Errorf("connector %q: %w", connector, err)
	}
	return n.Send(ctx, msg)
}

// ReportFiles keeps the reports that were made (D241).
type ReportFiles interface {
	ReportFile(ctx context.Context, tenantID, id uuid.UUID) (*domain.Report, []byte, error)
}

// attach puts the file of a report into a message that goes out by mail. A report that was deleted since is not sent: the message would
// speak of a file that is not there.
func (r *NotificationRouter) attach(ctx context.Context, tenantID uuid.UUID, msg *NotificationMessage, conn domain.Connector) error {
	if msg.ReportID == "" || conn.Type != domain.ConnectorTypeEmail {
		return nil
	}
	files, ok := r.store.(ReportFiles)
	id, err := uuid.Parse(msg.ReportID)
	if !ok || err != nil {
		return ErrConnectorGone
	}
	rep, pdf, err := files.ReportFile(ctx, tenantID, id)
	if errors.Is(err, store.ErrNotFound) {
		return ErrConnectorGone
	}
	if err != nil {
		return fmt.Errorf("reading the report: %w", err)
	}
	msg.File = &File{Name: "security-report-" + rep.To.UTC().Format(time.DateOnly) + ".pdf", ContentType: "application/pdf", Content: pdf}
	return nil
}

// RouteReport sends a report with the connectors that its ScheduledReport names. Naming one is a choice, so neither its routing nor its last
// health check stops it.
func (r *NotificationRouter) RouteReport(ctx context.Context, tenantID uuid.UUID, n *domain.Notification, reportID uuid.UUID, names []string) []error {
	msg := r.message(tenantID, n)
	msg.ReportID = reportID.String()
	return r.route(ctx, tenantID, msg, func(conn domain.Connector) bool { return slices.Contains(names, conn.Name) })
}

// IsNotifier says whether a connector sends notifications, without resolving its secrets.
func IsNotifier(conn domain.Connector) bool { return conn.IsNotifier() }

// NewNotificationRouter creates a new notification routing engine with default configuration.
func NewNotificationRouter(st store.Store, resolver SecretResolver, client *SafeClient) *NotificationRouter {
	return NewNotificationRouterWithConfig(st, resolver, client, RouterConfig{})
}

// NewNotificationRouterWithConfig creates a notification routing engine with custom settings (e.g. PublicURL).
func NewNotificationRouterWithConfig(st store.Store, resolver SecretResolver, client *SafeClient, cfg RouterConfig) *NotificationRouter {
	if client == nil {
		client = NewSafeClient()
	}
	pubURL := strings.TrimRight(cfg.PublicURL, "/")
	if pubURL == "" {
		pubURL = "https://rampart.local"
	}
	return &NotificationRouter{
		store:          st,
		secretResolver: resolver,
		client:         client,
		publicURL:      pubURL,
	}
}

// RouteNotification dispatches a message to all active notification connectors of a tenant.
func (r *NotificationRouter) RouteNotification(ctx context.Context, tenantID uuid.UUID, msg NotificationMessage) []error {
	return r.route(ctx, tenantID, msg, func(conn domain.Connector) bool {
		if c := conn.GetCondition("Connected"); !conn.IsConnected() && c != nil && c.Status == "False" {
			return false // known to be failing
		}
		return matchesRouting(conn.Spec.Routing, msg) // noise reduction (D25/D69)
	})
}

// RoutePolicyNotification sends a notification that has a severity and an application of its own: what an automation policy
// says (D230), a held close or a risk acceptance that waits (D251). An automation policy may name connectors. Naming one is a choice,
// so neither its routing nor its last health check stops the message: a failed send is retried. Without names it goes where
// the routing of each connector lets it, as the event the notification's kind names.
func (r *NotificationRouter) RoutePolicyNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification, severity, appName string, names []string) []error {
	msg := r.message(tenantID, n)
	msg.Severity, msg.AppName = severity, appName
	if len(names) == 0 {
		return r.RouteNotification(ctx, tenantID, msg)
	}
	return r.route(ctx, tenantID, msg, func(conn domain.Connector) bool { return slices.Contains(names, conn.Name) })
}

func (r *NotificationRouter) route(ctx context.Context, tenantID uuid.UUID, msg NotificationMessage, accepts func(domain.Connector) bool) []error {
	connectors, err := r.store.ListConnectors(ctx, tenantID)
	if err != nil {
		return []error{fmt.Errorf("router: failed to list connectors: %w", err)}
	}

	var errs []error
	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, conn := range connectors {
		if !accepts(conn) {
			continue
		}

		if r.queue != nil {
			if IsNotifier(conn) {
				if err := r.enqueue(ctx, tenantID, conn.Name, msg); err != nil {
					mu.Lock()
					errs = append(errs, err)
					mu.Unlock()
				}
			}
			continue
		}

		notifier, err := r.buildNotifier(ctx, tenantID, conn)
		if err != nil {
			mu.Lock()
			errs = append(errs, fmt.Errorf("connector %q build error: %w", conn.Name, err))
			mu.Unlock()
			continue
		}
		if notifier == nil {
			continue
		}

		mine := msg
		if err := r.attach(ctx, tenantID, &mine, conn); err != nil {
			mu.Lock()
			errs = append(errs, fmt.Errorf("connector %q: %w", conn.Name, err))
			mu.Unlock()
			continue
		}

		wg.Add(1)
		go func(n Notifier, name string) {
			defer wg.Done()
			if sendErr := n.Send(ctx, mine); sendErr != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("connector %q send failed: %w", name, sendErr))
				mu.Unlock()
			}
		}(notifier, conn.Name)
	}

	wg.Wait()
	return errs
}

// RouteInAppNotification dispatches an in-app notification (D45) to all active connectors.
func (r *NotificationRouter) RouteInAppNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) []error {
	if n == nil {
		return nil
	}
	return r.RouteNotification(ctx, tenantID, r.message(tenantID, n))
}

// message is an in-app notification as the connectors send it.
func (r *NotificationRouter) message(tenantID uuid.UUID, n *domain.Notification) NotificationMessage {
	url := ""
	if r.publicURL != "" && n.Link != "" {
		if strings.HasPrefix(n.Link, "/") {
			url = r.publicURL + n.Link
		} else {
			url = r.publicURL + "/" + n.Link
		}
	}
	sev := "medium"
	switch n.Kind {
	case domain.NotifySLABreached, domain.NotifyCloseHeld:
		sev = "high"
	case domain.NotifyAcceptanceEnding:
		sev = "low"
	}
	return NotificationMessage{
		ID:        n.ID.String(),
		TenantID:  tenantID.String(),
		Title:     n.Title,
		Summary:   n.Body,
		Severity:  sev,
		URL:       url,
		Timestamp: n.CreatedAt,
		Fields:    map[string]string{"event": n.Kind},
	}
}

// RouteIngestRunFindings processes findings from an ingest run, enforcing the D25 digest threshold (>20 findings).
func (r *NotificationRouter) RouteIngestRunFindings(ctx context.Context, tenantID uuid.UUID, appName string, findings []*domain.Finding) []error {
	if len(findings) == 0 {
		return nil
	}

	// D25 Digest threshold rule: more than 20 findings in one run produce one summary message.
	if len(findings) > 20 {
		var critCount, highCount, medCount, lowCount, infoCount int
		for _, f := range findings {
			switch strings.ToLower(string(f.Severity)) {
			case "critical":
				critCount++
			case "high":
				highCount++
			case "medium":
				medCount++
			case "low":
				lowCount++
			default:
				infoCount++
			}
		}

		highestSev := "info"
		if critCount > 0 {
			highestSev = "critical"
		} else if highCount > 0 {
			highestSev = "high"
		} else if medCount > 0 {
			highestSev = "medium"
		} else if lowCount > 0 {
			highestSev = "low"
		}

		summary := fmt.Sprintf("Ingest run produced %d findings for %s:\n• Critical: %d\n• High: %d\n• Medium: %d\n• Low: %d\n• Info: %d",
			len(findings), appName, critCount, highCount, medCount, lowCount, infoCount)

		digestURL := ""
		if r.publicURL != "" && len(findings) > 0 && findings[0].ApplicationID != uuid.Nil {
			digestURL = fmt.Sprintf("%s/applications/%s", r.publicURL, findings[0].ApplicationID.String())
		}
		digestMsg := NotificationMessage{
			ID:          uuid.New().String(),
			TenantID:    tenantID.String(),
			AppName:     appName,
			Title:       fmt.Sprintf("%d findings detected in %s (Digest)", len(findings), appName),
			Summary:     summary,
			Severity:    highestSev,
			URL:         digestURL,
			Timestamp:   time.Now().UTC(),
			IsDigest:    true,
			DigestCount: len(findings),
			Fields:      map[string]string{"event": domain.EventDigest},
		}

		return r.RouteNotification(ctx, tenantID, digestMsg)
	}

	// Below 20 findings: load active notifiers once for the batch instead of N database queries (D69)
	connectors, err := r.store.ListConnectors(ctx, tenantID)
	if err != nil {
		return []error{fmt.Errorf("router: failed to list connectors: %w", err)}
	}

	type activeTarget struct {
		name     string
		routing  *domain.NotificationRoutingRule
		notifier Notifier
	}

	var allErrs []error
	var targets []activeTarget
	for _, conn := range connectors {
		if cond := conn.GetCondition("Ready"); cond != nil && cond.Status == "False" {
			continue
		}
		if cond := conn.GetCondition("Connected"); cond != nil && cond.Status == "False" {
			continue
		}
		if r.queue != nil {
			if IsNotifier(conn) {
				targets = append(targets, activeTarget{name: conn.Name, routing: conn.Spec.Routing})
			}
			continue
		}
		notifier, err := r.buildNotifier(ctx, tenantID, conn)
		if err != nil {
			allErrs = append(allErrs, fmt.Errorf("connector %q build error: %w", conn.Name, err))
			continue
		}
		if notifier != nil {
			targets = append(targets, activeTarget{
				name:     conn.Name,
				routing:  conn.Spec.Routing,
				notifier: notifier,
			})
		}
	}

	tenantSlug := tenantID.String()
	if r.store != nil {
		if t, err := r.store.GetTenant(ctx, tenantID); err == nil && t != nil && t.Slug != "" {
			tenantSlug = t.Slug
		}
	}

	for _, f := range findings {
		findingURL := ""
		if r.publicURL != "" {
			findingURL = fmt.Sprintf("%s/t/%s/findings/%s", r.publicURL, tenantSlug, f.ID.String())
		}
		msg := NotificationMessage{
			ID:        uuid.New().String(),
			TenantID:  tenantID.String(),
			AppName:   appName,
			Title:     f.Title,
			Summary:   f.Description,
			Severity:  strings.ToLower(string(f.Severity)),
			FindingID: f.ID.String(),
			URL:       findingURL,
			Timestamp: time.Now().UTC(),
			Fields:    map[string]string{"event": domain.EventFindingCreated},
		}
		for _, tgt := range targets {
			if !matchesRouting(tgt.routing, msg) {
				continue
			}
			if r.queue != nil {
				if err := r.enqueue(ctx, tenantID, tgt.name, msg); err != nil {
					allErrs = append(allErrs, err)
				}
				continue
			}
			if err := tgt.notifier.Send(ctx, msg); err != nil {
				allErrs = append(allErrs, fmt.Errorf("connector %q send failed: %w", tgt.name, err))
			}
		}
	}
	return allErrs
}

func (r *NotificationRouter) buildNotifier(ctx context.Context, tenantID uuid.UUID, conn domain.Connector) (Notifier, error) {
	switch conn.Type {
	case domain.ConnectorTypeSlack:
		if conn.Spec.Slack == nil {
			return nil, nil
		}
		token := ""
		if conn.Spec.Slack.TokenSecretRef.Name != "" {
			if r.secretResolver == nil {
				return nil, fmt.Errorf("connector %q requires secretResolver for token %q", conn.Name, conn.Spec.Slack.TokenSecretRef.Name)
			}
			secKey := domain.ConnectorSecretStorageKey(conn.Name, conn.Spec.Slack.TokenSecretRef.Key)
			b, err := r.secretResolver.GetSecretMaterial(ctx, tenantID, secKey)
			if err != nil {
				return nil, fmt.Errorf("connector %q failed to resolve token secret %q: %w", conn.Name, conn.Spec.Slack.TokenSecretRef.Name, secretMissing(err))
			}
			if len(b) == 0 {
				return nil, fmt.Errorf("connector %q token secret %q exists but value is empty: %w", conn.Name, conn.Spec.Slack.TokenSecretRef.Name, ErrCredentials)
			}
			token = string(b)
		}
		return NewSlackNotifier(r.client.Scoped(tenantID, conn.Type), token, conn.Spec.Slack.DefaultChannel), nil

	case domain.ConnectorTypeTeams:
		if conn.Spec.Teams == nil {
			return nil, nil
		}
		webhookURL := ""
		if conn.Spec.Teams.WebhookSecretRef.Name != "" {
			if r.secretResolver == nil {
				return nil, fmt.Errorf("connector %q requires secretResolver for webhook %q", conn.Name, conn.Spec.Teams.WebhookSecretRef.Name)
			}
			secKey := domain.ConnectorSecretStorageKey(conn.Name, conn.Spec.Teams.WebhookSecretRef.Key)
			b, err := r.secretResolver.GetSecretMaterial(ctx, tenantID, secKey)
			if err != nil {
				return nil, fmt.Errorf("connector %q failed to resolve webhook URL secret %q: %w", conn.Name, conn.Spec.Teams.WebhookSecretRef.Name, secretMissing(err))
			}
			if len(b) == 0 {
				return nil, fmt.Errorf("connector %q webhook URL secret %q exists but value is empty: %w", conn.Name, conn.Spec.Teams.WebhookSecretRef.Name, ErrCredentials)
			}
			webhookURL = string(b)
		}
		return NewTeamsNotifier(r.client.Scoped(tenantID, conn.Type), webhookURL), nil

	case domain.ConnectorTypeWebhook:
		if conn.Spec.Webhook == nil {
			return nil, nil
		}
		var secret []byte
		if conn.Spec.Webhook.SecretRef.Name != "" {
			if r.secretResolver == nil {
				return nil, fmt.Errorf("connector %q requires secretResolver for secretRef %q", conn.Name, conn.Spec.Webhook.SecretRef.Name)
			}
			secKey := domain.ConnectorSecretStorageKey(conn.Name, conn.Spec.Webhook.SecretRef.Key)
			b, err := r.secretResolver.GetSecretMaterial(ctx, tenantID, secKey)
			if err != nil {
				return nil, fmt.Errorf("connector %q failed to resolve HMAC secret %q: %w", conn.Name, conn.Spec.Webhook.SecretRef.Name, secretMissing(err))
			}
			if len(b) == 0 {
				return nil, fmt.Errorf("connector %q HMAC secret %q exists but value is empty: %w", conn.Name, conn.Spec.Webhook.SecretRef.Name, ErrCredentials)
			}
			secret = b
		}
		return NewWebhookNotifier(r.client.Scoped(tenantID, conn.Type), conn.Spec.Webhook.URL, secret, conn.Spec.Webhook.Format, conn.Spec.Webhook.Headers), nil

	case domain.ConnectorTypeEmail:
		if conn.Spec.Email == nil {
			return nil, nil
		}
		username, password := "", ""
		if conn.Spec.Email.SMTP.CredentialsSecretRef.Name != "" {
			if r.secretResolver == nil {
				return nil, fmt.Errorf("connector %q requires secretResolver for SMTP credentials %q", conn.Name, conn.Spec.Email.SMTP.CredentialsSecretRef.Name)
			}
			// 1. Check separate username and password keys
			userKey := fmt.Sprintf("connector:%s:username", conn.Name)
			passKey := fmt.Sprintf("connector:%s:password", conn.Name)
			uBytes, errU := r.secretResolver.GetSecretMaterial(ctx, tenantID, userKey)
			pBytes, errP := r.secretResolver.GetSecretMaterial(ctx, tenantID, passKey)
			if errU == nil && errP == nil && len(pBytes) > 0 {
				username = string(uBytes)
				password = string(pBytes)
			} else {
				// 2. Fall back to combined key (e.g. key "token", "password", or "credentials")
				secKey := domain.ConnectorSecretStorageKey(conn.Name, conn.Spec.Email.SMTP.CredentialsSecretRef.Key)
				b, err := r.secretResolver.GetSecretMaterial(ctx, tenantID, secKey)
				if err != nil {
					return nil, fmt.Errorf("connector %q failed to resolve SMTP credentials %q: %w", conn.Name, conn.Spec.Email.SMTP.CredentialsSecretRef.Name, secretMissing(err))
				}
				if len(b) == 0 {
					return nil, fmt.Errorf("connector %q SMTP credentials secret %q exists but value is empty: %w", conn.Name, conn.Spec.Email.SMTP.CredentialsSecretRef.Name, ErrCredentials)
				}
				parts := strings.SplitN(string(b), ":", 2)
				if len(parts) == 2 {
					username, password = parts[0], parts[1]
				} else {
					password = string(b)
				}
			}
		}
		// The same allowlist as the health check: without it a mail server inside the network was "connected" and every mail to it refused.
		return NewEmailNotifierWithAllowlist(conn.Spec.Email.SMTP, conn.Spec.Email.From, conn.Spec.Email.To, username, password,
			r.client.Scoped(tenantID, conn.Type).effectiveAllowlist()), nil

	case domain.ConnectorTypePlugin:
		return r.buildPluginNotifier(ctx, tenantID, conn)

	default:
		return nil, nil
	}
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	case "info":
		return 0
	default:
		return -1 // Unrecognized or misspelled severities rank below info
	}
}

func matchesRouting(rule *domain.NotificationRoutingRule, msg NotificationMessage) bool {
	if rule == nil {
		return true
	}
	// 1. Min severity
	if rule.MinSeverity != "" {
		targetRank := severityRank(string(rule.MinSeverity))
		msgRank := severityRank(msg.Severity)
		if targetRank == -1 || msgRank < targetRank {
			return false
		}
	}
	// 2. Applications, by name. A message about no one application is not sent to a connector that names some.
	if len(rule.Applications) > 0 && !slices.ContainsFunc(rule.Applications, func(app string) bool { return msg.AppName != "" && strings.EqualFold(app, msg.AppName) }) {
		return false
	}
	// 3. Events
	if len(rule.Events) > 0 {
		event := msg.Fields["event"]
		return slices.ContainsFunc(rule.Events, func(ev string) bool {
			return event != "" && (strings.EqualFold(ev, event) || event == domain.EventDigest && strings.EqualFold(ev, domain.EventFindingCreated))
		})
	}
	return true
}

// buildPluginNotifier builds a notifier from the connector's IntegrationPackage (D94). The package declares its
// secrets and its egress; the client is the SSRF-safe one scoped to the tenant, so a declared host that resolves to
// a private address is still refused.
func (r *NotificationRouter) buildPluginNotifier(ctx context.Context, tenantID uuid.UUID, conn domain.Connector) (Notifier, error) {
	if conn.Spec.Plugin == nil {
		return nil, nil
	}
	pkgs, ok := r.store.(domain.IntegrationPackages)
	if !ok {
		return nil, fmt.Errorf("connector %q: the store does not keep integration packages", conn.Name)
	}
	rec, err := pkgs.GetIntegrationPackage(ctx, tenantID, conn.Spec.Plugin.Name)
	if err != nil {
		return nil, fmt.Errorf("connector %q: IntegrationPackage %q: %w", conn.Name, conn.Spec.Plugin.Name, err)
	}
	if rec.Error != "" {
		return nil, fmt.Errorf("connector %q: IntegrationPackage %q does not validate: %s", conn.Name, rec.Name, rec.Error)
	}
	spec, err := declarative.Parse(rec.Spec)
	if err != nil {
		return nil, err
	}
	if spec.Kind != "notifier" {
		return nil, nil
	}
	cfg, err := spec.ValidateConfig(conn.Spec.Plugin.Config)
	if err != nil {
		return nil, fmt.Errorf("connector %q: %w", conn.Name, err)
	}
	secrets := map[string]string{}
	for _, n := range spec.SecretNames() {
		if r.secretResolver == nil {
			return nil, fmt.Errorf("connector %q requires secretResolver for secret %q", conn.Name, n)
		}
		b, err := r.secretResolver.GetSecretMaterial(ctx, tenantID, domain.ConnectorSecretStorageKey(conn.Name, n))
		if err != nil {
			return nil, fmt.Errorf("connector %q failed to resolve secret %q: %w", conn.Name, n, secretMissing(err))
		}
		secrets[n] = string(b)
	}
	n, err := declarative.NewNotifier(spec, cfg, secrets, r.client.Scoped(tenantID, conn.Type))
	if err != nil {
		return nil, fmt.Errorf("connector %q: %w", conn.Name, err)
	}
	return pluginNotifier{n}, nil
}

// pluginNotifier gives a declarative notifier the canonical message as the fields its templates read.
type pluginNotifier struct{ n *declarative.Notifier }

func (p pluginNotifier) Send(ctx context.Context, msg NotificationMessage) error {
	return p.n.Send(ctx, map[string]string{
		"id": msg.ID, "title": msg.Title, "summary": msg.Summary, "severity": msg.Severity, "url": msg.URL,
		"appName": msg.AppName, "findingId": msg.FindingID, "timestamp": msg.Timestamp.UTC().Format(time.RFC3339),
	})
}
