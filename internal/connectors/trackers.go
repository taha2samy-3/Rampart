package connectors

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"rampart/internal/domain"
	trackerclient "rampart/internal/tracker/client"
)

// Limits of the trackers' fields, so a long finding title or description cannot make the whole request fail.
const (
	jiraSummaryMax     = 255
	jiraDescriptionMax = 30000
	githubTitleMax     = 256
	githubBodyMax      = 60000
	trackerErrBodyMax  = 0 // an error body can echo what was sent (a finding's text): only the status is reported
)

// coreJiraFields are the fields a connector's customFields may not replace.
var coreJiraFields = map[string]bool{"project": true, "issuetype": true, "summary": true, "description": true, "labels": true, "reporter": true}

// truncateRunes cuts s to n runes, never in the middle of one (the findings of an Arabic-speaking team are not ASCII).
func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return string(r[:n])
	}
	return string(r[:n-1]) + "…"
}

// renderCustomField fills the placeholders docs/04 documents (`{{ finding.risk_score }}`). A value that is exactly
// one placeholder keeps its type: the score is a number, as Jira's number fields want.
func renderCustomField(v string, f *domain.Finding, appName string) any {
	t := strings.TrimSpace(v)
	if !strings.HasPrefix(t, "{{") || !strings.HasSuffix(t, "}}") || strings.Count(t, "{{") != 1 {
		return strings.NewReplacer(
			"{{ finding.severity }}", strings.ToLower(string(f.Severity)),
			"{{ finding.title }}", f.Title,
			"{{ finding.id }}", f.ID.String(),
			"{{ finding.rule_id }}", f.RuleID,
			"{{ app.name }}", appName,
		).Replace(v)
	}
	switch strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(t, "{{"), "}}")) {
	case "finding.risk_score":
		return f.RiskScore
	case "finding.severity":
		return strings.ToLower(string(f.Severity))
	case "finding.id":
		return f.ID.String()
	case "finding.title":
		return f.Title
	case "finding.rule_id":
		return f.RuleID
	case "app.name":
		return appName
	}
	return v
}

func basicAuthToken(userPass string) string {
	return base64.StdEncoding.EncodeToString([]byte(userPass))
}

// Tracker defines operations for creating and verifying issues in external trackers (Milestone 3.2, D23, D66).
type Tracker = domain.Tracker

// TrackerResolver finds the active tracker for a tenant.
type TrackerResolver = domain.TrackerResolver

// JiraTracker creates issues in Jira Cloud or Jira Data Center (D66, D69).
type JiraTracker struct {
	connectorName string
	policy        domain.ConnectorTicketingPolicy
	cfg           domain.JiraConnectorConfig
	client        *SafeClient
	authHeader    string
	publicURL     string
	tenantSlug    string
	// acceptedFields are the create fields the project's screen accepts, read at Check (D87, D70 B10); nil when
	// unknown (not checked yet), in which case everything is sent as before.
	acceptedFields map[string]bool
}

// SetAcceptedFields records which create fields the Jira project accepts (D87).
func (j *JiraTracker) SetAcceptedFields(fields []string) {
	if len(fields) == 0 {
		j.acceptedFields = nil
		return
	}
	j.acceptedFields = map[string]bool{}
	for _, f := range fields {
		j.acceptedFields[f] = true
	}
}

// accepts reports whether a create field may be sent: always when the project's fields are unknown.
func (j *JiraTracker) accepts(field string) bool {
	return j.acceptedFields == nil || j.acceptedFields[field]
}

// Name returns the connector name or default "jira".
func (j *JiraTracker) Name() string {
	if j.connectorName != "" {
		return j.connectorName
	}
	return "jira"
}

// SetConnectorName sets the specific connector instance name.
func (j *JiraTracker) SetConnectorName(name string) { j.connectorName = name }

// SetTicketingPolicy configures the ticketing policy.
func (j *JiraTracker) SetTicketingPolicy(p domain.ConnectorTicketingPolicy) { j.policy = p }

// MaxPerHour returns the configured rate limit or 0 if unset.
func (j *JiraTracker) MaxPerHour() int { return j.policy.MaxPerHour }

// SetTenantSlug sets the tenant as the UI names it in links (/t/<slug>/...): the slug, not the id.
func (j *JiraTracker) SetTenantSlug(s string) { j.tenantSlug = s }

func (j *JiraTracker) findingLink(f *domain.Finding) string {
	if j.publicURL == "" || j.tenantSlug == "" {
		return ""
	}
	if f.Notice != "" {
		return fmt.Sprintf("%s/t/%s/compliance", j.publicURL, j.tenantSlug) // a notice has no finding page
	}
	return fmt.Sprintf("%s/t/%s/findings/%s", j.publicURL, j.tenantSlug, f.ID.String())
}

// NewJiraTracker creates a new JiraTracker instance.
func NewJiraTracker(cfg domain.JiraConnectorConfig, client *SafeClient, secret []byte, publicURL string) (*JiraTracker, error) {
	if cfg.URL == "" {
		return nil, errors.New("jira tracker: url is empty")
	}
	if client == nil {
		client = NewSafeClient()
	}

	secretStr := strings.TrimSpace(string(secret))
	if secretStr == "" {
		return nil, errors.New("jira tracker: secret credentials are empty")
	}

	// Secret can be "email:apiToken" (HTTP Basic) or personal access token (Bearer)
	authHeader := ""
	if strings.Contains(secretStr, ":") {
		authHeader = "Basic " + basicAuthToken(secretStr)
	} else {
		authHeader = "Bearer " + secretStr
	}

	return &JiraTracker{
		cfg:        cfg,
		client:     client,
		authHeader: authHeader,
		publicURL:  strings.TrimSuffix(publicURL, "/"),
	}, nil
}

// CreateIssue opens a Jira issue with Atlassian Document Format (ADF) description for Jira v3.
func (j *JiraTracker) CreateIssue(ctx context.Context, finding *domain.Finding, appName string) (string, string, error) {
	if finding == nil {
		return "", "", errors.New("finding is nil")
	}

	proj := strings.TrimSpace(j.cfg.DefaultProject)
	if proj == "" {
		return "", "", errors.New("jira: defaultProject is not set; Rampart does not guess a project")
	}
	issueType := j.cfg.IssueType
	if issueType == "" {
		issueType = "Bug"
	}

	priorityName := ""
	if len(j.cfg.SeverityToPriority) > 0 {
		priorityName = j.cfg.SeverityToPriority[strings.ToLower(string(finding.Severity))]
	}
	if priorityName == "" {
		switch strings.ToLower(string(finding.Severity)) {
		case "critical":
			priorityName = "Highest"
		case "high":
			priorityName = "High"
		case "medium":
			priorityName = "Medium"
		case "low":
			priorityName = "Low"
		default:
			priorityName = "Lowest"
		}
	}

	adfDesc := BuildJiraADF(finding, appName, j.findingLink(finding))

	labels := []string{
		"rampart",
		"security",
		"severity-" + strings.ToLower(string(finding.Severity)),
		FindingLabel(finding.ID),
	}
	if finding.Notice != "" {
		labels = []string{"rampart", "compliance", FindingLabel(finding.ID)}
	}

	fields := map[string]any{
		"project": map[string]string{
			"key": proj,
		},
		"summary":     truncateRunes(strings.NewReplacer("\r", " ", "\n", " ").Replace(fmt.Sprintf("[%s] %s in %s", strings.ToUpper(string(finding.Severity)), finding.Title, appName)), jiraSummaryMax),
		"description": adfDesc,
		"issuetype": map[string]string{
			"name": issueType,
		},
	}
	// D70 B10: one field the project's create screen lacks makes Jira refuse the whole issue, so priority and labels
	// go only where the screen accepts them. Without labels, the lookup before a retry (B2) cannot find the issue.
	if j.accepts("priority") {
		fields["priority"] = map[string]string{"name": priorityName}
	}
	if j.accepts("labels") {
		fields["labels"] = labels
	}

	// Custom fields: placeholders are filled, and none may replace a field this tracker owns.
	for k, v := range j.cfg.CustomFields {
		if coreJiraFields[strings.ToLower(k)] {
			continue
		}
		fields[k] = renderCustomField(v, finding, appName)
	}

	payload := map[string]any{
		"fields": fields,
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", "", fmt.Errorf("jira: marshaling issue payload: %w", err)
	}

	endpoint := strings.TrimSuffix(j.cfg.URL, "/") + "/rest/api/3/issue"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", "", fmt.Errorf("jira: creating request: %w", err)
	}

	req.Header.Set("Authorization", j.authHeader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	// Creating an issue is not idempotent: a retry after a lost answer would open a second ticket. One attempt; the
	// ticket sweeper decides about another (D70).
	respBody, status, _, err := j.client.DoWithRetry(ctx, req, false)
	if err != nil {
		return "", "", fmt.Errorf("jira: issue creation failed: %w", err)
	}

	if status != http.StatusCreated && status != http.StatusOK {
		return "", "", &domain.TrackerError{Status: status, Message: fmt.Sprintf("jira: issue creation returned status %d", status)}
	}

	var res struct {
		ID   string `json:"id"`
		Key  string `json:"key"`
		Self string `json:"self"`
	}
	if err := json.Unmarshal(respBody, &res); err != nil {
		return "", "", fmt.Errorf("jira: unmarshaling response: %w", err)
	}

	ticketURL := fmt.Sprintf("%s/browse/%s", strings.TrimSuffix(j.cfg.URL, "/"), res.Key)
	return res.Key, ticketURL, nil
}

// FindIssueByLabel searches for an existing Jira issue carrying the given finding label (D70 B2).
func (j *JiraTracker) FindIssueByLabel(ctx context.Context, label string) (string, string, error) {
	if label == "" {
		return "", "", errors.New("label is empty")
	}
	jql := fmt.Sprintf("labels = %q", label)
	endpoint := fmt.Sprintf("%s/rest/api/3/search?jql=%s&maxResults=1&fields=key", strings.TrimSuffix(j.cfg.URL, "/"), url.QueryEscape(jql))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", fmt.Errorf("jira find issue: %w", err)
	}
	req.Header.Set("Authorization", j.authHeader)
	req.Header.Set("Accept", "application/json")

	respBody, status, _, err := j.client.DoWithRetry(ctx, req, true)
	if err != nil {
		return "", "", fmt.Errorf("jira find issue failed: %w", err)
	}
	if status != http.StatusOK {
		return "", "", &domain.TrackerError{Status: status, Message: fmt.Sprintf("jira find issue returned status %d", status)}
	}

	var res struct {
		Issues []struct {
			Key string `json:"key"`
		} `json:"issues"`
	}
	if err := json.Unmarshal(respBody, &res); err != nil {
		return "", "", fmt.Errorf("jira find issue: unmarshaling response: %w", err)
	}
	if len(res.Issues) == 0 {
		return "", "", nil
	}
	key := res.Issues[0].Key
	ticketURL := fmt.Sprintf("%s/browse/%s", strings.TrimSuffix(j.cfg.URL, "/"), key)
	return key, ticketURL, nil
}

// Comment posts a comment on an existing Jira issue using ADF format (docs/21 §2.3).
func (j *JiraTracker) Comment(ctx context.Context, ticketRef, comment string) error {
	if ticketRef == "" {
		return errors.New("ticketRef is empty")
	}
	endpoint := fmt.Sprintf("%s/rest/api/3/issue/%s/comment", strings.TrimSuffix(j.cfg.URL, "/"), ticketRef)
	bodyMap := map[string]any{
		"body": map[string]any{
			"type":    "doc",
			"version": 1,
			"content": []map[string]any{
				{
					"type": "paragraph",
					"content": []map[string]any{
						{
							"type": "text",
							"text": comment,
						},
					},
				},
			},
		},
	}
	raw, err := json.Marshal(bodyMap)
	if err != nil {
		return fmt.Errorf("jira comment marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("jira comment request: %w", err)
	}
	req.Header.Set("Authorization", j.authHeader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	_, status, _, err := j.client.DoWithRetry(ctx, req, false)
	if err != nil {
		return fmt.Errorf("jira comment failed: %w", err)
	}
	if status < 200 || status >= 300 {
		return &domain.TrackerError{Status: status, Message: fmt.Sprintf("jira comment returned status %d", status)}
	}
	return nil
}

// Close transitions a Jira issue to a closed or resolved state (docs/21 §2.3).
func (j *JiraTracker) Close(ctx context.Context, ticketRef string) error {
	if ticketRef == "" {
		return errors.New("ticketRef is empty")
	}
	transEndpoint := fmt.Sprintf("%s/rest/api/3/issue/%s/transitions", strings.TrimSuffix(j.cfg.URL, "/"), ticketRef)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, transEndpoint, nil)
	if err != nil {
		return fmt.Errorf("jira transitions request: %w", err)
	}
	req.Header.Set("Authorization", j.authHeader)
	req.Header.Set("Accept", "application/json")

	respBody, status, _, err := j.client.DoWithRetry(ctx, req, true)
	if err != nil {
		return fmt.Errorf("jira list transitions failed: %w", err)
	}
	if status != http.StatusOK {
		return &domain.TrackerError{Status: status, Message: fmt.Sprintf("jira list transitions returned status %d", status)}
	}

	var transResp struct {
		Transitions []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			To   struct {
				Name string `json:"name"`
			} `json:"to"`
		} `json:"transitions"`
	}
	if err := json.Unmarshal(respBody, &transResp); err != nil {
		return fmt.Errorf("jira unmarshal transitions: %w", err)
	}

	targetID := ""
	for _, t := range transResp.Transitions {
		lowerName := strings.ToLower(t.Name)
		lowerTo := strings.ToLower(t.To.Name)
		if lowerName == "done" || lowerName == "closed" || lowerName == "resolve issue" || lowerName == "resolved" ||
			lowerTo == "done" || lowerTo == "closed" || lowerTo == "resolved" {
			targetID = t.ID
			break
		}
	}
	if targetID == "" && len(transResp.Transitions) > 0 {
		targetID = transResp.Transitions[0].ID
	}
	if targetID == "" {
		return errors.New("no valid close transition found for jira issue")
	}

	execBody := map[string]any{
		"transition": map[string]string{"id": targetID},
	}
	raw, err := json.Marshal(execBody)
	if err != nil {
		return err
	}
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, transEndpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	postReq.Header.Set("Authorization", j.authHeader)
	postReq.Header.Set("Content-Type", "application/json")

	_, postStatus, _, err := j.client.DoWithRetry(ctx, postReq, false)
	if err != nil {
		return fmt.Errorf("jira execute transition failed: %w", err)
	}
	if postStatus < 200 || postStatus >= 300 {
		return &domain.TrackerError{Status: postStatus, Message: fmt.Sprintf("jira close transition returned status %d", postStatus)}
	}
	return nil
}

// Check verifies Jira connectivity and credentials. It speaks REST v3, which Jira Cloud offers; Jira Data Center
// speaks v2 and is not supported yet (D70).
func (j *JiraTracker) Check(ctx context.Context) error {
	endpoint := strings.TrimSuffix(j.cfg.URL, "/") + "/rest/api/3/myself"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("jira check: creating request: %w", err)
	}

	req.Header.Set("Authorization", j.authHeader)
	req.Header.Set("Accept", "application/json")

	_, status, _, err := j.client.DoWithRetry(ctx, req, true)
	if err != nil {
		return fmt.Errorf("jira check failed: %w", err)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("jira check returned status %d", status)
	}
	return nil
}

// BuildJiraADF creates an Atlassian Document Format JSON structure for Jira v3.
func BuildJiraADF(finding *domain.Finding, appName, findingURL string) map[string]any {
	var paragraphs []map[string]any

	// 1. Overview paragraph
	overviewText := fmt.Sprintf("A %s vulnerability was identified in application %q.", strings.ToUpper(string(finding.Severity)), appName)
	if finding.Notice != "" {
		overviewText = fmt.Sprintf("A compliance notice for %q.", appName)
	}
	paragraphs = append(paragraphs, map[string]any{
		"type": "paragraph",
		"content": []map[string]any{
			{"type": "text", "text": overviewText},
		},
	})

	// 2. Details paragraph
	if finding.Description != "" {
		paragraphs = append(paragraphs, map[string]any{
			"type": "paragraph",
			"content": []map[string]any{
				{"type": "text", "text": "Description: ", "marks": []map[string]any{{"type": "strong"}}},
				{"type": "text", "text": truncateRunes(finding.Description, jiraDescriptionMax)},
			},
		})
	}

	// 3. Location paragraph
	locStr := finding.Location.PrimaryPath()
	if locStr == "" && finding.Location.Code != nil {
		locStr = fmt.Sprintf("%s:%d", finding.Location.Code.FilePath, finding.Location.Code.StartLine)
	}
	if locStr != "" {
		paragraphs = append(paragraphs, map[string]any{
			"type": "paragraph",
			"content": []map[string]any{
				{"type": "text", "text": "Location: ", "marks": []map[string]any{{"type": "strong"}}},
				{"type": "text", "text": locStr},
			},
		})
	}

	// 4. Deep link paragraph
	if findingURL != "" {
		paragraphs = append(paragraphs, map[string]any{
			"type": "paragraph",
			"content": []map[string]any{
				{"type": "text", "text": "View in Rampart: ", "marks": []map[string]any{{"type": "strong"}}},
				{
					"type": "text",
					"text": findingURL,
					"marks": []map[string]any{
						{
							"type": "link",
							"attrs": map[string]string{
								"href": findingURL,
							},
						},
					},
				},
			},
		})
	}

	return map[string]any{
		"type":    "doc",
		"version": 1,
		"content": paragraphs,
	}
}

// GitHubTracker creates issues in GitHub repositories (D60, D66, D69).
type GitHubTracker struct {
	connectorName string
	policy        domain.ConnectorTicketingPolicy
	cfg           domain.GitHubConnectorConfig
	client        *SafeClient
	token         string
	publicURL     string
	tenantSlug    string
	apiBaseURL    string
}

// SetTenantSlug sets the tenant as the UI names it in links.
func (g *GitHubTracker) SetTenantSlug(s string) { g.tenantSlug = s }

// fenceFor returns a code fence longer than any run of backticks in s, so text from a scanner cannot close it.
func fenceFor(s string) string {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	n := 3
	if longest >= n {
		n = longest + 1
	}
	return strings.Repeat("`", n)
}

// NewGitHubTracker creates a new GitHubTracker instance.
func NewGitHubTracker(cfg domain.GitHubConnectorConfig, client *SafeClient, secret []byte, publicURL string) (*GitHubTracker, error) {
	if cfg.Owner == "" || cfg.Repo == "" {
		return nil, errors.New("github tracker: owner and repo must be set")
	}
	token := strings.TrimSpace(string(secret))
	if token == "" {
		return nil, errors.New("github tracker: token is empty")
	}
	if client == nil {
		client = NewSafeClient()
	}

	return &GitHubTracker{
		cfg:        cfg,
		client:     client,
		token:      token,
		publicURL:  strings.TrimSuffix(publicURL, "/"),
		apiBaseURL: "https://api.github.com",
	}, nil
}

// Name returns the connector name or default "github".
func (g *GitHubTracker) Name() string {
	if g.connectorName != "" {
		return g.connectorName
	}
	return "github"
}

// SetConnectorName sets the specific connector instance name.
func (g *GitHubTracker) SetConnectorName(name string) { g.connectorName = name }

// SetTicketingPolicy configures the ticketing policy.
func (g *GitHubTracker) SetTicketingPolicy(p domain.ConnectorTicketingPolicy) { g.policy = p }

// MaxPerHour returns the configured rate limit or 0 if unset.
func (g *GitHubTracker) MaxPerHour() int { return g.policy.MaxPerHour }

// SetAPIBaseURL overrides the GitHub API URL for GitHub Enterprise Server or tests.
func (g *GitHubTracker) SetAPIBaseURL(u string) {
	g.apiBaseURL = strings.TrimSuffix(u, "/")
}

// CreateIssue opens an issue in the target GitHub repository.
func (g *GitHubTracker) CreateIssue(ctx context.Context, finding *domain.Finding, appName string) (string, string, error) {
	if finding == nil {
		return "", "", errors.New("finding is nil")
	}

	title := truncateRunes(strings.NewReplacer("\r", " ", "\n", " ").Replace(fmt.Sprintf("[%s] %s in %s", strings.ToUpper(string(finding.Severity)), finding.Title, appName)), githubTitleMax)

	// Text from a scanner is untrusted. Written as markdown it could mention people (@name), link or load an image
	// from another host, or close another issue ("fixes #1"); inside a code block it is only text (D70).
	var bodyBuilder strings.Builder
	if finding.Notice != "" {
		fmt.Fprintf(&bodyBuilder, "### Compliance notice\n\n")
	} else {
		fmt.Fprintf(&bodyBuilder, "### Vulnerability Alert\n\n")
	}
	fmt.Fprintf(&bodyBuilder, "- **Application**: %s\n", codeSpan(appName))
	if finding.Notice == "" {
		fmt.Fprintf(&bodyBuilder, "- **Severity**: **%s**\n", strings.ToUpper(string(finding.Severity)))
	}
	if finding.RuleID != "" {
		fmt.Fprintf(&bodyBuilder, "- **Rule**: %s\n", codeSpan(finding.RuleID))
	}
	locStr := finding.Location.PrimaryPath()
	if locStr == "" && finding.Location.Code != nil {
		locStr = fmt.Sprintf("%s:%d", finding.Location.Code.FilePath, finding.Location.Code.StartLine)
	}
	if locStr != "" {
		fmt.Fprintf(&bodyBuilder, "- **Location**: %s\n", codeSpan(locStr))
	}
	if finding.Notice == "" {
		fmt.Fprintf(&bodyBuilder, "- **Finding**: %s\n", codeSpan(truncateRunes(finding.Title, 300)))
	}
	if finding.Description != "" {
		desc := truncateRunes(finding.Description, githubBodyMax-2000)
		fence := fenceFor(desc)
		fmt.Fprintf(&bodyBuilder, "\n#### Description\n\n%s\n%s\n%s\n", fence, desc, fence)
	}
	if g.publicURL != "" && g.tenantSlug != "" {
		page := "findings/" + finding.ID.String()
		if finding.Notice != "" {
			page = "compliance" // there is no finding page for a notice
		}
		fmt.Fprintf(&bodyBuilder, "\n[**View in Rampart**](%s/t/%s/%s)\n", g.publicURL, g.tenantSlug, page)
	}

	labels := []string{"security", "rampart"}
	if finding.Notice != "" {
		labels = []string{"compliance", "rampart"}
	}
	if len(g.cfg.DefaultLabels) > 0 {
		labels = append(labels, g.cfg.DefaultLabels...)
	}
	sevLabel := ""
	if finding.Notice == "" {
		if len(g.cfg.SeverityToLabels) > 0 {
			sevLabel = g.cfg.SeverityToLabels[strings.ToLower(string(finding.Severity))]
		}
		if sevLabel != "" {
			labels = append(labels, sevLabel)
		} else {
			labels = append(labels, "severity:"+strings.ToLower(string(finding.Severity)))
		}
	}
	labels = append(labels, FindingLabel(finding.ID))

	payload := map[string]any{
		"title":  title,
		"body":   bodyBuilder.String(),
		"labels": labels,
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", "", fmt.Errorf("github: marshaling issue payload: %w", err)
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues", g.apiBaseURL, g.cfg.Owner, g.cfg.Repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", "", fmt.Errorf("github: creating request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")

	// Not idempotent: one attempt, see JiraTracker.CreateIssue.
	respBody, status, _, err := g.client.DoWithRetry(ctx, req, false)
	if err != nil {
		return "", "", fmt.Errorf("github: issue creation failed: %w", err)
	}

	if status != http.StatusCreated {
		return "", "", &domain.TrackerError{Status: status, Message: fmt.Sprintf("github: issue creation returned status %d", status)}
	}

	var res struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.Unmarshal(respBody, &res); err != nil {
		return "", "", fmt.Errorf("github: unmarshaling response: %w", err)
	}

	ticketID := fmt.Sprintf("#%d", res.Number)
	return ticketID, res.HTMLURL, nil
}

// FindIssueByLabel searches for an existing issue carrying the given finding label (D70 B2).
func (g *GitHubTracker) FindIssueByLabel(ctx context.Context, label string) (string, string, error) {
	if label == "" {
		return "", "", errors.New("label is empty")
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues?labels=%s&state=all&per_page=1", g.apiBaseURL, g.cfg.Owner, g.cfg.Repo, url.QueryEscape(label))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", fmt.Errorf("github find issue: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	respBody, status, _, err := g.client.DoWithRetry(ctx, req, true)
	if err != nil {
		return "", "", fmt.Errorf("github find issue failed: %w", err)
	}
	if status != http.StatusOK {
		return "", "", &domain.TrackerError{Status: status, Message: fmt.Sprintf("github find issue returned status %d", status)}
	}

	var issues []struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.Unmarshal(respBody, &issues); err != nil {
		return "", "", fmt.Errorf("github find issue: unmarshaling response: %w", err)
	}
	if len(issues) == 0 {
		return "", "", nil
	}
	return fmt.Sprintf("#%d", issues[0].Number), issues[0].HTMLURL, nil
}

// Comment posts a comment on an existing GitHub issue (docs/21 §2.3).
func (g *GitHubTracker) Comment(ctx context.Context, ticketRef, comment string) error {
	issueNum := strings.TrimPrefix(ticketRef, "#")
	if issueNum == "" {
		return errors.New("ticketRef is empty")
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%s/comments", g.apiBaseURL, g.cfg.Owner, g.cfg.Repo, issueNum)
	bodyMap := map[string]string{"body": comment}
	raw, err := json.Marshal(bodyMap)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")

	_, status, _, err := g.client.DoWithRetry(ctx, req, false)
	if err != nil {
		return fmt.Errorf("github comment failed: %w", err)
	}
	if status < 200 || status >= 300 {
		return &domain.TrackerError{Status: status, Message: fmt.Sprintf("github comment returned status %d", status)}
	}
	return nil
}

// Close closes an existing GitHub issue with state_reason: completed (docs/21 §2.3).
func (g *GitHubTracker) Close(ctx context.Context, ticketRef string) error {
	issueNum := strings.TrimPrefix(ticketRef, "#")
	if issueNum == "" {
		return errors.New("ticketRef is empty")
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%s", g.apiBaseURL, g.cfg.Owner, g.cfg.Repo, issueNum)
	bodyMap := map[string]string{
		"state":        "closed",
		"state_reason": "completed",
	}
	raw, err := json.Marshal(bodyMap)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Content-Type", "application/json")

	_, status, _, err := g.client.DoWithRetry(ctx, req, false)
	if err != nil {
		return fmt.Errorf("github close issue failed: %w", err)
	}
	if status < 200 || status >= 300 {
		return &domain.TrackerError{Status: status, Message: fmt.Sprintf("github close issue returned status %d", status)}
	}
	return nil
}

// Check verifies GitHub repository write/push permissions (D60).
func (g *GitHubTracker) Check(ctx context.Context) error {
	endpoint := fmt.Sprintf("%s/repos/%s/%s", g.apiBaseURL, g.cfg.Owner, g.cfg.Repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("github check: creating request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	respBody, status, _, err := g.client.DoWithRetry(ctx, req, true)
	if err != nil {
		return fmt.Errorf("github check failed: %w", err)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("github check returned status %d", status)
	}

	var repo struct {
		Permissions struct {
			Push bool `json:"push"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(respBody, &repo); err == nil {
		if !repo.Permissions.Push {
			return errors.New("github check: token lacks push/write permissions on repository")
		}
	}

	return nil
}

// DefaultTrackerResolver resolves trackers from registered Connectors in store.
type DefaultTrackerResolver struct {
	store          domainConnectorStore
	secretResolver SecretResolver
	client         *SafeClient
	publicURL      string
	dialTracker    func(cfg trackerclient.DialConfig) (*trackerclient.Client, error)
	conns          *TrackerConnections // one gRPC connection per external tracker, closed by Close
}

type domainConnectorStore interface {
	ListConnectors(ctx context.Context, tenantID uuid.UUID, types ...domain.ConnectorType) ([]domain.Connector, error)
}

// NewDefaultTrackerResolver builds a DefaultTrackerResolver.
func NewDefaultTrackerResolver(st domainConnectorStore, secretResolver SecretResolver, client *SafeClient, publicURL string) *DefaultTrackerResolver {
	if client == nil {
		client = NewSafeClient()
	}
	return &DefaultTrackerResolver{
		store:          st,
		secretResolver: secretResolver,
		client:         client,
		publicURL:      publicURL,
		dialTracker:    trackerclient.Dial,
		conns:          NewTrackerConnections(),
	}
}

// Connections is the resolver's gRPC connection cache, for the inbound webhook handler to share.
func (r *DefaultTrackerResolver) Connections() *TrackerConnections { return r.conns }

// Close closes every external tracker connection the resolver keeps. The server calls it at shutdown.
func (r *DefaultTrackerResolver) Close() error {
	if r.conns == nil {
		return nil
	}
	return r.conns.Close()
}

// SetTrackerDialer overrides the gRPC dialer used when resolving externalTracker containers (for tests).
func (r *DefaultTrackerResolver) SetTrackerDialer(fn func(cfg trackerclient.DialConfig) (*trackerclient.Client, error)) {
	if fn != nil {
		r.dialTracker = fn
	}
}

// ResolveTracker returns the tracker of the tenant that has ticketing.onCritical enabled (D70 B3).
// If multiple connectors have onCritical enabled, it returns an error; if none, it returns nil.
func (r *DefaultTrackerResolver) ResolveTracker(ctx context.Context, tenantID uuid.UUID) (Tracker, error) {
	if r.store == nil {
		return nil, nil
	}

	slug := ""
	if ts, ok := r.store.(interface {
		GetTenant(ctx context.Context, id uuid.UUID) (*domain.Tenant, error)
	}); ok {
		if t, terr := ts.GetTenant(ctx, tenantID); terr == nil && t != nil {
			slug = t.Slug
		}
	}

	if tts, ok := r.store.(domain.TicketTrackerStore); ok {
		if ttList, err := tts.ListTicketTrackers(ctx, tenantID); err == nil {
			var ttCand *domain.TicketTracker
			var ttCount int
			for i := range ttList {
				tt := &ttList[i]
				if !tt.Enabled || (tt.Spec.Enabled != nil && !*tt.Spec.Enabled) {
					continue
				}
				if tt.Spec.Ticketing != nil && tt.Spec.Ticketing.OnCritical {
					ttCount++
					if ttCand == nil {
						ttCand = tt
					}
				}
			}
			if ttCount > 1 {
				return nil, fmt.Errorf("multiple TicketTrackers have onCritical ticketing enabled; exactly one tracker must have onCritical: true")
			}
			if ttCand != nil {
				return r.resolveTicketTracker(ctx, tenantID, slug, *ttCand)
			}
		}
	}

	connectors, err := r.store.ListConnectors(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	secret := func(conn domain.Connector, ref domain.SecretKeyRef) ([]byte, error) {
		if r.secretResolver == nil {
			return nil, fmt.Errorf("connector %q: no secret resolver", conn.Name)
		}
		b, serr := r.secretResolver.GetSecretMaterial(ctx, tenantID, domain.ConnectorSecretStorageKey(conn.Name, ref.Key))
		if serr != nil || len(b) == 0 {
			return nil, fmt.Errorf("connector %q: its credentials could not be read", conn.Name)
		}
		return b, nil
	}

	var candidate *domain.Connector
	var candidatesCount int
	for i := range connectors {
		conn := &connectors[i]
		if conn.Type != domain.ConnectorTypeJira && conn.Type != domain.ConnectorTypeGitHub && conn.Type != domain.ConnectorTypeExternalTracker {
			continue
		}
		if c := conn.GetCondition("Connected"); c != nil && c.Status == "False" {
			continue
		}
		// D70 B3: Choose connector that has onCritical: true
		if conn.Spec.Ticketing != nil && conn.Spec.Ticketing.OnCritical {
			candidatesCount++
			if candidate == nil {
				candidate = conn
			}
		}
	}

	if candidatesCount > 1 {
		return nil, fmt.Errorf("multiple connectors have onCritical ticketing enabled; exactly one tracker must have onCritical: true")
	}

	if candidate == nil {
		return nil, nil
	}

	conn := *candidate
	switch conn.Type {
	case domain.ConnectorTypeJira:
		if conn.Spec.Jira == nil {
			return nil, errors.New("jira config is nil")
		}
		b, serr := secret(conn, conn.Spec.Jira.CredentialsSecretRef)
		if serr != nil {
			return nil, serr
		}
		t, terr := NewJiraTracker(*conn.Spec.Jira, r.client.Scoped(tenantID, conn.Type), b, r.publicURL)
		if terr != nil {
			return nil, terr
		}
		t.SetTenantSlug(slug)
		t.SetConnectorName(conn.Name)
		t.SetAcceptedFields(conn.Status.AcceptedFields) // D87, D70 B10
		if conn.Spec.Ticketing != nil {
			t.SetTicketingPolicy(*conn.Spec.Ticketing)
		}
		return t, nil

	case domain.ConnectorTypeGitHub:
		if conn.Spec.GitHub == nil {
			return nil, errors.New("github config is nil")
		}
		b, serr := secret(conn, conn.Spec.GitHub.CredentialsSecretRef)
		if serr != nil {
			return nil, serr
		}
		t, terr := NewGitHubTracker(*conn.Spec.GitHub, r.client.Scoped(tenantID, conn.Type), b, r.publicURL)
		if terr != nil {
			return nil, terr
		}
		t.SetTenantSlug(slug)
		t.SetConnectorName(conn.Name)
		if conn.Spec.Ticketing != nil {
			t.SetTicketingPolicy(*conn.Spec.Ticketing)
		}
		return t, nil

	case domain.ConnectorTypeExternalTracker:
		return r.resolveExternalTracker(ctx, tenantID, slug, conn)
	}

	return nil, nil
}

func (r *DefaultTrackerResolver) resolveTicketTracker(ctx context.Context, tenantID uuid.UUID, slug string, tt domain.TicketTracker) (Tracker, error) {
	cfg := domain.ExternalTrackerConnectorConfig{
		TrackerRef:       tt.Spec.TrackerRef,
		DefaultProject:   tt.Spec.DefaultProject,
		Config:           tt.Spec.Config,
		Secrets:          tt.Spec.Secrets,
		WebhookSecretRef: tt.Spec.WebhookSecretRef,
	}
	if tt.Spec.TwoWaySync != nil {
		cfg.TwoWaySync = tt.Spec.TwoWaySync.Enabled
	}
	secrets := make(map[string]string, len(tt.Spec.Secrets)+2)
	readSlot := func(slot string, ref domain.SecretKeyRef) error {
		if ref.Name == "" {
			return nil
		}
		if r.secretResolver == nil {
			return fmt.Errorf("ticketTracker %q: no secret resolver for secret %q", tt.Name, slot)
		}
		b, serr := r.secretResolver.GetSecretMaterial(ctx, tenantID, domain.TicketTrackerSecretStorageKey(tt.Name, slot))
		if serr != nil || len(b) == 0 {
			return fmt.Errorf("ticketTracker %q: secret %q (%s) could not be read", tt.Name, slot, ref.Name)
		}
		secrets[slot] = string(b)
		return nil
	}
	if err := readSlot("credentials", tt.Spec.CredentialsSecretRef); err != nil {
		return nil, err
	}
	if err := readSlot("webhook", tt.Spec.WebhookSecretRef); err != nil {
		return nil, err
	}
	for secName, ref := range tt.Spec.Secrets {
		if err := readSlot(secName, ref); err != nil {
			return nil, err
		}
	}
	return r.dialExternalTracker(ctx, tenantID, slug, "ticketTracker", tt.Name, cfg, secrets, tt.Status.AcceptedFields, tt.Spec.Ticketing)
}

func (r *DefaultTrackerResolver) resolveExternalTracker(ctx context.Context, tenantID uuid.UUID, slug string, conn domain.Connector) (Tracker, error) {
	if conn.Spec.ExternalTracker == nil {
		return nil, errors.New("externalTracker config is nil")
	}
	cfg := *conn.Spec.ExternalTracker
	secrets := make(map[string]string, len(cfg.Secrets))
	for secName, ref := range cfg.Secrets {
		if r.secretResolver == nil {
			return nil, fmt.Errorf("connector %q: no secret resolver for secret %q", conn.Name, secName)
		}
		b, serr := r.secretResolver.GetSecretMaterial(ctx, tenantID, domain.ConnectorSecretStorageKey(conn.Name, secName))
		if serr != nil || len(b) == 0 {
			return nil, fmt.Errorf("connector %q: secret %q (%s) could not be read", conn.Name, secName, ref.Name)
		}
		secrets[secName] = string(b)
	}
	return r.dialExternalTracker(ctx, tenantID, slug, "connector", conn.Name, cfg, secrets, conn.Status.AcceptedFields, conn.Spec.Ticketing)
}

func (r *DefaultTrackerResolver) dialExternalTracker(
	ctx context.Context,
	tenantID uuid.UUID,
	slug, kindLabel, name string,
	cfg domain.ExternalTrackerConnectorConfig,
	secrets map[string]string,
	acceptedFields []string,
	ticketing *domain.ConnectorTicketingPolicy,
) (Tracker, error) {
	ts, ok := r.store.(domain.TrackerStore)
	if !ok {
		return nil, fmt.Errorf("%s %q: store does not support external tracker lookup", kindLabel, name)
	}
	scope := strings.ToLower(strings.TrimSpace(cfg.TrackerRef.Scope))
	if scope == "" {
		scope = "cluster"
	}
	obj, found, err := ts.GetTracker(ctx, tenantID, scope, cfg.TrackerRef.Namespace, cfg.TrackerRef.Name)
	if err != nil {
		return nil, fmt.Errorf("%s %q: lookup external tracker %q: %w", kindLabel, name, cfg.TrackerRef.Name, err)
	}
	if !found {
		return nil, fmt.Errorf("%s %q: referenced external tracker %q (%s) not found", kindLabel, name, cfg.TrackerRef.Name, scope)
	}
	if obj.Error != "" {
		return nil, fmt.Errorf("%s %q: external tracker %q was refused: %s", kindLabel, name, cfg.TrackerRef.Name, obj.Error)
	}
	spec, err := parseStoredTracker(obj)
	if err != nil {
		return nil, fmt.Errorf("%s %q: invalid external tracker spec %q: %w", kindLabel, name, cfg.TrackerRef.Name, err)
	}
	if !spec.IsEnabled() {
		return nil, fmt.Errorf("%s %q: external tracker %q is disabled", kindLabel, name, cfg.TrackerRef.Name)
	}

	if r.conns == nil { // a resolver built as a literal (tests)
		r.conns = NewTrackerConnections()
	}
	// One connection per tracker, reused by every pending ticket and every tenant bound to it (docs/51 step 1.4).
	cli, err := r.conns.Client(trackerIdentity(obj), trackerclient.DialConfig{
		Target:  spec.Target(obj.Namespace),
		Secure:  spec.UseTLS(),
		Timeout: spec.Timeout(),
	}, r.dialTracker)
	if err != nil {
		return nil, fmt.Errorf("%s %q: dial external tracker %q: %w", kindLabel, name, cfg.TrackerRef.Name, err)
	}
	t, err := NewGrpcTracker(cfg, cli, secrets, r.publicURL)
	if err != nil {
		return nil, err
	}
	t.shared = true // the connection belongs to r.conns: CloseClient leaves it open
	t.SetTenantSlug(slug)
	t.SetConnectorName(name)
	t.SetAcceptedFields(acceptedFields)
	if ticketing != nil {
		t.SetTicketingPolicy(*ticketing)
	}
	return t, nil
}

// codeSpan writes s as a markdown code span that s itself cannot end.
func codeSpan(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}
