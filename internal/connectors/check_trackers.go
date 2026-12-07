package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"rampart/internal/domain"
	trackerclient "rampart/internal/tracker/client"
)

// CheckInfo is what a Check learns besides "it works" (D87); defined in domain so the operator can read it.
type CheckInfo = domain.ConnectorCheckInfo

// DetailedChecker is a Checker that also returns what it learned. The operator stores it in the connector status.
type DetailedChecker interface {
	CheckDetailed(ctx context.Context, conn domain.Connector, secret []byte) (CheckInfo, error)
}

// SetGitHubAPI overrides the GitHub API base (tests).
func (c *DefaultChecker) SetGitHubAPI(u string) { c.githubAPI = u }

// CheckDetailed runs the connector's Check and returns what it learned.
func (c *DefaultChecker) CheckDetailed(ctx context.Context, conn domain.Connector, secret []byte) (CheckInfo, error) {
	s := c.forConnector(conn)
	switch conn.Type {
	case domain.ConnectorTypeJira, domain.ConnectorTypeGitHub:
		return CheckInfo{}, fmt.Errorf("built-in %s tracker was removed in Slice 6; migrate to ExternalTracker + TicketTracker", conn.Type)
	case domain.ConnectorTypeExternalTracker:
		return s.checkExternalTrackerDetailed(ctx, conn, secret)
	default:
		return CheckInfo{}, s.check(ctx, conn, secret)
	}
}

func (c *DefaultChecker) checkExternalTrackerDetailed(ctx context.Context, conn domain.Connector, secret []byte) (CheckInfo, error) {
	if conn.Spec.ExternalTracker == nil {
		return CheckInfo{}, errors.New("externalTracker config is nil")
	}
	if c.trackerStore == nil {
		return CheckInfo{}, errors.New("externalTracker check requires tracker store wiring")
	}
	cfg := *conn.Spec.ExternalTracker
	scope := strings.ToLower(strings.TrimSpace(cfg.TrackerRef.Scope))
	if scope == "" {
		scope = "cluster"
	}
	obj, found, err := c.trackerStore.GetTracker(ctx, conn.TenantID, scope, cfg.TrackerRef.Namespace, cfg.TrackerRef.Name)
	if err != nil {
		return CheckInfo{}, err
	}
	if !found {
		return CheckInfo{}, fmt.Errorf("referenced external tracker %q (%s) not found", cfg.TrackerRef.Name, scope)
	}
	if obj.Error != "" {
		return CheckInfo{}, fmt.Errorf("external tracker %q refused: %s", cfg.TrackerRef.Name, obj.Error)
	}
	spec, err := parseStoredTracker(obj)
	if err != nil {
		return CheckInfo{}, err
	}
	if !spec.IsEnabled() {
		return CheckInfo{}, fmt.Errorf("external tracker %q is disabled", cfg.TrackerRef.Name)
	}

	secrets := map[string]string{}
	if len(secret) > 0 {
		// Support either JSON map of named secrets or single default "token" key.
		if err := json.Unmarshal(secret, &secrets); err != nil {
			secrets = map[string]string{"token": strings.TrimSpace(string(secret))}
		}
	}
	dialFn := c.dialTracker
	if dialFn == nil {
		dialFn = trackerclient.Dial
	}
	cli, err := dialFn(trackerclient.DialConfig{
		Target:  spec.Target(obj.Namespace),
		Secure:  spec.UseTLS(),
		Timeout: spec.Timeout(),
	})
	if err != nil {
		return CheckInfo{}, err
	}

	tr, err := NewGrpcTracker(cfg, cli, secrets, "")
	if err != nil {
		_ = cli.Close()
		return CheckInfo{}, err
	}
	// A check is rare and asked for by a person: it dials its own connection and closes it when done.
	defer func() { _ = tr.CloseClient() }()
	tr.SetConnectorName(conn.Name)
	return tr.CheckDetailed(ctx)
}

