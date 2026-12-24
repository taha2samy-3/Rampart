package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
)

// AssistantGrant is what a person lets an AI assistant do in their name (D242). It is theirs: their role and what they may see hold for it at
// every request, and it ends with their membership.
type AssistantGrant struct {
	ID          uuid.UUID
	TenantID    uuid.UUID
	UserID      uuid.UUID
	ClientID    string
	ClientName  string
	RedirectURI string
	// MayWrite says that it may change findings, as far as the person may.
	MayWrite      bool
	CodeHash      string
	CodeChallenge string // S256
	CodeExpiresAt time.Time
	IdP           IdPLink // Name, ID and Subject of the sign-in it was given in
	Groups        []string
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// AssistantTokens are the hashes of a new pair of tokens.
type AssistantTokens struct {
	Access, Refresh string
	AccessExpiresAt time.Time
}

// AssistantPrincipal is a grant with the person and the role they hold now.
type AssistantPrincipal struct {
	AssistantGrant
	Email, Name     string
	Role            Role
	AccessExpiresAt time.Time
}

// AssistantStore keeps the grants (PostgreSQL). A grant that is not there, has run out or is for another client is ErrUnauthorized.
type AssistantStore interface {
	CreateAssistantGrant(ctx context.Context, g AssistantGrant) error
	// ExchangeAssistantCode takes the code of a grant, once. A second use of a code ends the grant: one of the two had stolen it.
	ExchangeAssistantCode(ctx context.Context, tenantID uuid.UUID, codeHash string, check func(AssistantGrant) error, t AssistantTokens, now time.Time) (*AssistantGrant, error)
	// RefreshAssistantGrant changes both tokens. A refresh token that was changed before ends the grant, unless it was a moment ago: two
	// requests of one client may meet.
	RefreshAssistantGrant(ctx context.Context, tenantID uuid.UUID, refreshHash, clientID string, t AssistantTokens, now time.Time) (*AssistantGrant, error)
	LookupAssistantGrant(ctx context.Context, tenantID uuid.UUID, accessHash string, now time.Time) (*AssistantPrincipal, error)
	// RevokeAssistantToken ends the grant that a token belongs to.
	RevokeAssistantToken(ctx context.Context, tenantID uuid.UUID, tokenHash, clientID string) error
}

const (
	assistantCode    = "rpc_"
	assistantAccess  = "rpm_"
	assistantRefresh = "rpr_"

	assistantCodeLife   = time.Minute
	assistantAccessLife = time.Hour
	// assistantGrantLife is how long a person's agreement lasts, as for the token of the command line.
	assistantGrantLife = 30 * 24 * time.Hour
)

// newAssistantSecret makes a secret that names its tenant, as an API token does (D4), with a prefix of its own: the API refuses it, and this
// endpoint refuses the API's. A token is good for one of the two only.
func newAssistantSecret(prefix string, tenantID uuid.UUID) (raw, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	raw = prefix + hex.EncodeToString(tenantID[:]) + "_" + base64.RawURLEncoding.EncodeToString(b)
	return raw, HashToken(raw), nil
}

func assistantTenant(prefix, raw string) (uuid.UUID, error) {
	rest, ok := strings.CutPrefix(raw, prefix)
	if !ok {
		return uuid.Nil, ErrUnauthorized
	}
	return TenantFromToken(tokenPrefix + rest)
}

func newAssistantTokens(tenantID uuid.UUID, now time.Time) (access, refresh string, t AssistantTokens, err error) {
	access, t.Access, err = newAssistantSecret(assistantAccess, tenantID)
	if err != nil {
		return
	}
	refresh, t.Refresh, err = newAssistantSecret(assistantRefresh, tenantID)
	t.AccessExpiresAt = now.Add(assistantAccessLife)
	return
}

// AuthenticateAssistant reads the bearer token of a request to the MCP endpoint. Only its own tokens are good there: not a session cookie, which
// a browser sends by itself, and not a token of the API (RFC 8707).
func AuthenticateAssistant(r *http.Request, st AssistantStore, now time.Time) (*AssistantPrincipal, *ContextUser, error) {
	kind, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(kind, "Bearer") {
		return nil, nil, ErrUnauthorized
	}
	raw = strings.TrimSpace(raw)
	tenantID, err := assistantTenant(assistantAccess, raw)
	if err != nil {
		return nil, nil, err
	}
	p, err := st.LookupAssistantGrant(r.Context(), tenantID, HashToken(raw), now)
	if err != nil {
		return nil, nil, err
	}
	return p, &ContextUser{
		Subject: p.Email, TenantID: p.TenantID, Role: p.Role, Scopes: []string{"tenant"},
		UserID: p.UserID, Email: p.Email, Name: p.Name, SessionID: p.ID,
		IdP: p.IdP.Name, IdPSubject: p.IdP.Subject, Groups: p.Groups,
	}, nil
}

// verifyPKCE checks a code verifier against its S256 challenge (RFC 7636).
func verifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]) == challenge
}

var errAssistantClient = errors.New("the code was given to another client, or for another address")
