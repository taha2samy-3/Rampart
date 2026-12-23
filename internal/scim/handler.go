// Package scim is the SCIM 2.0 server (RFC 7643, RFC 7644; D235): the address at which an identity provider creates, changes and
// switches off the people of a tenant, and keeps its groups.
package scim

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ratelimit"
	"rampart/internal/telemetry"
)

// Store keeps what the providers send.
type Store interface {
	ListSCIMUsers(ctx context.Context, c domain.SCIMConnection, conds []domain.SCIMCondition, offset, limit int) ([]domain.SCIMUser, int, error)
	GetSCIMUser(ctx context.Context, c domain.SCIMConnection, id uuid.UUID) (*domain.SCIMUser, error)
	CreateSCIMUser(ctx context.Context, c domain.SCIMConnection, u *domain.SCIMUser) error
	UpdateSCIMUser(ctx context.Context, c domain.SCIMConnection, id uuid.UUID, change func(*domain.SCIMUser) error) (*domain.SCIMUser, bool, error)
	DeleteSCIMUser(ctx context.Context, c domain.SCIMConnection, id uuid.UUID) (*domain.SCIMUser, error)
	ListSCIMGroups(ctx context.Context, c domain.SCIMConnection, conds []domain.SCIMCondition, offset, limit int, members bool) ([]domain.SCIMGroup, int, error)
	GetSCIMGroup(ctx context.Context, c domain.SCIMConnection, id uuid.UUID, members bool) (*domain.SCIMGroup, error)
	CreateSCIMGroup(ctx context.Context, c domain.SCIMConnection, name, externalID string, members []uuid.UUID) (*domain.SCIMGroup, error)
	UpdateSCIMGroup(ctx context.Context, c domain.SCIMConnection, id uuid.UUID, ch domain.SCIMGroupChange) (*domain.SCIMGroup, bool, error)
	DeleteSCIMGroup(ctx context.Context, c domain.SCIMConnection, id uuid.UUID) (*domain.SCIMGroup, error)
}

// Deps are what the server works with.
type Deps struct {
	Store   Store
	Tenants auth.TenantLookup
	IdPs    auth.IdPStore
	Audit   auth.AuditStore
	// OpenIdPSecrets opens what the operator sealed, the token among it. Without it no request is let in.
	OpenIdPSecrets auth.IdPSecretOpener
	// PublicURL is server.publicUrl: the addresses in the answers begin with it, never with the Host header of a request.
	PublicURL string
	Logger    *slog.Logger
}

// Prefix is where the server answers, followed by the tenant's slug and the name of the provider. Entra ID asks for /scim in it.
const Prefix = "/scim/v2/"

const (
	maxBody     = 4 << 20
	pageSize    = 100
	maxPageSize = 200
)

// Handler answers under Prefix.
type Handler struct{ Deps }

func New(d Deps) *Handler {
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	d.IdPs = auth.OpenIdPStore(d.IdPs, d.OpenIdPSecrets)
	return &Handler{d}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.Handle(Prefix+"{tenant}/{idp}/{rest...}", h)
}

// request is one request that was let in.
type request struct {
	*http.Request
	h    *Handler
	conn domain.SCIMConnection
	base string // the address of the connection
	pick selection
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, tenant, err := h.connection(r)
	if err != nil {
		h.Logger.Error("scim: the provider cannot be read", "tenant", r.PathValue("tenant"), "idp", r.PathValue("idp"), "err", err)
		writeFailure(w, &failure{http.StatusInternalServerError, "", "the identity provider's settings cannot be read; the server log says why"})
		return
	}
	if conn == nil {
		h.Logger.Warn("scim: a request was refused: no such provider with scim, or not its token", "tenant", r.PathValue("tenant"), "idp", r.PathValue("idp"), "client", ratelimit.ClientIP(r))
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		writeFailure(w, &failure{http.StatusUnauthorized, "", "the token is missing or not valid for this address"})
		return
	}
	req := &request{Request: r, h: h, conn: *conn, pick: readSelection(r)}
	req.base = strings.TrimRight(h.PublicURL, "/") + Prefix + tenant + "/" + conn.IdPName
	status, body, err := req.answer(w)
	if err != nil {
		f := asFailure(err)
		if f == nil {
			h.Logger.Error("scim: the request failed", "tenant", tenant, "idp", conn.IdPName, "method", r.Method, "path", r.URL.Path, "err", err)
			f = &failure{http.StatusInternalServerError, "", "the server could not do this; its log says why"}
		}
		writeFailure(w, f)
		return
	}
	write(w, status, body)
}

// connection finds whose request this is. It is nil when the tenant, the provider, its scim setting or the token is not right: which
// of them is not said.
func (h *Handler) connection(r *http.Request) (*domain.SCIMConnection, string, error) {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	token = strings.TrimSpace(token)
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		return nil, "", nil
	}
	t, err := h.Tenants.GetTenantBySlug(r.Context(), r.PathValue("tenant"))
	if err != nil || t == nil {
		return nil, "", err
	}
	idp, err := h.IdPs.GetIdentityProvider(r.Context(), &t.ID, r.PathValue("idp"))
	if err != nil || idp == nil {
		return nil, "", err
	}
	if idp.Spec.Provisioning.SCIM == nil || idp.Secrets == nil || len(idp.Secrets.SCIMToken) < domain.MinSCIMTokenLength || (idp.TenantID == nil && !idp.IsTenantAllowed(t.Slug)) {
		return nil, "", nil
	}
	got, want := sha256.Sum256([]byte(token)), sha256.Sum256([]byte(idp.Secrets.SCIMToken))
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		return nil, "", nil
	}
	c := auth.SCIMConnection(t.ID, idp)
	return &c, t.Slug, nil
}

func (q *request) answer(w http.ResponseWriter) (int, any, error) {
	kind, id, _ := strings.Cut(strings.Trim(q.PathValue("rest"), "/"), "/")
	switch kind {
	case "ServiceProviderConfig", "ResourceTypes", "Schemas":
		return q.discover(kind, id)
	case "Me", "Bulk", ".search":
		return 0, nil, &failure{http.StatusNotImplemented, "", kind + " is not supported"}
	case "Users", "Groups":
	default:
		return 0, nil, &failure{http.StatusNotFound, "", "there is no such address"}
	}
	if id == ".search" {
		return 0, nil, &failure{http.StatusNotImplemented, "", "search with POST is not supported; use GET with a filter"}
	}
	var body map[string]any
	if q.Method == http.MethodPost || q.Method == http.MethodPut || q.Method == http.MethodPatch {
		var err error
		if body, err = readBody(w, q.Request); err != nil {
			return 0, nil, err
		}
	}
	res := resource(users{q})
	if kind == "Groups" {
		res = groups{q}
	}
	if id == "" {
		switch q.Method {
		case http.MethodGet:
			return q.list(res)
		case http.MethodPost:
			out, at, err := res.create(body)
			if err == nil {
				w.Header().Set("Location", at)
			}
			return http.StatusCreated, out, err
		}
		w.Header().Set("Allow", "GET, POST")
		return 0, nil, &failure{http.StatusMethodNotAllowed, "", q.Method + " is not possible here"}
	}
	key, err := uuid.Parse(id)
	if err != nil {
		return 0, nil, &failure{http.StatusNotFound, "", "there is no such resource"}
	}
	switch q.Method {
	case http.MethodGet:
		out, err := res.get(key)
		return http.StatusOK, out, err
	case http.MethodPut:
		out, err := res.replace(key, body)
		return http.StatusOK, out, err
	case http.MethodPatch:
		ops, err := operations(body)
		if err != nil {
			return 0, nil, err
		}
		return res.patch(key, ops)
	case http.MethodDelete:
		return http.StatusNoContent, nil, res.remove(key)
	}
	w.Header().Set("Allow", "GET, PUT, PATCH, DELETE")
	return 0, nil, &failure{http.StatusMethodNotAllowed, "", q.Method + " is not possible here"}
}

// resource is Users or Groups.
type resource interface {
	page(filter string, offset, limit int) ([]any, int, error)
	get(id uuid.UUID) (any, error)
	create(body map[string]any) (out any, location string, err error)
	replace(id uuid.UUID, body map[string]any) (any, error)
	patch(id uuid.UUID, ops []operation) (int, any, error)
	remove(id uuid.UUID) error
}

type listResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

func (q *request) list(res resource) (int, any, error) {
	start, err := q.number("startIndex", 1)
	if err != nil {
		return 0, nil, err
	}
	count, err := q.number("count", pageSize)
	if err != nil {
		return 0, nil, err
	}
	start, count = max(start, 1), min(max(count, 0), maxPageSize) // RFC 7644 section 3.4.2.4
	items, total, err := res.page(q.URL.Query().Get("filter"), start-1, count)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, listResponse{[]string{schemaList}, total, start, len(items), items}, nil
}

func (q *request) number(name string, otherwise int) (int, error) {
	s := q.URL.Query().Get(name)
	if s == "" {
		return otherwise, nil
	}
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil {
		return 0, bad(invalidValue, "%s: a whole number is expected", name)
	}
	return int(n), nil
}

// audit records a change under the name of the provider.
func (q *request) audit(action string, id uuid.UUID, detail map[string]any) {
	kind, _, _ := strings.Cut(strings.TrimPrefix(action, "scim."), ".")
	detail["idp"] = q.conn.IdPName
	ua := q.UserAgent()
	if len(ua) > 200 {
		ua = ua[:200]
	}
	err := q.h.Audit.RecordAudit(q.Context(), auth.AuditEvent{
		TenantID: q.conn.TenantID, Actor: "scim:" + q.conn.IdPName, Action: action, ResourceType: "scim_" + kind, ResourceID: id.String(),
		Detail: detail, IP: ratelimit.ClientIP(q.Request), UserAgent: ua, RequestID: telemetry.RequestID(q.Context()),
	})
	if err != nil { // as for every other call: the change stands
		q.h.Logger.Error("audit write failed", "action", action, "err", err)
	}
}

func readBody(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	var v any
	err := dec.Decode(&v)
	if err == nil {
		if _, more := dec.Token(); more != io.EOF {
			err = errors.New("more than one value")
			if more != nil {
				err = more
			}
		}
	}
	if big := (*http.MaxBytesError)(nil); errors.As(err, &big) {
		return nil, &failure{http.StatusRequestEntityTooLarge, "", "the request is larger than 4 MiB"}
	}
	if err != nil {
		return nil, bad(invalidSyntax, "the body is not one JSON object")
	}
	return object("the body", v)
}

func write(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Cache-Control", "no-store")
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/scim+json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeFailure(w http.ResponseWriter, f *failure) {
	write(w, f.status, struct {
		Schemas []string `json:"schemas"`
		Status  string   `json:"status"`
		Type    string   `json:"scimType,omitempty"`
		Detail  string   `json:"detail,omitempty"`
	}{[]string{schemaError}, strconv.Itoa(f.status), f.kind, f.detail})
}
