package query

import (
	"context"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// PeopleReader lists the people of a tenant (D235).
type PeopleReader interface {
	ListPeople(ctx context.Context, tenantID uuid.UUID, search string, after domain.PersonPosition, limit int) ([]domain.Person, *domain.PersonPosition, int, error)
}

// handleListPeople handles GET /api/v1/people: for those who give roles or look after the identity providers.
func (a *API) handleListPeople(w http.ResponseWriter, r *http.Request) {
	tenantID, _, _, ok := a.requireAny(w, r, domain.PermManageAccess, domain.PermManageIntegrations)
	if !ok {
		return
	}
	rd, ok := a.store.(PeopleReader)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "The list of people needs PostgreSQL")
		return
	}
	q := r.URL.Query()
	search := strings.TrimSpace(q.Get("q"))
	if len(search) > 200 || strings.ContainsRune(search, 0) {
		problem(w, http.StatusBadRequest, "validation", "q is at most 200 characters of text")
		return
	}
	var after domain.PersonPosition
	if c := q.Get("cursor"); c != "" {
		if after, ok = decodePersonCursor(c); !ok {
			problem(w, http.StatusBadRequest, "validation", "The cursor is not valid")
			return
		}
	}
	limit := 50
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 200 {
			problem(w, http.StatusBadRequest, "validation", "limit is a number from 1 to 200")
			return
		}
		limit = n
	}
	people, next, total, err := rd.ListPeople(r.Context(), tenantID, search, after, limit)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not list the people")
		return
	}
	cursor := ""
	if next != nil {
		cursor = base64.RawURLEncoding.EncodeToString([]byte(next.ID.String() + next.Key))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": people, "total": total, "next_cursor": cursor})
}

func decodePersonCursor(s string) (domain.PersonPosition, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(raw) < 36 || strings.ContainsRune(string(raw), 0) {
		return domain.PersonPosition{}, false
	}
	id, err := uuid.Parse(string(raw[:36]))
	return domain.PersonPosition{ID: id, Key: strings.ToValidUTF8(string(raw[36:]), "")}, err == nil && id != uuid.Nil
}
