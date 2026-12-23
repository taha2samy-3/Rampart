package query

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/license"
	"rampart/internal/store"
)

// licenseGroupItem is one licence group as GET /api/v1/license-groups gives it (D158).
type licenseGroupItem struct {
	Key         string     `json:"key"`   // what component rows name it by: name, or namespace/name for a tenant's
	Scope       string     `json:"scope"` // cluster | tenant
	Namespace   string     `json:"namespace,omitempty"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Licenses    []string   `json:"licenses"`
	Basis       string     `json:"basis"`
	State       string     `json:"state"`            // ready | refused (a refused group places no component)
	Reason      string     `json:"reason,omitempty"` // why the latest spec is refused
	UpdatedAt   *time.Time `json:"updated_at,omitempty"`
}

// handleListLicenseGroups is GET /api/v1/license-groups: the ClusterLicenseGroups and the tenant's LicenseGroups, with
// the version of the SPDX licence list their ids are checked against. An empty list means none is installed: the
// core ships no default groups (they live in the rampart-policies chart, docs/54 Q3).
func (a *API) handleListLicenseGroups(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, auth.RoleViewer)
	if !ok {
		return
	}
	items := []licenseGroupItem{}
	if st, ok := a.store.(domain.LicenseGroupStore); ok {
		list, err := st.ListLicenseGroups(r.Context(), tenantID)
		if err != nil {
			problem(w, http.StatusInternalServerError, "internal", "Could not list the licence groups")
			return
		}
		for _, g := range list {
			it := licenseGroupItem{Key: g.Key(), Scope: g.Origin, Namespace: g.Namespace, Name: g.Name, Licenses: []string{}, State: "ready", Reason: g.Error}
			if !g.UpdatedAt.IsZero() {
				at := g.UpdatedAt
				it.UpdatedAt = &at
			}
			if spec, err := domain.ParseLicenseGroupSpec(g.Spec); err == nil {
				it.Description, it.Licenses, it.Basis = spec.Description, spec.Licenses, spec.Basis
			}
			if !g.InForce {
				it.State = "refused"
			}
			items = append(items, it)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items), "spdx_list_version": license.ListVersion()})
}

// spdxLicenseReader is a store that keeps the SPDX licence list (D204).
type spdxLicenseReader interface {
	ListSPDXLicenses(ctx context.Context) (store.SPDXLicenseList, error)
}

// handleListSPDXLicenses is GET /api/v1/licenses: the SPDX licence list as the spdxLicenses feed read it, with what the
// OSI and the FSF say of each. An empty list means the feed is off or has not run, not that nothing is approved.
func (a *API) handleListSPDXLicenses(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.requireRole(w, r, auth.RoleViewer); !ok {
		return
	}
	list := store.SPDXLicenseList{Items: []store.SPDXLicense{}}
	if st, ok := a.store.(spdxLicenseReader); ok {
		var err error
		if list, err = st.ListSPDXLicenses(r.Context()); err != nil {
			problem(w, http.StatusInternalServerError, "internal", "Could not read the SPDX licence list")
			return
		}
	}
	writeJSON(w, http.StatusOK, list)
}

// licenceGroupsFor reads the groups in force for a tenant; none when the store keeps no licence groups. A read error is
// returned, not taken as "no group": a component would then read as in no group when that is not known.
func (a *API) licenceGroupsFor(ctx context.Context, tenantID uuid.UUID) ([]license.Group, error) {
	st, ok := a.store.(domain.LicenseGroupStore)
	if !ok {
		return nil, nil
	}
	list, err := st.ListLicenseGroups(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return domain.LicenseGroupsInForce(list), nil
}

// withLicences fills the SPDX reading and the licence groups of each component from its raw strings (D158). It reads
// the raw strings, not the stored columns, so rows stored before migration 65 read the same as new ones.
func withLicences(components []store.InventoryComponent, groups []license.Group) {
	for i := range components {
		c := &components[i]
		raw := c.Licenses
		if raw == nil {
			raw = []string{}
			c.Licenses = raw
		}
		res := license.Normalize(raw)
		if res.Expression != "" {
			expr := res.Expression
			c.LicenseExpression = &expr
		}
		c.LicenseIDs = nonNilStrings(res.IDs)
		c.LicensesNotRecognised = nonNilStrings(res.NotRecognised)
		c.LicenseGroups = nonNilStrings(res.Groups(groups))
	}
}
