package query

import (
	"context"

	"github.com/google/uuid"
	"rampart/internal/compliance"
)

// familyCategories is what the tenant itself says a scanner family evidences, for the families Rampart's own map
// does not know (D102): a parser package declares its category, and is recorded under "mapping:<name>" for a run
// that found nothing and under its family for the findings; any other family counts for the categories of the
// findings it produced. fromFindings is family -> categories from the findings.
func (a *API) familyCategories(ctx context.Context, tenantID uuid.UUID, fromFindings map[string][]string) map[string][]string {
	return compliance.DeclaredCategories(ctx, a.store, tenantID, fromFindings)
}
