package apply_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/config/apply"
)

// A decision table with a mistake is refused when it is applied, with the row and the reason, for a tenant and for the cluster (D239).
func TestApplySLAPolicy_Decisions(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	applier := apply.NewApplier(store)
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"acme"},"spec":{"namespaces":["team-a"]}}`)); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ decisions, says string }{
		"good":              {`{"when":"vuln.id != \"\"","table":[{"name":"act","when":"vuln.kev","days":1},{"name":"rest","when":"true","noDeadline":true}]}`, ""},
		"misspelt field":    {`{"table":[{"name":"act","when":"vuln.kevv","days":1}]}`, "act"},
		"not a condition":   {`{"table":[{"name":"act","when":"1 + 1","days":1}]}`, "true or false"},
		"broken applies-to": {`{"when":"vuln.","table":[{"name":"act","when":"true","days":1}]}`, "decisions.when"},
		"days and none":     {`{"table":[{"name":"act","when":"true","days":1,"noDeadline":true}]}`, "act"},
		"same name twice":   {`{"table":[{"name":"act","when":"vuln.kev"},{"name":"act","when":"true"}]}`, "act"},
		"an empty table":    {`{"table":[]}`, "table"},
	} {
		for _, head := range []string{`"kind":"SLAPolicy","metadata":{"name":"default","namespace":"team-a"}`, `"kind":"ClusterSLAPolicy","metadata":{"name":"default"}`} {
			_, err := applier.ApplyDocument(ctx, []byte(`{`+head+`,"spec":{"decisions":`+c.decisions+`}}`))
			if (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s, %.25s: %v", name, head, err)
			}
		}
	}
}
