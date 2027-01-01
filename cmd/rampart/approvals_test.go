package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"rampart/internal/domain"
)

func TestWriteDomainApprovals(t *testing.T) {
	tenant := domain.NewID()
	idp := domain.IdentityProvider{TenantID: &tenant, Name: "okta", Type: domain.IdPOIDC}
	idp.Spec.OIDC = &domain.IdPOIDCConfig{Issuer: "https://idp.example", ClientID: "app"}
	idp.Spec.Login.EmailDomains = []string{"new.example", "Old.example", "ok.example"}
	idp.Status.Domains = []domain.DomainClaimStatus{{Domain: "old.example", Approved: true}}
	if err := idp.ApproveDomain("ok.example", time.Now()); err != nil {
		t.Fatal(err)
	}
	platform := idp
	platform.TenantID, platform.Name = nil, "platform"
	var out bytes.Buffer
	if err := writeDomainApprovals(&out, []domain.IdentityProvider{idp, platform}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("%s", out.String())
	}
	for i, want := range []string{"waits for approval", "approve again", "  approved  "} {
		if !strings.Contains(lines[i+1], want) || !strings.Contains(lines[i+1], "https://idp.example (client app)") {
			t.Errorf("%q does not say %q", lines[i+1], want)
		}
	}
}
