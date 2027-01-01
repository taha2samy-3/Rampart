package domain

import (
	"strings"
	"testing"
	"time"
)

func TestRecordError_HostMessage(t *testing.T) {
	seen := map[string]bool{}
	for _, code := range []string{RecordWrongShape, RecordMissingField, RecordUnsupported, RecordIncomplete, RecordScanFailed, ""} {
		m := RecordError{Code: code, Message: "AKIA-SECRET"}.HostMessage()
		if m == "" || seen[m] || strings.Contains(m, "SECRET") {
			t.Errorf("%q: %q", code, m)
		}
		seen[m] = true
	}
	if got := (RecordError{Code: "AKIA-SECRET"}).HostMessage(); got != (RecordError{}).HostMessage() {
		t.Errorf("an unknown code: %q", got)
	}
}

func TestIdentityProvider_NeedsReapproval(t *testing.T) {
	tenant := NewID()
	idp := IdentityProvider{TenantID: &tenant, Name: "okta", Type: IdPOIDC}
	idp.Spec.OIDC = &IdPOIDCConfig{Issuer: "https://a.example", ClientID: "c"}
	idp.Spec.Login.EmailDomains = []string{"old.example", "new.example"}
	idp.Status.Domains = []DomainClaimStatus{{Domain: "@Old.example", Approved: true}, {Domain: "new.example"}}
	if got := idp.NeedsReapproval(); len(got) != 1 || got[0] != "old.example" {
		t.Errorf("%v", got)
	}
	if idp.IsDomainApproved("a@old.example") {
		t.Error("an approval of an earlier version lets people in by settings that nobody confirmed")
	}
	if err := idp.ApproveDomain("old.example", time.Now()); err != nil || !idp.IsDomainApproved("a@old.example") || len(idp.NeedsReapproval()) != 0 {
		t.Errorf("approved again: %v %v", err, idp.NeedsReapproval())
	}
	idp.Spec.OIDC.Issuer = "https://b.example"
	if idp.IsDomainApproved("a@old.example") || len(idp.NeedsReapproval()) != 0 {
		t.Error("another issuer takes the approval away, and it is not one of an earlier version")
	}
}
