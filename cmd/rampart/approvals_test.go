package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode"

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

// What a tenant wrote stays in its cell: it adds no row, looks like no other column and does not reach the terminal as a command.
func TestWriteDomainApprovals_WhatATenantWroteStaysInItsCell(t *testing.T) {
	tenant := domain.NewID()
	evil := "x\t\n\r\x1b[2K\u202e\u009b1m\xff"
	idp := domain.IdentityProvider{TenantID: &tenant, Name: "okta" + evil, Type: domain.IdPOIDC}
	idp.Spec.OIDC = &domain.IdPOIDCConfig{Issuer: "https://idp.example/" + evil, ClientID: "app" + evil}
	idp.Spec.Login.EmailDomains = []string{"bad.example" + evil, "bad.example    approved    https://good.example"}
	saml := domain.IdentityProvider{TenantID: &tenant, Name: "saml", Type: domain.IdPSAML}
	saml.Spec.SAML = &domain.IdPSAMLConfig{MetadataURL: "https://saml.example/" + evil}
	saml.Spec.Login.EmailDomains = []string{"saml.example"}
	var out bytes.Buffer
	if err := writeDomainApprovals(&out, []domain.IdentityProvider{idp, saml}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("%d lines: %q", len(lines), out.String())
	}
	for _, line := range lines {
		if i := strings.IndexFunc(line, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }); i >= 0 {
			t.Errorf("%q holds what a terminal acts on", line)
		}
	}
	if !strings.Contains(lines[2], `"bad.example    approved    https://good.example"  waits for approval`) {
		t.Errorf("a domain that looks like three columns: %q", lines[2])
	}
	if !strings.Contains(lines[1], `"bad.example`+`x\t\n\r\x1b[2K\u202e\u009b1m\xff"`) {
		t.Errorf("it cannot be seen what was written: %q", lines[1])
	}
}
