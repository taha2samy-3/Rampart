package auth

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBuildSAMLSPMetadata(t *testing.T) {
	doc, err := BuildSAMLSPMetadata("https://rampart.example/auth/saml/okta/metadata", "https://rampart.example/auth/saml/okta/acs")
	if err != nil {
		t.Fatalf("BuildSAMLSPMetadata: %v", err)
	}
	s := string(doc)
	if !strings.Contains(s, `entityID="https://rampart.example/auth/saml/okta/metadata"`) || !strings.Contains(s, `Location="https://rampart.example/auth/saml/okta/acs"`) {
		t.Fatalf("unexpected metadata XML: %s", s)
	}
}

func TestBuildSAMLAuthnRequestURL(t *testing.T) {
	u, err := BuildSAMLAuthnRequestURL("https://idp.example/sso", "https://rampart.example/sp", "https://rampart.example/acs", "/overview", time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("BuildSAMLAuthnRequestURL: %v", err)
	}
	if !strings.Contains(u, "SAMLRequest=") || !strings.Contains(u, "RelayState=%2Foverview") {
		t.Fatalf("unexpected redirect URL: %s", u)
	}
}

func TestParseSAMLResponse(t *testing.T) {
	now := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	xmlPayload := `
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion>
    <saml:Issuer>https://idp.example</saml:Issuer>
    <saml:Subject><saml:NameID>alice@acme.example</saml:NameID></saml:Subject>
    <saml:Conditions NotBefore="2026-12-14T00:55:00Z" NotOnOrAfter="2026-12-14T01:10:00Z">
      <saml:AudienceRestriction><saml:Audience>https://rampart.example/sp</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>alice@acme.example</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="displayName"><saml:AttributeValue>Alice</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="groups"><saml:AttributeValue>sec-admins</saml:AttributeValue><saml:AttributeValue>platform</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>`
	encoded := base64.StdEncoding.EncodeToString([]byte(xmlPayload))

	res, err := ParseSAMLResponse(encoded, "https://rampart.example/sp", now)
	if err != nil {
		t.Fatalf("ParseSAMLResponse: %v", err)
	}
	if res.Email != "alice@acme.example" || res.Name != "Alice" || len(res.Groups) != 2 {
		t.Fatalf("unexpected assertion result: %+v", res)
	}

	// Expired assertion must be rejected.
	if _, err := ParseSAMLResponse(encoded, "https://rampart.example/sp", now.Add(30*time.Minute)); err == nil {
		t.Fatal("expected expired SAML assertion to fail")
	}

	// Audience mismatch must be rejected.
	if _, err := ParseSAMLResponse(encoded, "https://other.example/sp", now); err == nil {
		t.Fatal("expected audience mismatch to fail")
	}
}

func TestSAMLMetadataHandler(t *testing.T) {
	h := &Handlers{publicURL: "https://rampart.example"}
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/auth/saml/okta/metadata", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "samlmetadata+xml") {
		t.Fatalf("content-type = %q", ct)
	}
}
