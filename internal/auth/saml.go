package auth

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SAMLAssertionResult holds the verified identity extracted from a SAML 2.0 Response (Phase 4).
type SAMLAssertionResult struct {
	NameID string
	Email  string
	Name   string
	Groups []string
	Issuer string
}

// BuildSAMLSPMetadata generates a SAML 2.0 Service Provider EntityDescriptor XML document.
func BuildSAMLSPMetadata(entityID, acsURL string) ([]byte, error) {
	entityID = strings.TrimSpace(entityID)
	acsURL = strings.TrimSpace(acsURL)
	if entityID == "" || acsURL == "" {
		return nil, errors.New("saml: entityID and acsURL are required")
	}
	type acs struct {
		XMLName  xml.Name `xml:"md:AssertionConsumerService"`
		Binding  string   `xml:"Binding,attr"`
		Location string   `xml:"Location,attr"`
		Index    int      `xml:"index,attr"`
	}
	type spSSO struct {
		XMLName                    xml.Name `xml:"md:SPSSODescriptor"`
		AuthnRequestsSigned        bool     `xml:"AuthnRequestsSigned,attr"`
		WantAssertionsSigned       bool     `xml:"WantAssertionsSigned,attr"`
		ProtocolSupportEnumeration string   `xml:"protocolSupportEnumeration,attr"`
		ACS                        acs
	}
	type entityDescriptor struct {
		XMLName  xml.Name `xml:"md:EntityDescriptor"`
		XmlnsMD  string   `xml:"xmlns:md,attr"`
		EntityID string   `xml:"entityID,attr"`
		SP       spSSO
	}
	doc := entityDescriptor{
		XmlnsMD:  "urn:oasis:names:tc:SAML:2.0:metadata",
		EntityID: entityID,
		SP: spSSO{
			AuthnRequestsSigned:        false,
			WantAssertionsSigned:       true,
			ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
			ACS: acs{
				Binding:  "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
				Location: acsURL,
				Index:    0,
			},
		},
	}
	out, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), out...), nil
}

// BuildSAMLAuthnRequestURL builds an HTTP-Redirect binding SAML 2.0 AuthnRequest URL (DEFLATE + Base64).
func BuildSAMLAuthnRequestURL(ssoURL, entityID, acsURL, relayState string, now time.Time) (string, error) {
	u, err := url.Parse(strings.TrimSpace(ssoURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("saml: invalid ssoURL %q", ssoURL)
	}
	if strings.TrimSpace(entityID) == "" || strings.TrimSpace(acsURL) == "" {
		return "", errors.New("saml: entityID and acsURL are required")
	}
	reqID := fmt.Sprintf("id-%d", now.UTC().UnixNano())
	authnXML := fmt.Sprintf(
		`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="%s" Version="2.0" IssueInstant="%s" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="%s"><saml:Issuer>%s</saml:Issuer></samlp:AuthnRequest>`,
		reqID, now.UTC().Format(time.RFC3339), acsURL, entityID,
	)
	var compressed bytes.Buffer
	fw, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		return "", err
	}
	if _, err := fw.Write([]byte(authnXML)); err != nil {
		return "", err
	}
	if err := fw.Close(); err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(compressed.Bytes()))
	if relayState != "" {
		q.Set("RelayState", relayState)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// ParseSAMLResponse decodes and validates a Base64-encoded SAML 2.0 Response XML payload.
func ParseSAMLResponse(encodedResponse, expectedAudience string, now time.Time) (*SAMLAssertionResult, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encodedResponse))
	if err != nil {
		return nil, fmt.Errorf("saml: invalid base64 response: %w", err)
	}
	type statusCode struct {
		Value string `xml:"Value,attr"`
	}
	type status struct {
		Code statusCode `xml:"StatusCode"`
	}
	type audienceRestriction struct {
		Audiences []string `xml:"Audience"`
	}
	type conditions struct {
		NotBefore    string                `xml:"NotBefore,attr"`
		NotOnOrAfter string                `xml:"NotOnOrAfter,attr"`
		Restrictions []audienceRestriction `xml:"AudienceRestriction"`
	}
	type attr struct {
		Name   string   `xml:"Name,attr"`
		Values []string `xml:"AttributeValue"`
	}
	type attrStmt struct {
		Attributes []attr `xml:"Attribute"`
	}
	type subject struct {
		NameID string `xml:"NameID"`
	}
	type assertion struct {
		Issuer     string     `xml:"Issuer"`
		Subject    subject    `xml:"Subject"`
		Conditions conditions `xml:"Conditions"`
		AttrStmts  []attrStmt `xml:"AttributeStatement"`
	}
	type response struct {
		Status     status      `xml:"Status"`
		Assertions []assertion `xml:"Assertion"`
	}

	var resp response
	if err := xml.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("saml: malformed XML response: %w", err)
	}
	if resp.Status.Code.Value != "urn:oasis:names:tc:SAML:2.0:status:Success" {
		return nil, fmt.Errorf("saml: response status is not Success (%q)", resp.Status.Code.Value)
	}
	if len(resp.Assertions) == 0 {
		return nil, errors.New("saml: response contains no Assertion")
	}
	a := resp.Assertions[0]
	const skew = 2 * time.Minute
	if a.Conditions.NotBefore != "" {
		nb, err := time.Parse(time.RFC3339, a.Conditions.NotBefore)
		if err != nil {
			return nil, fmt.Errorf("saml: invalid NotBefore %q", a.Conditions.NotBefore)
		}
		if now.Add(skew).Before(nb) {
			return nil, errors.New("saml: assertion is not yet valid (NotBefore)")
		}
	}
	if a.Conditions.NotOnOrAfter != "" {
		noa, err := time.Parse(time.RFC3339, a.Conditions.NotOnOrAfter)
		if err != nil {
			return nil, fmt.Errorf("saml: invalid NotOnOrAfter %q", a.Conditions.NotOnOrAfter)
		}
		if !now.Add(-skew).Before(noa) {
			return nil, errors.New("saml: assertion has expired (NotOnOrAfter)")
		}
	}
	if expectedAudience != "" {
		matched := false
		for _, r := range a.Conditions.Restrictions {
			for _, aud := range r.Audiences {
				if strings.TrimSpace(aud) == expectedAudience {
					matched = true
					break
				}
			}
		}
		if !matched {
			return nil, fmt.Errorf("saml: audience mismatch (expected %q)", expectedAudience)
		}
	}

	res := &SAMLAssertionResult{
		NameID: strings.TrimSpace(a.Subject.NameID),
		Issuer: strings.TrimSpace(a.Issuer),
	}
	for _, stmt := range a.AttrStmts {
		for _, at := range stmt.Attributes {
			lower := strings.ToLower(strings.TrimSpace(at.Name))
			switch {
			case lower == "email" || lower == "mail" || strings.HasSuffix(lower, "/emailaddress"):
				if len(at.Values) > 0 && res.Email == "" {
					res.Email = strings.TrimSpace(at.Values[0])
				}
			case lower == "name" || lower == "displayname" || strings.HasSuffix(lower, "/name"):
				if len(at.Values) > 0 && res.Name == "" {
					res.Name = strings.TrimSpace(at.Values[0])
				}
			case lower == "groups" || lower == "group" || lower == "memberof" || strings.HasSuffix(lower, "/groups"):
				for _, v := range at.Values {
					if tv := strings.TrimSpace(v); tv != "" {
						res.Groups = append(res.Groups, tv)
					}
				}
			}
		}
	}
	if res.Email == "" && strings.Contains(res.NameID, "@") {
		res.Email = res.NameID
	}
	if res.Email == "" && res.NameID == "" {
		return nil, errors.New("saml: assertion missing both NameID and email attribute")
	}
	return res, nil
}

// samlMetadata serves GET /auth/saml/{idp}/metadata with the SP EntityDescriptor XML.
func (h *Handlers) samlMetadata(w http.ResponseWriter, r *http.Request) {
	idp := strings.TrimSpace(r.PathValue("idp"))
	if idp == "" {
		idp = "default"
	}
	scheme := "https"
	if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
		scheme = proto
	} else if r.TLS == nil {
		scheme = "http"
	}
	host := r.Host
	if host == "" {
		host = "localhost"
	}
	base := scheme + "://" + host
	entityID := base + "/auth/saml/" + url.PathEscape(idp) + "/metadata"
	acsURL := base + "/auth/saml/" + url.PathEscape(idp) + "/acs"
	doc, err := BuildSAMLSPMetadata(entityID, acsURL)
	if err != nil {
		problem(w, r, http.StatusInternalServerError, "saml-metadata-error", "SAML metadata error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc)
}
