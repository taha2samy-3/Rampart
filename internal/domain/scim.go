package domain

import (
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// SCIMConfig lets the identity provider create, change and switch off people and groups by itself (SCIM 2.0, RFC 7643 and 7644, D235).
type SCIMConfig struct {
	// TokenSecretRef is the key of a Kubernetes Secret with the token the provider sends. Without it nothing is accepted.
	TokenSecretRef *SecretKeyRef `json:"tokenSecretRef,omitempty"`
}

// MinSCIMTokenLength is the shortest token the operator takes: with it, somebody can let people in and lock them out.
const MinSCIMTokenLength = 32

// SCIMConnection is one provider's provisioning of one tenant. A provider sees, and changes, only what it sent there itself.
type SCIMConnection struct {
	TenantID uuid.UUID
	IdPID    uuid.UUID
	IdPName  string
	// IssuerKey is what a person who signs in with this provider is stored under (auth.User.IssuerKey); empty when it is known at the
	// sign-in only (SAML).
	IssuerKey string
	// KeepGroups turns the names the provider sends into those Rampart uses (provisioning.groupFilter, stripGroupPrefix).
	KeepGroups func([]string) []string
}

// Keep is KeepGroups, or every name when there is no rule.
func (c SCIMConnection) Keep(groups []string) []string {
	if c.KeepGroups == nil {
		return groups
	}
	return c.KeepGroups(groups)
}

// SCIMName is the name of a person in its parts.
type SCIMName struct {
	Formatted  string `json:"formatted,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
}

// SCIMEmail is one address of a person.
type SCIMEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// SCIMUser is a person as the provider describes them. They become a member of the tenant when they sign in.
type SCIMUser struct {
	ID          uuid.UUID
	ExternalID  string
	UserName    string
	DisplayName string
	Name        SCIMName
	Emails      []SCIMEmail
	Active      bool
	// UserID is the person who signed in, once they have.
	UserID    *uuid.UUID
	CreatedAt time.Time
	UpdatedAt time.Time
}

// Addresses are the e-mail addresses that mean this person, in lower case: those listed, and the user name when it is one.
func (u SCIMUser) Addresses() []string {
	out := []string{}
	add := func(v string) {
		v = strings.ToLower(strings.TrimSpace(v))
		if strings.Contains(v, "@") && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	add(u.UserName)
	for _, e := range u.Emails {
		add(e.Value)
	}
	return out
}

// Same says whether two states of a person say the same, so that a repeated request changes nothing.
func (u SCIMUser) Same(o SCIMUser) bool {
	return u.ExternalID == o.ExternalID && u.UserName == o.UserName && u.DisplayName == o.DisplayName && u.Name == o.Name && u.Active == o.Active && slices.Equal(u.Emails, o.Emails)
}

// SCIMMember is a person in a group.
type SCIMMember struct {
	ID      uuid.UUID
	Display string
}

// SCIMGroup is a group the provider sent.
type SCIMGroup struct {
	ID          uuid.UUID
	ExternalID  string
	DisplayName string
	// Members is nil when they were not asked for.
	Members   []SCIMMember
	CreatedAt time.Time
	UpdatedAt time.Time
}

// SCIMGroupChange is what a request changes in a group. Members is the whole list when Replace is set; Add and Remove are applied
// after it.
type SCIMGroupChange struct {
	DisplayName *string
	ExternalID  *string
	Replace     bool
	Members     []uuid.UUID
	Add         []uuid.UUID
	Remove      []uuid.UUID
}

// SCIMCondition is one comparison of a filter. All conditions of a filter have to hold.
type SCIMCondition struct {
	// Attribute is one of id, externalid, displayname; of users also username, active, emails; of groups also members.
	Attribute string
	// EmailType narrows emails to one type: emails[type eq "work"].
	// HasEmailType distinguishes an explicit empty type (`type eq ""`) from an omitted type filter.
	HasEmailType bool
	EmailType    string
	Value        string
	// Bool is the value of active.
	Bool bool
}

// SCIMSignIn is what provisioning says about somebody who is signing in.
type SCIMSignIn struct {
	// ID is the SCIM user; nil when the provider sent nobody like this.
	ID     *uuid.UUID
	Active bool
	// Groups are the groups to use: those the provider pushed for the person, and those of the sign-in that it did not push at all.
	Groups []string
}
