package auth

import (
	"context"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// SCIMStore says what an identity provider sent about a person (D235).
type SCIMStore interface {
	SCIMSignInOf(ctx context.Context, c domain.SCIMConnection, issuerKey, subject, email string, groups []string) (domain.SCIMSignIn, error)
	// LinkSCIMUser remembers who a SCIM user turned out to be, once they have a session. in is false when the provider switched them off
	// in the meantime; then the session and the membership are gone again.
	LinkSCIMUser(ctx context.Context, c domain.SCIMConnection, id, userID uuid.UUID) (in bool, err error)
}

// SCIMConnection is the provisioning of one tenant by one provider.
func SCIMConnection(tenant uuid.UUID, idp *domain.IdentityProvider) domain.SCIMConnection {
	c := domain.SCIMConnection{TenantID: tenant, IdPID: idp.ID, IdPName: idp.Name, KeepGroups: idp.Spec.Provisioning.KeepGroups}
	if idp.Spec.OIDC != nil && idp.Spec.OIDC.Issuer != "" {
		u := User{Issuer: idp.Spec.OIDC.Issuer}
		if idp.TenantID != nil {
			u.Tenant = *idp.TenantID
		}
		c.IssuerKey = u.IssuerKey()
	}
	return c
}
