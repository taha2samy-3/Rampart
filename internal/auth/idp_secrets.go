package auth

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// IdPSecretOpener opens what the operator sealed for an identity provider (D198): the server's key, the scope the
// secrets were sealed for (the tenant, or uuid.Nil for a cluster-wide provider) and the name they are bound to.
type IdPSecretOpener func(scope uuid.UUID, name string, sealed []byte) ([]byte, error)

// openingIdPStore opens a provider's sealed secrets when the sign-in code reads it, so the OIDC client gets its
// secret and SAML its key pair. A provider whose secrets cannot be opened is not returned with them missing: the
// read fails, and the sign-in says the provider cannot be used.
type openingIdPStore struct {
	inner IdPStore
	open  IdPSecretOpener
}

func (s openingIdPStore) GetIdentityProvider(ctx context.Context, tenantID *uuid.UUID, name string) (*domain.IdentityProvider, error) {
	idp, err := s.inner.GetIdentityProvider(ctx, tenantID, name)
	if err != nil || idp == nil {
		return idp, err
	}
	if err := openIdPSecrets(idp, s.open); err != nil {
		return nil, err
	}
	return idp, nil
}

// OpenIdPStore is a store of identity providers that gives each one with its secrets opened.
func OpenIdPStore(inner IdPStore, open IdPSecretOpener) IdPStore {
	return openingIdPStore{inner: inner, open: open}
}

// ListIdentityProviders lists providers for the sign-in page: no secret is opened for a list.
func (s openingIdPStore) ListIdentityProviders(ctx context.Context, tenantID *uuid.UUID) ([]domain.IdentityProvider, error) {
	return s.inner.ListIdentityProviders(ctx, tenantID)
}

// openIdPSecrets fills the provider's secrets from its sealed copy.
func openIdPSecrets(idp *domain.IdentityProvider, open IdPSecretOpener) error {
	if len(idp.SealedSecrets) == 0 {
		return nil
	}
	if open == nil {
		return fmt.Errorf("identity provider %s: its secrets are sealed and this server has no key to open them (auth.session.keyFile)", idp.Name)
	}
	plain, err := open(domain.IdPSecretsScope(idp.TenantID), domain.IdPSecretsName(idp.Name), idp.SealedSecrets)
	if err != nil {
		return fmt.Errorf("identity provider %s: its secrets cannot be opened: %w", idp.Name, err)
	}
	var sec domain.IdPSecrets
	if err := json.Unmarshal(plain, &sec); err != nil {
		return fmt.Errorf("identity provider %s: its secrets cannot be read: %w", idp.Name, err)
	}
	if idp.Spec.OIDC != nil && sec.ClientSecret != "" {
		idp.Spec.OIDC.ClientSecret = sec.ClientSecret
	}
	idp.Secrets = &sec
	return nil
}
