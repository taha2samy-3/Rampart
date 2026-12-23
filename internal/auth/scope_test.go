package auth

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

type fakeBindings struct {
	list []domain.AccessBinding
	err  error
}

func (f fakeBindings) BindingsFor(context.Context, uuid.UUID, domain.BindingCaller) ([]domain.AccessBinding, error) {
	return f.list, f.err
}

func customBinding(name, extends string, perms domain.Permissions, place domain.AccessBinding) domain.AccessBinding {
	place.Role, place.Extends, place.Permissions = "custom:"+name, extends, domain.PermissionsOfRole(extends)|perms
	return place
}

// What a caller holds in a place is the sum of what holds there, and nothing of what holds elsewhere.
func TestLoadScope_AddsUpWhatHoldsInAPlace(t *testing.T) {
	shop, wallet, bank := uuid.New(), uuid.New(), uuid.New()
	paths := map[uuid.UUID]string{shop: "retail.shop", wallet: "fintech.payments", bank: "fintechx.bank"}
	user := &ContextUser{TenantID: uuid.New(), Role: RoleViewer, Subject: "ann"}
	sc := LoadScope(context.Background(), fakeBindings{list: []domain.AccessBinding{
		{Role: "triager", ApplicationID: shop}, // without its permissions, as an older reader gives it
		customBinding("closer", "viewer", domain.PermDecideClose, domain.AccessBinding{ApplicationID: shop}),
		customBinding("auditor", "viewer", domain.PermReadAudit, domain.AccessBinding{TenantScope: true}),
		{Role: "maintainer", HierarchyPath: "fintech"},
		{Role: "custom:gone", TenantScope: true, Problem: "there is no such role"},
		{Role: "platform-admin", TenantScope: true},
	}}, user, func(id uuid.UUID) string { return paths[id] })

	for name, c := range map[string]struct{ got, want bool }{
		"a built-in role on the application":     {sc.Allows(shop, domain.PermTriage), true},
		"a custom one on the same application":   {sc.Allows(shop, domain.PermDecideClose), true},
		"both at once":                           {sc.Allows(shop, domain.PermTriage|domain.PermDecideClose), true},
		"on another application":                 {sc.Allows(wallet, domain.PermTriage|domain.PermDecideClose), true}, // a maintainer of fintech
		"on an application beside the node":      {sc.Allows(bank, domain.PermTriage), false},
		"on the tenant":                          {sc.AllowsTenant(domain.PermTriage), false},
		"what a tenant-wide role adds, there":    {sc.AllowsTenant(domain.PermReadAudit), true},
		"and on every application":               {sc.Allows(bank, domain.PermReadAudit), true},
		"under the node":                         {sc.OnHierarchy("fintech.payments").Permissions.Has(domain.PermManageGroups), true},
		"beside the node":                        {sc.OnHierarchy("fintechx").Permissions.Has(domain.PermManageGroups), false},
		"above the node":                         {sc.OnHierarchy("retail").Permissions.Has(domain.PermManageGroups), false},
		"somewhere":                              {sc.Anywhere().Permissions.Has(domain.PermDecideAcceptance), true},
		"nowhere":                                {sc.Anywhere().Permissions.Has(domain.PermManageAccess), false},
		"what a role that is not there would be": {sc.Anywhere().Permissions.Has(domain.PermAdminister), false},
		"reading stays":                          {sc.AllowsTenant(domain.PermRead), true},
	} {
		if c.got != c.want {
			t.Errorf("%s: %v, want %v", name, c.got, c.want)
		}
	}
	if sc.On(shop).Role != RoleTriager || sc.Tenant.Role != RoleViewer {
		t.Errorf("the roles to show: %s on the application, %s on the tenant", sc.On(shop).Role, sc.Tenant.Role)
	}
}

func TestLoadScope_NeverWidensACITokenAndSurvivesAFailure(t *testing.T) {
	admin := []domain.AccessBinding{{Role: "admin", TenantScope: true}}
	ci := LoadScope(context.Background(), fakeBindings{list: admin}, &ContextUser{Role: RoleIngest, Subject: "ci"}, nil)
	if ci.AllowsTenant(domain.PermTriage) || ci.AllowsTenant(domain.PermRead) || !ci.AllowsTenant(domain.PermUpload) {
		t.Errorf("a CI token holds %s", ci.Tenant.Permissions)
	}
	owner := LoadScope(context.Background(), fakeBindings{list: admin, err: errors.New("no database")}, &ContextUser{Role: RoleTriager}, nil)
	if owner.Tenant.Permissions != RoleTriager.Permissions() {
		t.Errorf("when the bindings cannot be read, a triager holds %s", owner.Tenant.Permissions)
	}
	lowered := LoadScope(context.Background(), fakeBindings{list: []domain.AccessBinding{{Role: "viewer", TenantScope: true}}}, &ContextUser{Role: RoleOwner}, nil)
	if lowered.Tenant.Permissions != RoleOwner.Permissions() || lowered.Tenant.Role != RoleOwner {
		t.Error("a binding of a lower role takes something away")
	}
}
