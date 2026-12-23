package domain

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestParseAccessBindingSpec(t *testing.T) {
	ok := []string{
		`{"role":"custom:sec.auditor-2","subjects":[{"kind":"User","name":"a@b"}],"scope":{"tenant":true}}`,
		`{"role":"triager","subjects":[{"kind":"Group","idp":"okta","name":"Payments Devs"}],"scope":{"applications":["payments-api"]}}`,
		`{"role":"admin","subjects":[{"kind":"User","name":"boss@acme.example"}],"scope":{"tenant":true}}`,
		`{"role":"owner","subjects":[{"kind":"User","idp":"okta","subject":"00u1abcd"},{"kind":"ServiceAccount","subject":"ci-bot"}],"scope":{"hierarchy":["fintech","fintech.payments"],"applications":["a"]}}`,
	}
	for _, s := range ok {
		if _, err := ParseAccessBindingSpec([]byte(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	const who = `"subjects":[{"kind":"User","name":"a@b"}]`
	bad := map[string]string{
		`{"role":"custom:",` + who + `,"scope":{"tenant":true}}`:                                                           "the name of a CustomRole",
		`{"role":"custom:Auditor",` + who + `,"scope":{"tenant":true}}`:                                                    "the name of a CustomRole",
		`{"role":"custom:a b",` + who + `,"scope":{"tenant":true}}`:                                                        "the name of a CustomRole",
		`{"role":"platform-admin",` + who + `,"scope":{"tenant":true}}`:                                                    "unknown role",
		`{"role":"ingest",` + who + `,"scope":{"tenant":true}}`:                                                            "unknown role",
		`{"role":"Viewer",` + who + `,"scope":{"tenant":true}}`:                                                            "unknown role",
		`{` + who + `,"scope":{"tenant":true}}`:                                                                            "unknown role",
		`{"role":"viewer","subjects":[],"scope":{"tenant":true}}`:                                                          "for nobody",
		`{"role":"viewer",` + who + `}`:                                                                                    "names nothing",
		`{"role":"viewer",` + who + `,"scope":{"application":["typo"]}}`:                                                   "names nothing",
		`{"role":"admin",` + who + `,"scope":{"applications":["a"]}}`:                                                      "whole tenant",
		`{"role":"admin",` + who + `,"scope":{"tenant":true,"hierarchy":["a"]}}`:                                           "whole tenant",
		`{"role":"viewer",` + who + `,"scope":{"hierarchy":["a..b"]}}`:                                                     "hierarchy node",
		`{"role":"viewer",` + who + `,"scope":{"hierarchy":[""]}}`:                                                         "hierarchy node",
		`{"role":"viewer",` + who + `,"scope":{"applications":[" a"]}}`:                                                    "slug",
		`{"role":"viewer","subjects":[{"kind":"Team","name":"x"}],"scope":{"tenant":true}}`:                                "unknown kind",
		`{"role":"viewer","subjects":[{"kind":"User"}],"scope":{"tenant":true}}`:                                           "empty",
		`{"role":"viewer","subjects":[{"kind":"User","name":"a b"}],"scope":{"tenant":true}}`:                              "no spaces",
		`{"role":"viewer","subjects":[{"kind":"Group","name":" devs"}],"scope":{"tenant":true}}`:                           "space",
		`{"role":"viewer","subjects":[{"kind":"User","name":"a@b","subject":"1"}],"scope":{"tenant":true}}`:                "both name and subject",
		`{"role":"viewer","subjects":[{"kind":"ServiceAccount","idp":"okta","name":"x"}],"scope":{"tenant":true}}`:         "leave idp out",
		`{"role":"viewer","subjects":[{"kind":"User","name":"` + strings.Repeat("a", 255) + `"}],"scope":{"tenant":true}}`: "longer",
		`{"role":3}`: "not valid",
	}
	for s, want := range bad {
		if _, err := ParseAccessBindingSpec([]byte(s)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", s, err, want)
		}
	}
	many, _ := json.Marshal(map[string]any{"role": "viewer", "scope": map[string]any{"tenant": true}, "subjects": make([]BindingSubject, maxBindingSubjects+1)})
	if _, err := ParseAccessBindingSpec(many); err == nil || !strings.Contains(err.Error(), "bind a group") {
		t.Errorf("too many subjects: %v", err)
	}
}

func TestParseClusterAccessBindingSpec(t *testing.T) {
	const head = `{"role":"viewer","subjects":[{"kind":"Group","name":"sec"}],"scope":`
	for _, s := range []string{`{"allTenants":true}`, `{"tenants":["acme"]}`} {
		if _, err := ParseClusterAccessBindingSpec([]byte(head + s + "}")); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for s, want := range map[string]string{`{}`: "names nothing", `{"allTenants":true,"tenants":["acme"]}`: "set one", `{"tenants":[""]}`: "slug"} {
		if _, err := ParseClusterAccessBindingSpec([]byte(head + s + "}")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", s, err, want)
		}
	}
}

func TestBindingCaller_Is(t *testing.T) {
	ann := BindingCaller{Email: "Ann@acme.example", Subject: "Ann@acme.example", IdP: "okta", IdPSubject: "00u1", Groups: []string{"devs", "Payments Devs"}}
	bot := BindingCaller{Subject: "ci-bot", Token: true}
	devs := BindingCaller{Subject: "devs", Token: true} // a token that is named as the group is
	for _, c := range []struct {
		name string
		who  BindingCaller
		b    AccessBinding
		want bool
	}{
		{"a person by address, in any case", ann, AccessBinding{Subject: "ann@ACME.example", SubjectKind: "user"}, true},
		{"a person by the provider's subject", ann, AccessBinding{Subject: "00u1", SubjectKind: "user", IdP: "okta"}, true},
		{"the subject at another provider", ann, AccessBinding{Subject: "00u1", SubjectKind: "user", IdP: "entra"}, false},
		{"a row from before kinds were kept", ann, AccessBinding{Subject: "ann@acme.example"}, true},
		{"a member of the group", ann, AccessBinding{Subject: "Payments Devs", SubjectKind: "group"}, true},
		{"the group at the person's provider", ann, AccessBinding{Subject: "devs", SubjectKind: "group", IdP: "okta"}, true},
		{"the group at another provider", ann, AccessBinding{Subject: "devs", SubjectKind: "group", IdP: "entra"}, false},
		{"a group that differs in case", ann, AccessBinding{Subject: "Devs", SubjectKind: "group"}, false},
		{"a user binding named as the person's group", ann, AccessBinding{Subject: "devs", SubjectKind: "user"}, false},
		{"a group binding and a token of that name", devs, AccessBinding{Subject: "devs", SubjectKind: "group"}, false},
		{"a group binding and a person of that name", ann, AccessBinding{Subject: "ann@acme.example", SubjectKind: "group"}, false},
		{"a service account by its token", bot, AccessBinding{Subject: "ci-bot", SubjectKind: "serviceaccount"}, true},
		{"a service account binding and a person of that name", ann, AccessBinding{Subject: "ann@acme.example", SubjectKind: "serviceaccount"}, false},
		{"a token against a binding that needs a provider", bot, AccessBinding{Subject: "ci-bot", SubjectKind: "user", IdP: "okta"}, false},
		{"nobody", BindingCaller{}, AccessBinding{SubjectKind: "user"}, false},
		{"no group", BindingCaller{Groups: []string{""}}, AccessBinding{SubjectKind: "group"}, false},
		{"a kind this version does not know", ann, AccessBinding{Subject: "ann@acme.example", SubjectKind: "robot"}, false},
	} {
		if got := c.who.Is(&c.b); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestGrantsOf(t *testing.T) {
	shop := uuid.New()
	apps := func(slug string) (uuid.UUID, string, bool) { return shop, "Shop", slug == "shop" }
	stored := []StoredAccessBinding{
		{Origin: "tenant", Namespace: "acme", Name: "devs", InForce: true, Spec: []byte(`{"role":"triager","subjects":[{"kind":"Group","name":"devs"},{"kind":"User","name":"a@b"},{"kind":"User","name":"a@b"}],"scope":{"applications":["shop","later"],"hierarchy":["fin"]}}`)},
		{Origin: "cluster", Name: "sec", InForce: true, Spec: []byte(`{"role":"viewer","subjects":[{"kind":"Group","name":"sec"}],"scope":{"tenants":["acme"]}}`)},
		{Origin: "cluster", Name: "other", InForce: true, Spec: []byte(`{"role":"admin","subjects":[{"kind":"Group","name":"sec"}],"scope":{"tenants":["globex"]}}`)},
		{Origin: "tenant", Namespace: "acme", Name: "refused", Spec: []byte(`{"role":"admin","subjects":[{"kind":"User","name":"a@b"}],"scope":{"tenant":true}}`)},
		{Origin: "tenant", Namespace: "acme", Name: "broken", InForce: true, Spec: []byte(`{"role":"root"}`)},
	}
	got := GrantsOf(stored, "acme", apps)
	if len(got) != 7 { // two subjects at three places, and the cluster's one
		t.Fatalf("%d grants: %+v", len(got), got)
	}
	ids := map[uuid.UUID]bool{}
	pending := 0
	for _, g := range got {
		ids[g.ID] = true
		if g.ManagedBy != ManagedByResource || g.Resource == "" || g.Role == "admin" {
			t.Errorf("%+v", g)
		}
		if g.ApplicationName == "later" {
			pending++
			if g.ApplicationID != uuid.Nil {
				t.Errorf("an application that is not there has the id %s", g.ApplicationID)
			}
		}
		if g.ApplicationName == "Shop" && g.ApplicationID != shop {
			t.Errorf("shop: %+v", g)
		}
	}
	if len(ids) != 7 || pending != 2 {
		t.Errorf("%d ids and %d grants on the application that is not there, want 7 and 2", len(ids), pending)
	}
	// The id of a grant stays when the application appears and when the role changes.
	again := GrantsOf(stored, "acme", func(string) (uuid.UUID, string, bool) { return uuid.New(), "x", true })
	for _, g := range again {
		if !ids[g.ID] {
			t.Errorf("the id of a grant changed: %+v", g)
		}
	}
}

func FuzzParseAccessBindingSpec(f *testing.F) {
	f.Add([]byte(`{"role":"viewer","subjects":[{"kind":"User","name":"a@b"}],"scope":{"tenant":true}}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := ParseAccessBindingSpec(raw)
		if err != nil {
			return
		}
		grants := GrantsOf([]StoredAccessBinding{{Origin: "tenant", Name: "x", InForce: true, Spec: raw}}, "t", func(string) (uuid.UUID, string, bool) { return uuid.Nil, "", false })
		if len(grants) == 0 {
			t.Fatalf("a valid spec grants nothing: %+v", s)
		}
		for i := range grants {
			if (BindingCaller{}).Is(&grants[i]) {
				t.Fatalf("nobody holds %+v", grants[i])
			}
		}
	})
}
