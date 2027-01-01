package scim

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

func body(t testing.TB, s string) map[string]any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	m, err := object("body", v)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// kindOf is the scimType of a refusal, "" when there is none.
func kindOf(t testing.TB, err error) string {
	t.Helper()
	if err == nil {
		return ""
	}
	var f *failure
	if !errors.As(err, &f) || f.status != 400 {
		t.Fatalf("not a refusal of what was asked: %v", err)
	}
	return f.kind
}

func TestFilter(t *testing.T) {
	type c = domain.SCIMCondition
	for in, want := range map[string][]c{
		``:                          nil,
		`userName eq "ann@acme.io"`: {{Attribute: "username", Value: "ann@acme.io"}},
		`USERNAME EQ "ann"`:         {{Attribute: "username", Value: "ann"}},
		`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "ann"`: {{Attribute: "username", Value: "ann"}},
		`externalId eq "00u\"1\\"`:                                     {{Attribute: "externalid", Value: `00u"1\`}},
		`id eq "x" and active eq true`:                                 {{Attribute: "id", Value: "x"}, {Attribute: "active", Bool: true}},
		`active eq "False"`:                                            {{Attribute: "active"}},
		`emails eq "a@b"`:                                              {{Attribute: "emails", Value: "a@b"}},
		`emails.value eq "a@b"`:                                        {{Attribute: "emails", Value: "a@b"}},
		`emails[type eq "work" and value eq "a@b"]`:                    {{Attribute: "emails", HasEmailType: true, EmailType: "work", Value: "a@b"}},
		`emails[value eq "a@b"] and userName eq "and eq \" ] or"`:      {{Attribute: "emails", Value: "a@b"}, {Attribute: "username", Value: `and eq " ] or`}},
		`  displayName   eq   "Ops team"  `:                            {{Attribute: "displayname", Value: "Ops team"}},
	} {
		got, err := parseFilter(in, schemaUser)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{
		`userName`, `userName eq`, `userName eq ann`, `userName eq "ann`, `userName ne "ann"`, `userName co "a"`, `userName pr`, `eq "x"`, `userName eq 'x'`,
		`userName eq "a" or userName eq "b"`, `not (userName eq "a")`, `(userName eq "a")`, `userName eq "a" and`, `userName eq "a" userName eq "b"`,
		`userName eq true`, `active eq "maybe"`, `active eq 1`, `title eq "x"`, `password eq "x"`, `members eq "x"`, `name.givenName eq "x"`,
		`emails[type eq "work"]`, `emails[value eq "a"`, `emails[value eq "a" and value eq "b"]`, `emails[display eq "a"]`, `emails[primary eq true]`,
		`emails[value eq "a" and primary eq true]`, `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department eq "x"`, `userName eq "\u0000"`, `emails[value eq "\u0000"]`,
		`   `, `userName eq "x";drop`, `ümlaut eq "x"`, strings.Repeat("a", maxFilter+1),
	} {
		if got, err := parseFilter(in, schemaUser); kindOf(t, err) != invalidFilter {
			t.Errorf("%q was read as %+v", in, got)
		}
	}
	if got, err := parseFilter(`members[value eq "x"]`, schemaGroup); err == nil {
		t.Errorf("read as %+v", got)
	}
	for in, want := range map[string]c{`members.value eq "x"`: {Attribute: "members", Value: "x"}, `displayName eq "ops"`: {Attribute: "displayname", Value: "ops"}} {
		if got, err := parseFilter(in, schemaGroup); err != nil || !reflect.DeepEqual(got, []c{want}) {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	for _, in := range []string{`userName eq "x"`, `active eq true`, `emails eq "x"`} {
		if _, err := parseFilter(in, schemaGroup); kindOf(t, err) != invalidFilter {
			t.Errorf("a group was looked up by %s", in)
		}
	}
}

func ann() domain.SCIMUser {
	return domain.SCIMUser{UserName: "ann@acme.io", ExternalID: "x1", DisplayName: "Ann", Name: domain.SCIMName{GivenName: "Ann", FamilyName: "Example"}, Active: true,
		Emails: []domain.SCIMEmail{{Value: "ann@acme.io", Type: "work", Primary: true}, {Value: "ann@home.io", Type: "home"}}}
}

func TestNewUser(t *testing.T) {
	u, err := newUser(body(t, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
		"externalId":"x1","USERNAME":" ann@acme.io ","password":"never kept","name":{"givenName":"Ann","familyName":"Example","middleName":"M"},"displayName":"Ann","title":"Boss",
		"emails":[{"value":"ann@acme.io","type":"work","primary":true,"display":"x"},{"value":"ann@home.io","type":"home"}],"active":true,"locale":"en",
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"R&D"},"meta":{"resourceType":"User"},"id":"theirs","groups":[]}`))
	if err != nil || !reflect.DeepEqual(u, ann()) {
		t.Errorf("%+v %v", u, err)
	}
	if u, err := newUser(body(t, `{"userName":"bob"}`)); err != nil || !u.Active {
		t.Errorf("without active: %+v %v", u, err)
	}
	if u, err := newUser(body(t, `{"userName":"bob","active":"False"}`)); err != nil || u.Active {
		t.Errorf("active as text: %+v %v", u, err)
	}
	for in, want := range map[string]string{
		`{}`: invalidValue, `{"userName":""}`: invalidValue, `{"userName":"  "}`: invalidValue, `{"userName":null}`: invalidValue, `{"userName":7}`: invalidValue,
		`{"userName":"a\u0000b"}`: invalidValue, `{"userName":"a\nb"}`: invalidValue, `{"userName":"` + strings.Repeat("x", maxText+1) + `"}`: invalidValue,
		`{"userName":"a","active":"yes"}`: invalidValue, `{"userName":"a","active":null}`: invalidValue, `{"userName":"a","name":"Ann"}`: invalidSyntax,
		`{"userName":"a","emails":[{"type":"work"}]}`: invalidValue, `{"userName":"a","emails":[{"value":""}]}`: invalidValue, `{"userName":"a","emails":[7]}`: invalidSyntax,
		`{"userName":"a","emails":[{"value":"a@b","primary":"x"}]}`:                  invalidValue,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"userName":"a"}`: invalidSyntax,
	} {
		if _, err := newUser(body(t, in)); kindOf(t, err) != want {
			t.Errorf("%s: %v, want %s", in, err, want)
		}
	}
	many := make([]string, maxEmails+1)
	for i := range many {
		many[i] = `"a` + strings.Repeat("b", i) + `@c"`
	}
	if _, err := newUser(body(t, `{"userName":"a","emails":[`+strings.Join(many, ",")+`]}`)); kindOf(t, err) != invalidValue {
		t.Errorf("too many addresses: %v", err)
	}
}

// What a PUT leaves out stays: above all, it never switches somebody on again.
func TestPutUser(t *testing.T) {
	u := ann()
	u.Active = false
	if err := putUser(&u, body(t, `{"userName":"ann2@acme.io","displayName":null,"emails":[]}`)); err != nil {
		t.Fatal(err)
	}
	want := ann()
	want.UserName, want.DisplayName, want.Emails, want.Active = "ann2@acme.io", "", nil, false
	if !reflect.DeepEqual(u, want) {
		t.Errorf("%+v", u)
	}
	if err := putUser(&u, body(t, `{"active":true}`)); kindOf(t, err) != invalidValue {
		t.Errorf("without userName: %v", err)
	}
}

func patched(t testing.TB, u domain.SCIMUser, ops string) (domain.SCIMUser, error) {
	t.Helper()
	list, err := operations(body(t, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":`+ops+`}`))
	if err != nil {
		return u, err
	}
	return u, patchUser(&u, list)
}

func TestPatchUser(t *testing.T) {
	work, home := ann().Emails[0], ann().Emails[1]
	for name, c := range map[string]struct {
		ops    string
		change func(*domain.SCIMUser)
	}{
		"Okta switches off":           {`[{"op":"replace","value":{"active":false}}]`, func(u *domain.SCIMUser) { u.Active = false }},
		"Entra switches off":          {`[{"op":"Replace","path":"active","value":"False"}]`, func(u *domain.SCIMUser) { u.Active = false }},
		"Entra, as the standard says": {`[{"op":"Replace","path":"active","value":false}]`, func(u *domain.SCIMUser) { u.Active = false }},
		"off and on: the last holds":  {`[{"op":"replace","path":"active","value":false},{"op":"replace","path":"active","value":true}]`, func(*domain.SCIMUser) {}},
		"a new name":                  {`[{"op":"replace","path":"userName","value":"eve@acme.io"}]`, func(u *domain.SCIMUser) { u.UserName = "eve@acme.io" }},
		"with the name of the schema": {`[{"op":"add","path":"urn:ietf:params:scim:schemas:core:2.0:User:displayName","value":"A"}]`, func(u *domain.SCIMUser) { u.DisplayName = "A" }},
		"a part of the name":          {`[{"op":"Add","path":"name.givenName","value":"Anna"}]`, func(u *domain.SCIMUser) { u.Name.GivenName = "Anna" }},
		"parts, others stay":          {`[{"op":"replace","path":"name","value":{"familyName":"New"}}]`, func(u *domain.SCIMUser) { u.Name.FamilyName = "New" }},
		"paths as keys":               {`[{"op":"Add","value":{"name.familyName":"New","displayName":"A","title":"T"}}]`, func(u *domain.SCIMUser) { u.Name.FamilyName, u.DisplayName = "New", "A" }},
		"no part of the name":         {`[{"op":"remove","path":"name.givenName"}]`, func(u *domain.SCIMUser) { u.Name.GivenName = "" }},
		"no name":                     {`[{"op":"remove","path":"name"}]`, func(u *domain.SCIMUser) { u.Name = domain.SCIMName{} }},
		"no external id":              {`[{"op":"remove","path":"externalId"}]`, func(u *domain.SCIMUser) { u.ExternalID = "" }},
		"an address by its type":      {`[{"op":"Replace","path":"emails[type eq \"work\"].value","value":"a@new.io"}]`, func(u *domain.SCIMUser) { u.Emails[0].Value = "a@new.io" }},
		"an address of a type there is not": {`[{"op":"Add","path":"emails[type eq \"other\"].value","value":"a@o.io"}]`, func(u *domain.SCIMUser) {
			u.Emails = append(u.Emails, domain.SCIMEmail{Value: "a@o.io", Type: "other"})
		}},
		"one more, now the primary": {`[{"op":"add","path":"emails","value":[{"value":"a@o.io","primary":true}]}]`, func(u *domain.SCIMUser) {
			u.Emails[0].Primary = false
			u.Emails = append(u.Emails, domain.SCIMEmail{Value: "a@o.io", Primary: true})
		}},
		"the same address again":        {`[{"op":"add","path":"emails","value":[{"value":"ANN@home.io","type":"Home"}]}]`, func(*domain.SCIMUser) {}},
		"another primary by its filter": {`[{"op":"replace","path":"emails[type eq \"home\"].primary","value":true}]`, func(u *domain.SCIMUser) { u.Emails[0].Primary, u.Emails[1].Primary = false, true }},
		"all addresses":                 {`[{"op":"replace","path":"emails","value":[{"value":"a@o.io"}]}]`, func(u *domain.SCIMUser) { u.Emails = []domain.SCIMEmail{{Value: "a@o.io"}} }},
		"one address out":               {`[{"op":"remove","path":"emails[type eq \"work\"]"}]`, func(u *domain.SCIMUser) { u.Emails = []domain.SCIMEmail{home} }},
		"one address out by its value":  {`[{"op":"remove","path":"emails[value eq \"ann@home.io\"].value"}]`, func(u *domain.SCIMUser) { u.Emails = []domain.SCIMEmail{work} }},
		"none like this to take out":    {`[{"op":"remove","path":"emails[type eq \"other\"]"}]`, func(*domain.SCIMUser) {}},
		"no addresses":                  {`[{"op":"remove","path":"emails"}]`, func(u *domain.SCIMUser) { u.Emails = nil }},
		"attributes that are not kept": {`[{"op":"add","path":"title","value":"T"},{"op":"Add","path":"phoneNumbers[type eq \"work\"].value","value":"1"},{"op":"add","path":"addresses","value":[]},
			{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"X"},{"op":"remove","path":"nickName"}]`, func(*domain.SCIMUser) {}},
		"an id without a path": {`[{"op":"replace","value":{"id":"x","schemas":[],"displayName":"A"}}]`, func(u *domain.SCIMUser) { u.DisplayName = "A" }},
	} {
		want := ann()
		c.change(&want)
		got, err := patched(t, ann(), c.ops)
		if err != nil || !got.Same(want) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for ops, want := range map[string]string{
		`[]`: invalidSyntax, `[7]`: invalidSyntax, `[{"op":"copy","path":"active","value":true}]`: invalidSyntax, `[{"path":"active","value":true}]`: invalidSyntax,
		`[{"op":"remove"}]`: noTarget, `[{"op":"replace","path":"active"}]`: invalidValue, `[{"op":"replace","path":7,"value":1}]`: invalidPath, `[{"op":"replace","value":true}]`: invalidValue,
		`[{"op":"replace","path":"active","value":"maybe"}]`: invalidValue, `[{"op":"remove","path":"active"}]`: mutability, `[{"op":"remove","path":"userName"}]`: mutability,
		`[{"op":"replace","path":"userName","value":""}]`: invalidValue, `[{"op":"replace","path":"id","value":"x"}]`: mutability, `[{"op":"replace","path":"active.x","value":true}]`: invalidPath,
		`[{"op":"replace","path":"userName[type eq \"x\"]","value":"x"}]`: invalidPath, `[{"op":"replace","path":"emails.value","value":"x"}]`: invalidPath,
		`[{"op":"replace","path":"emails[type eq \"other\"].value","value":"x@y"}]`: noTarget, `[{"op":"replace","path":"emails[type eq \"work\"","value":"x"}]`: invalidFilter,
		`[{"op":"replace","path":"emails[type co \"work\"].value","value":"x"}]`: invalidFilter, `[{"op":"replace","path":"emails[type eq \"work\"]value","value":"x"}]`: invalidPath,
		`[{"op":"replace","path":"emails[type eq \"work\"].","value":"x"}]`: invalidPath, `[{"op":"replace","path":"user name","value":"x"}]`: invalidPath, `[{"op":"replace","path":"[x]","value":"x"}]`: invalidPath,
		`[{"op":"add","path":"emails[type eq \"other\"].type","value":"x"}]`: invalidValue, `[{"op":"add","path":"emails[type eq \"a\\nb\"].value","value":"x@y"}]`: invalidValue,
	} {
		if got, err := patched(t, ann(), ops); kindOf(t, err) != want {
			t.Errorf("%s: %v, want %s (%+v)", ops, err, want, got)
		}
	}
}

func TestPatchGroup(t *testing.T) {
	a, b, c := uuid.New(), uuid.New(), uuid.New()
	one := func(ids ...uuid.UUID) string {
		var out []string
		for _, id := range ids {
			out = append(out, `{"value":"`+id.String()+`"}`)
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	name, ext := "Ops", "g1"
	for title, tc := range map[string]struct {
		ops  string
		want domain.SCIMGroupChange
	}{
		"add":                           {`[{"op":"Add","path":"members","value":` + one(a, b, a) + `}]`, domain.SCIMGroupChange{Add: []uuid.UUID{a, b}}},
		"add without a path":            {`[{"op":"add","value":{"members":` + one(a) + `}}]`, domain.SCIMGroupChange{Add: []uuid.UUID{a}}},
		"remove by filter":              {`[{"op":"remove","path":"members[value eq \"` + a.String() + `\"]"}]`, domain.SCIMGroupChange{Remove: []uuid.UUID{a}}},
		"Entra removes with a value":    {`[{"op":"Remove","path":"members","value":` + one(a, b) + `}]`, domain.SCIMGroupChange{Remove: []uuid.UUID{a, b}}},
		"remove everybody":              {`[{"op":"remove","path":"members"}]`, domain.SCIMGroupChange{Replace: true}},
		"all, then one more":            {`[{"op":"replace","path":"members","value":` + one(a) + `},{"op":"add","path":"members","value":` + one(b) + `}]`, domain.SCIMGroupChange{Replace: true, Members: []uuid.UUID{a}, Add: []uuid.UUID{b}}},
		"in and out: the last holds":    {`[{"op":"add","path":"members","value":` + one(a, b) + `},{"op":"remove","path":"members","value":` + one(a) + `}]`, domain.SCIMGroupChange{Add: []uuid.UUID{b}, Remove: []uuid.UUID{a}}},
		"out and in: the last holds":    {`[{"op":"remove","path":"members","value":` + one(a, c) + `},{"op":"add","path":"members","value":` + one(a) + `}]`, domain.SCIMGroupChange{Add: []uuid.UUID{a}, Remove: []uuid.UUID{c}}},
		"what came before all is gone":  {`[{"op":"add","path":"members","value":` + one(a) + `},{"op":"replace","path":"members","value":[]}]`, domain.SCIMGroupChange{Replace: true, Members: []uuid.UUID{}}},
		"Okta gives a new name":         {`[{"op":"replace","value":{"id":"` + a.String() + `","displayName":"Ops"}}]`, domain.SCIMGroupChange{DisplayName: &name}},
		"Entra gives a new name and id": {`[{"op":"Replace","path":"displayName","value":"Ops"},{"op":"Replace","path":"externalId","value":"g1"}]`, domain.SCIMGroupChange{DisplayName: &name, ExternalID: &ext}},
		"what is not kept":              {`[{"op":"add","path":"description","value":"x"},{"op":"remove","path":"owners"}]`, domain.SCIMGroupChange{}},
	} {
		ops, err := operations(body(t, `{"Operations":`+tc.ops+`}`))
		if err != nil {
			t.Fatal(title, err)
		}
		got, err := patchGroup(ops)
		norm := func(c domain.SCIMGroupChange) string {
			for _, l := range []*[]uuid.UUID{&c.Members, &c.Add, &c.Remove} {
				if len(*l) == 0 {
					*l = nil
				}
			}
			b, _ := json.Marshal(c)
			return string(b)
		}
		if err != nil || norm(got) != norm(tc.want) {
			t.Errorf("%s: %s, want %s; %v", title, norm(got), norm(tc.want), err)
		}
	}
	for ops, want := range map[string]string{
		`[{"op":"add","path":"members","value":[{"value":"ann"}]}]`: invalidValue, `[{"op":"add","path":"members","value":[{"display":"ann"}]}]`: invalidValue, `[{"op":"add","path":"members","value":[7]}]`: invalidSyntax,
		`[{"op":"remove","path":"members[value eq \"ann\"]"}]`: invalidValue, `[{"op":"remove","path":"members[display eq \"ann\"]"}]`: invalidFilter, `[{"op":"remove","path":"members[value eq \"ann\""}]`: invalidPath,
		`[{"op":"remove","path":"members.value"}]`: invalidPath, `[{"op":"remove","path":"members[value eq \"` + a.String() + `\"].value"}]`: invalidPath,
		`[{"op":"remove","path":"displayName"}]`: mutability, `[{"op":"replace","path":"displayName","value":""}]`: invalidValue, `[{"op":"replace","path":"id","value":"x"}]`: mutability,
		`[{"op":"replace","path":"members[value eq \"` + a.String() + `\"]","value":[]}]`: invalidPath, `[{"op":"add","value":[]}]`: invalidValue,
	} {
		list, err := operations(body(t, `{"Operations":`+ops+`}`))
		if err == nil {
			_, err = patchGroup(list)
		}
		if kindOf(t, err) != want {
			t.Errorf("%s: %v, want %s", ops, err, want)
		}
	}
	if _, err := wholeGroup(body(t, `{"members":[]}`)); kindOf(t, err) != invalidValue {
		t.Errorf("a group without a name: %v", err)
	}
	if got, err := wholeGroup(body(t, `{"displayName":"Ops"}`)); err != nil || got.Replace {
		t.Errorf("a PUT that does not speak of members empties the group: %+v %v", got, err)
	}
}

func TestTooManyOperations(t *testing.T) {
	ops := strings.TrimSuffix(strings.Repeat(`{"op":"replace","path":"active","value":true},`, maxOperations+1), ",")
	if _, err := patched(t, ann(), "["+ops+"]"); kindOf(t, err) != invalidSyntax {
		t.Errorf("%v", err)
	}
	if _, err := operations(body(t, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"Operations":[{"op":"replace","path":"active","value":true}]}`)); kindOf(t, err) != invalidSyntax {
		t.Errorf("another message was taken for a PatchOp: %v", err)
	}
}

// Whatever is sent, the answer is a user that can be stored or a refusal with a scimType.
func FuzzPatchUser(f *testing.F) {
	for _, s := range []string{
		`[{"op":"replace","path":"emails[type eq \"work\"].value","value":"x"}]`, `[{"op":"add","value":{"emails":[{"value":"a"}],"name.givenName":"x"}}]`, `[{"op":"remove","path":"emails[primary eq true]"}]`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		var v any
		if json.Unmarshal([]byte(s), &v) != nil {
			return
		}
		ops, err := operations(map[string]any{"operations": v})
		u := ann()
		if err == nil {
			err = patchUser(&u, ops)
		}
		if err != nil {
			if kindOf(t, err) == "" {
				t.Fatalf("no scimType: %v", err)
			}
			return
		}
		if u.UserName == "" || len(u.Emails) > maxEmails || strings.ContainsRune(u.UserName+u.DisplayName+u.ExternalID, 0) {
			t.Fatalf("%+v", u)
		}
		primary := 0
		for _, e := range u.Emails {
			if e.Value == "" || strings.ContainsRune(e.Value+e.Type, 0) {
				t.Fatalf("%+v", e)
			}
			if e.Primary {
				primary++
			}
		}
		if primary > 1 {
			t.Fatalf("%d primary addresses", primary)
		}
	})
}

func FuzzFilter(f *testing.F) {
	f.Add(`emails[type eq "work" and value eq "a"] and userName eq "x"`)
	f.Fuzz(func(t *testing.T, s string) {
		for _, schema := range []string{schemaUser, schemaGroup} {
			conds, err := parseFilter(s, schema)
			if err != nil && kindOf(t, err) != invalidFilter {
				t.Fatal(err)
			}
			if err == nil && s != "" && len(conds) == 0 {
				t.Fatalf("%q asks for nothing, which is everybody", s)
			}
		}
	})
}
