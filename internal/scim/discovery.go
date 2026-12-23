package scim

import (
	"net/http"
	"strings"
)

// What the server says of itself (RFC 7644 section 4, RFC 7643 sections 5 to 7).

type obj = map[string]any

func (q *request) discover(kind, id string) (int, any, error) {
	if q.Method != http.MethodGet {
		return 0, nil, &failure{http.StatusMethodNotAllowed, "", q.Method + " is not possible here"}
	}
	if q.URL.Query().Get("filter") != "" { // RFC 7644 section 4
		return 0, nil, &failure{http.StatusForbidden, "", "this list has no filter"}
	}
	var all []obj
	switch kind {
	case "ServiceProviderConfig":
		if id != "" {
			return 0, nil, &failure{http.StatusNotFound, "", "there is no such address"}
		}
		return http.StatusOK, serviceProviderConfig(q.base), nil
	case "ResourceTypes":
		all = resourceTypes(q.base)
	case "Schemas":
		all = schemas(q.base)
	}
	if id == "" {
		items := make([]any, len(all))
		for i, o := range all {
			items[i] = o
		}
		return http.StatusOK, listResponse{[]string{schemaList}, len(items), 1, len(items), items}, nil
	}
	for _, o := range all {
		if strings.EqualFold(o["id"].(string), id) {
			return http.StatusOK, o, nil
		}
	}
	return 0, nil, &failure{http.StatusNotFound, "", "there is no such resource"}
}

func serviceProviderConfig(base string) obj {
	no := obj{"supported": false}
	return obj{
		"schemas":        []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":          obj{"supported": true},
		"bulk":           obj{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         obj{"supported": true, "maxResults": maxPageSize},
		"changePassword": no, "sort": no, "etag": no,
		"authenticationSchemes": []obj{{
			"type": "oauthbearertoken", "name": "Bearer token", "primary": true,
			"description": "The token of the Kubernetes Secret that provisioning.scim.tokenSecretRef names, in the Authorization header",
			"specUri":     "https://www.rfc-editor.org/info/rfc6750",
		}},
		"meta": obj{"resourceType": "ServiceProviderConfig", "location": base + "/ServiceProviderConfig"},
	}
}

func resourceTypes(base string) []obj {
	one := func(name, schema string) obj {
		return obj{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id":      name, "name": name, "endpoint": "/" + name + "s", "schema": schema,
			"meta": obj{"resourceType": "ResourceType", "location": base + "/ResourceTypes/" + name},
		}
	}
	return []obj{one("User", schemaUser), one("Group", schemaGroup)}
}

// attr describes one attribute. More says what differs from an optional text that can be read and written.
func attr(name, description string, more obj) obj {
	a := obj{
		"name": name, "type": "string", "multiValued": false, "description": description, "required": false,
		"caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none",
	}
	for k, v := range more {
		a[k] = v
	}
	if a["type"] != "string" && a["type"] != "reference" {
		delete(a, "caseExact")
		delete(a, "uniqueness")
	}
	return a
}

func schemas(base string) []obj {
	one := func(id, name, description string, attributes ...obj) obj {
		return obj{
			"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"},
			"id":      id, "name": name, "description": description, "attributes": attributes,
			"meta": obj{"resourceType": "Schema", "location": base + "/Schemas/" + id},
		}
	}
	return []obj{
		one(schemaUser, "User", "A person who may sign in",
			attr("userName", "The name the provider knows the person by, often an e-mail address", obj{"required": true, "uniqueness": "server"}),
			attr("name", "The parts of the name", obj{"type": "complex", "subAttributes": []obj{
				attr("formatted", "The whole name", nil), attr("familyName", "The family name", nil), attr("givenName", "The given name", nil),
			}}),
			attr("displayName", "The name that is shown", nil),
			attr("emails", "E-mail addresses; a sign-in is matched with them", obj{"type": "complex", "multiValued": true, "subAttributes": []obj{
				attr("value", "The address", nil), attr("type", "For example work", nil), attr("primary", "Whether it is the main one", obj{"type": "boolean"}),
			}}),
			attr("active", "Whether the person may sign in. false ends their sessions and their membership at once", obj{"type": "boolean"}),
		),
		one(schemaGroup, "Group", "A group of people; access is given to it by its name",
			attr("displayName", "The name, as access bindings write it", obj{"required": true, "uniqueness": "server"}),
			attr("members", "The people in the group", obj{"type": "complex", "multiValued": true, "subAttributes": []obj{
				attr("value", "The id of a user", obj{"mutability": "immutable", "caseExact": true}),
				attr("$ref", "The address of the user", obj{"type": "reference", "referenceTypes": []string{"User"}, "mutability": "immutable", "caseExact": true}),
				attr("type", "Always User", obj{"mutability": "immutable", "canonicalValues": []string{"User"}}),
				attr("display", "The name of the user", obj{"mutability": "readOnly"}),
			}}),
		),
	}
}
