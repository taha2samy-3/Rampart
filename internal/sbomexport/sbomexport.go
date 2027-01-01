// Package sbomexport writes the SBOMs Rampart holds as standard documents (doc 11 `GET /applications/{id}/sbom`,
// docs/16 D95): CycloneDX 1.6 JSON and SPDX 2.3 JSON, for one asset or merged for an application.
package sbomexport

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/license"
)

// Part is the latest SBOM of one asset.
type Part struct {
	AssetName  string
	SBOM       *domain.SBOM
	Components []domain.SBOMComponent
}

// Subject names what the document describes: an asset, or an application with several assets.
type Subject struct {
	Name    string
	Version string
}

type merged struct {
	key   string
	comp  domain.SBOMComponent
	from  []string // the assets it was found in
	edges map[string]bool
}

// componentKey identifies a component across assets: its purl, else name and version.
func componentKey(c domain.SBOMComponent) string {
	if c.Purl != "" {
		return c.Purl
	}
	return "name:" + c.Name + "@" + c.Version
}

// merge unions the parts. A component found in several assets appears once, with every asset it came from as a
// property; dependency edges are kept between the merged components.
func merge(parts []Part) []*merged {
	byKey := map[string]*merged{}
	var order []string
	for _, p := range parts {
		explicitRef := map[string]string{}
		purlRef := map[string]string{}
		purlAmbig := map[string]bool{}
		for _, c := range p.Components {
			k := componentKey(c)
			if c.Ref != "" {
				explicitRef[c.Ref] = k
			}
			if c.Purl != "" {
				if prev, exists := purlRef[c.Purl]; exists && prev != k {
					purlAmbig[c.Purl] = true
				} else {
					purlRef[c.Purl] = k
				}
			}
			m, ok := byKey[k]
			if !ok {
				m = &merged{key: k, comp: c, edges: map[string]bool{}}
				byKey[k] = m
				order = append(order, k)
			}
			if !contains(m.from, p.AssetName) {
				m.from = append(m.from, p.AssetName)
			}
		}
		resolveRef := func(ref string) string {
			if ref == "" {
				return ""
			}
			if k, ok := explicitRef[ref]; ok {
				return k
			}
			if !purlAmbig[ref] {
				return purlRef[ref]
			}
			return ""
		}
		if p.SBOM == nil {
			continue
		}
		for _, e := range p.SBOM.Dependencies {
			from, to := resolveRef(e.FromRef), resolveRef(e.ToRef)
			if from != "" && to != "" && from != to {
				byKey[from].edges[to] = true
			}
		}
	}
	sort.Strings(order)
	out := make([]*merged, 0, len(order))
	for _, k := range order {
		out = append(out, byKey[k])
	}
	return out
}

// cdxLicenses emits a schema-valid CycloneDX 1.6 licenses choice array without mixing expression
// and license objects or inventing AND/OR semantics across multiple entries.
func cdxLicenses(raw []string) []map[string]any {
	type licEntry struct {
		id   string
		expr string
		name string
	}
	entries := make([]licEntry, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if canon, ok := license.IsKnownID(s); ok {
			entries = append(entries, licEntry{id: canon})
			continue
		}
		if res := license.Normalize([]string{s}); res.Expression != "" && len(res.NotRecognised) == 0 {
			entries = append(entries, licEntry{expr: res.Expression})
			continue
		}
		entries = append(entries, licEntry{name: s})
	}
	if len(entries) == 0 {
		return nil
	}
	if len(entries) == 1 && entries[0].expr != "" {
		return []map[string]any{{"expression": entries[0].expr}}
	}
	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		switch {
		case e.id != "":
			out = append(out, map[string]any{"license": map[string]any{"id": e.id}})
		case e.expr != "":
			out = append(out, map[string]any{"license": map[string]any{"name": e.expr}})
		default:
			out = append(out, map[string]any{"license": map[string]any{"name": e.name}})
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// bomRef is a stable, document-local reference for a merged component.
func bomRef(key string) string {
	h := sha256.Sum256([]byte(key))
	return "c-" + hex.EncodeToString(h[:8])
}

var hashAlgCDX = map[string]string{"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "md5": "MD5",
	"SHA-1": "SHA-1", "SHA-256": "SHA-256", "SHA-384": "SHA-384", "SHA-512": "SHA-512", "MD5": "MD5"}

// CycloneDX returns a CycloneDX 1.6 JSON document.
func CycloneDX(subject Subject, parts []Part, now time.Time) map[string]any {
	comps := merge(parts)
	components := make([]map[string]any, 0, len(comps))
	deps := make([]map[string]any, 0, len(comps))
	for _, m := range comps {
		c := m.comp
		typ := c.Type
		if typ == "" {
			typ = "library" // the type is required; a component whose SBOM stated none was always written as a library
		}
		e := map[string]any{"type": typ, "bom-ref": bomRef(m.key), "name": c.Name}
		if c.Version != "" {
			e["version"] = c.Version
		}
		cdxIdentity(e, c)
		if c.Purl != "" {
			e["purl"] = c.Purl
		}
		if c.Scope != "" {
			e["scope"] = c.Scope
		}
		if ls := cdxLicenses(c.Licenses); len(ls) > 0 {
			e["licenses"] = ls
		}
		var hashes []map[string]any
		for alg, v := range c.Hashes {
			if a, ok := hashAlgCDX[alg]; ok {
				hashes = append(hashes, map[string]any{"alg": a, "content": v})
			}
		}
		if len(hashes) > 0 {
			sort.Slice(hashes, func(i, j int) bool { return hashes[i]["alg"].(string) < hashes[j]["alg"].(string) })
			e["hashes"] = hashes
		}
		props := []map[string]any{}
		for _, a := range m.from {
			props = append(props, map[string]any{"name": "rampart:asset", "value": a})
		}
		e["properties"] = props
		components = append(components, e)
		on := make([]string, 0, len(m.edges))
		for k := range m.edges {
			on = append(on, bomRef(k))
		}
		sort.Strings(on)
		deps = append(deps, map[string]any{"ref": bomRef(m.key), "dependsOn": on})
	}
	meta := map[string]any{"timestamp": now.UTC().Format(time.RFC3339),
		"tools":     map[string]any{"components": []map[string]any{{"type": "application", "name": "rampart"}}},
		"component": map[string]any{"type": "application", "bom-ref": "subject", "name": subject.Name}}
	if subject.Version != "" {
		meta["component"].(map[string]any)["version"] = subject.Version
	}
	return map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"serialNumber": "urn:uuid:" + uuid.NewString(),
		"metadata":     meta, "components": components, "dependencies": deps,
	}
}

var spdxIDUnsafe = regexp.MustCompile(`[^A-Za-z0-9.-]`)

// SPDX returns an SPDX 2.3 JSON document. Licenses are written as declared; what Rampart did not record is
// NOASSERTION, never a guess.
func SPDX(subject Subject, parts []Part, now time.Time, namespaceBase string) map[string]any {
	comps := merge(parts)
	pkgs := []map[string]any{{"SPDXID": "SPDXRef-Subject", "name": subject.Name, "downloadLocation": "NOASSERTION",
		"filesAnalyzed": false, "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION"}}
	rels := []map[string]any{{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Subject"}}
	id := func(key string) string { return "SPDXRef-" + spdxIDUnsafe.ReplaceAllString(bomRef(key), "-") }
	hasParent := map[string]bool{}
	for _, m := range comps {
		for k := range m.edges {
			hasParent[k] = true
		}
	}
	for _, m := range comps {
		c := m.comp
		lic := "NOASSERTION"
		if len(c.Licenses) == 1 {
			lic = c.Licenses[0]
		} else if len(c.Licenses) > 1 {
			lic = "(" + strings.Join(c.Licenses, " AND ") + ")"
		}
		p := map[string]any{"SPDXID": id(m.key), "name": c.Name, "downloadLocation": "NOASSERTION", "filesAnalyzed": false,
			"licenseConcluded": "NOASSERTION", "licenseDeclared": lic, "copyrightText": "NOASSERTION",
			"comment": "Found in: " + strings.Join(m.from, ", ")}
		if c.Version != "" {
			p["versionInfo"] = c.Version
		}
		var refs []map[string]any
		if c.Purl != "" {
			refs = append(refs, map[string]any{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c.Purl})
		}
		if c.CPE != "" {
			t := "cpe22Type"
			if strings.HasPrefix(strings.ToLower(c.CPE), "cpe:2.3:") {
				t = "cpe23Type"
			}
			refs = append(refs, map[string]any{"referenceCategory": "SECURITY", "referenceType": t, "referenceLocator": c.CPE})
		}
		if len(refs) > 0 {
			p["externalRefs"] = refs
		}
		spdxIdentity(p, c)
		pkgs = append(pkgs, p)
		for k := range m.edges {
			rels = append(rels, map[string]any{"spdxElementId": id(m.key), "relationshipType": "DEPENDS_ON", "relatedSpdxElement": id(k)})
		}
		if !hasParent[m.key] {
			rels = append(rels, map[string]any{"spdxElementId": "SPDXRef-Subject", "relationshipType": "CONTAINS", "relatedSpdxElement": id(m.key)})
		}
	}
	return map[string]any{
		"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
		"name":              subject.Name,
		"documentNamespace": fmt.Sprintf("%s/spdx/%s/%s", strings.TrimRight(namespaceBase, "/"), spdxIDUnsafe.ReplaceAllString(subject.Name, "-"), uuid.NewString()),
		"creationInfo":      map[string]any{"created": now.UTC().Format(time.RFC3339), "creators": []string{"Tool: rampart"}},
		"packages":          pkgs, "relationships": rels,
	}
}

// cdxIdentity writes what the SBOM stated about who made a component and where it lives (docs/54 W7, D160). Nothing is
// written for what it did not state.
func cdxIdentity(e map[string]any, c domain.SBOMComponent) {
	if c.CPE != "" {
		e["cpe"] = c.CPE
	}
	if c.Supplier != "" {
		e["supplier"] = map[string]any{"name": c.Supplier}
	}
	if len(c.Authors) > 0 {
		as := make([]map[string]any, 0, len(c.Authors))
		for _, a := range c.Authors {
			as = append(as, map[string]any{"name": a})
		}
		e["authors"] = as
	}
	if c.Publisher != "" {
		e["publisher"] = c.Publisher
	}
	if c.Copyright != "" {
		e["copyright"] = c.Copyright
	}
	if len(c.ExternalRefs) > 0 {
		rs := make([]map[string]any, 0, len(c.ExternalRefs))
		for _, r := range c.ExternalRefs {
			rs = append(rs, map[string]any{"type": cdxRefType(r.Type), "url": r.URL})
		}
		e["externalReferences"] = rs
	}
}

// cdxRefTypes are the CycloneDX 1.6 external reference types; a type from another format (SPDX) is written as other.
var cdxRefTypes = map[string]bool{
	"vcs": true, "issue-tracker": true, "website": true, "advisories": true, "bom": true, "mailing-list": true, "social": true,
	"chat": true, "documentation": true, "support": true, "source-distribution": true, "distribution": true,
	"distribution-intake": true, "license": true, "build-meta": true, "build-system": true, "release-notes": true,
	"security-contact": true, "model-card": true, "log": true, "configuration": true, "evidence": true, "formulation": true,
	"attestation": true, "threat-model": true, "adversary-model": true, "risk-assessment": true, "vulnerability-assertion": true,
	"exploitability-statement": true, "pentest-report": true, "static-analysis-report": true, "dynamic-analysis-report": true,
	"runtime-analysis-report": true, "component-analysis-report": true, "maturity-report": true, "certification-report": true,
	"codified-infrastructure": true, "quality-metrics": true, "poam": true, "electronic-signature": true, "digital-signature": true,
	"rfc-9116": true, "other": true,
}

func cdxRefType(t string) string {
	if cdxRefTypes[t] {
		return t
	}
	return "other"
}

// spdxPurposes maps a CycloneDX component type to the SPDX 2.3 primaryPackagePurpose with the same meaning.
var spdxPurposes = map[string]string{
	"application": "APPLICATION", "framework": "FRAMEWORK", "library": "LIBRARY", "container": "CONTAINER",
	"operating-system": "OPERATING-SYSTEM", "device": "DEVICE", "firmware": "FIRMWARE", "file": "FILE",
}

// spdxIdentity writes the SPDX fields that have a stated value. The supplier and the authors are not written: SPDX
// needs to know whether each is a person or an organisation, which the stored name does not say.
func spdxIdentity(p map[string]any, c domain.SBOMComponent) {
	if c.Copyright != "" {
		p["copyrightText"] = c.Copyright
	}
	if purpose, ok := spdxPurposes[c.Type]; ok {
		p["primaryPackagePurpose"] = purpose
	}
	for _, r := range c.ExternalRefs {
		if r.Type == "website" && strings.HasPrefix(r.URL, "http") {
			p["homepage"] = r.URL
			break
		}
	}
}
