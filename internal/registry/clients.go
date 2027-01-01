package registry

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/osv-scalibr/semantic"
)

// Each client follows the registry's own API, read from Dependency-Track's analyzer for the same ecosystem
// (src/main/java/org/dependencytrack/tasks/repositories/*MetaAnalyzer.java, master, 2026-12-22); where it differs from
// Dependency-Track the comment says why.

// npmLatest: GET /-/package/<name>/dist-tags, the "latest" tag (NpmMetaAnalyzer). The tag is what npm installs by
// default, which is why it is used instead of the highest version number. dist-tags carries no dates.
func npmLatest(ctx context.Context, f *fetcher, p Package) (Latest, error) {
	body, _, err := f.get(ctx, f.base()+"/-/package/"+url.PathEscape(p.FullName())+"/dist-tags", "application/json")
	if err != nil {
		return Latest{}, err
	}
	var tags map[string]any
	if err := json.Unmarshal(body, &tags); err != nil {
		return Latest{}, err
	}
	v, _ := tags["latest"].(string)
	if strings.TrimSpace(v) == "" { // an unpublished package keeps no latest tag; Dependency-Track stores "" here
		return Latest{}, ErrNotFound
	}
	return Latest{Version: v}, nil
}

// pep503 is PyPI's normalised project name.
var pep503 = regexp.MustCompile(`[-_.]+`)

// pypiLatest: GET /pypi/<name>/json, info.version, and the upload time of that release's first file (PypiMetaAnalyzer).
func pypiLatest(ctx context.Context, f *fetcher, p Package) (Latest, error) {
	name := pep503.ReplaceAllString(strings.ToLower(p.Name), "-")
	body, _, err := f.get(ctx, f.base()+"/pypi/"+url.PathEscape(name)+"/json", "application/json")
	if err != nil {
		return Latest{}, err
	}
	var doc struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
		Releases map[string][]struct {
			UploadTime string `json:"upload_time_iso_8601"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Latest{}, err
	}
	if doc.Info.Version == "" {
		return Latest{}, ErrNotFound
	}
	out := Latest{Version: doc.Info.Version}
	for _, file := range doc.Releases[doc.Info.Version] {
		if t, err := time.Parse(time.RFC3339, file.UploadTime); err == nil && (out.Published == nil || t.Before(*out.Published)) {
			out.Published = &t
		}
	}
	return out, nil
}

// mavenLatest: GET /<group path>/<artifact>/maven-metadata.xml, <release>, else <latest> (MavenMetaAnalyzer).
// Dependency-Track tests the XPath result against null, which never happens (XPath gives ""), so an artifact with no
// <release> gets an empty latest version there; here the fallback works. Dependency-Track also stores <lastUpdated>,
// which is when the metadata file changed, not when the release was published; here the release's POM is asked for
// its Last-Modified instead, which Maven Central sets to the upload time, and nothing is stored when it is missing.
func mavenLatest(ctx context.Context, f *fetcher, p Package) (Latest, error) {
	if p.Namespace == "" {
		return Latest{}, ErrNotFound
	}
	dir := f.base() + "/" + strings.ReplaceAll(p.Namespace, ".", "/") + "/" + url.PathEscape(p.Name)
	body, _, err := f.get(ctx, dir+"/maven-metadata.xml", "application/xml")
	if err != nil {
		return Latest{}, err
	}
	var doc struct {
		Versioning struct {
			Release string `xml:"release"`
			Latest  string `xml:"latest"`
		} `xml:"versioning"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return Latest{}, err
	}
	v := strings.TrimSpace(doc.Versioning.Release)
	if v == "" {
		v = strings.TrimSpace(doc.Versioning.Latest)
	}
	if v == "" {
		return Latest{}, ErrNotFound
	}
	out := Latest{Version: v}
	if t, err := mavenPublished(ctx, f, p, v); err == nil {
		t = t.UTC()
		out.Published = &t
	}
	return out, nil
}

// goModuleEscape is the module proxy's case encoding: an upper-case letter is "!" and the lower-case letter
// (go.dev/ref/mod#goproxy-protocol), so github.com/Azure/x is github.com/!azure/x.
func goModuleEscape(path string) string {
	var b strings.Builder
	for _, r := range path {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// goLatest: GET /<module>/@latest, Version and Time (GoModulesMetaAnalyzer).
func goLatest(ctx context.Context, f *fetcher, p Package) (Latest, error) {
	body, _, err := f.get(ctx, f.base()+"/"+goModuleEscape(p.FullName())+"/@latest", "application/json")
	if err != nil {
		return Latest{}, err
	}
	var doc struct {
		Version string    `json:"Version"`
		Time    time.Time `json:"Time"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Latest{}, err
	}
	if doc.Version == "" {
		return Latest{}, ErrNotFound
	}
	out := Latest{Version: doc.Version}
	if !doc.Time.IsZero() {
		t := doc.Time.UTC()
		out.Published = &t
	}
	return out, nil
}

// cargoLatest: GET /api/v1/crates/<name>. Dependency-Track reads newest_version, the most recently published version,
// which can be a pre-release or a patch to an old line; max_stable_version is the highest stable one, and is what
// "latest" should mean, so it is used, then max_version, then newest_version.
func cargoLatest(ctx context.Context, f *fetcher, p Package) (Latest, error) {
	body, _, err := f.get(ctx, f.base()+"/api/v1/crates/"+url.PathEscape(p.Name), "application/json")
	if err != nil {
		return Latest{}, err
	}
	var doc struct {
		Crate struct {
			MaxStable string `json:"max_stable_version"`
			Max       string `json:"max_version"`
			Newest    string `json:"newest_version"`
		} `json:"crate"`
		Versions []struct {
			Num       string    `json:"num"`
			CreatedAt time.Time `json:"created_at"`
		} `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Latest{}, err
	}
	v := firstNonEmpty(doc.Crate.MaxStable, doc.Crate.Max, doc.Crate.Newest)
	if v == "" {
		return Latest{}, ErrNotFound
	}
	out := Latest{Version: v}
	for _, ver := range doc.Versions {
		if ver.Num == v && !ver.CreatedAt.IsZero() {
			t := ver.CreatedAt.UTC()
			out.Published = &t
		}
	}
	return out, nil
}

// nugetResource reads the address of a resource from a V3 service index.
func nugetResource(ctx context.Context, f *fetcher, kind string) (string, error) {
	return nugetResourceAny(ctx, f, kind)
}

// nugetResourceAny reads the service index once and returns the first resource matching kinds in preference order.
func nugetResourceAny(ctx context.Context, f *fetcher, kinds ...string) (string, error) {
	var idx struct {
		Resources []struct {
			ID   string `json:"@id"`
			Type string `json:"@type"`
		} `json:"resources"`
	}
	if err := f.json(ctx, f.base(), &idx); err != nil {
		return "", err
	}
	var lastErr error
	for _, kind := range kinds {
		for _, r := range idx.Resources {
			if r.Type != kind {
				continue
			}
			raw := strings.TrimRight(r.ID, "/")
			pu, perr := url.Parse(raw)
			if perr != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "" {
				lastErr = errors.New("the NuGet service index returned an invalid " + kind + " URL")
				continue
			}
			if (f.reg.Username != "" || f.reg.Token != "") && pu.Scheme != "https" {
				lastErr = errors.New("the NuGet service index returned a non-HTTPS " + kind + " URL for an authenticated registry")
				continue
			}
			return raw, nil
		}
	}
	if lastErr != nil {
		return "", lastErr
	}
	return "", errors.New("the NuGet service index has none of: " + strings.Join(kinds, ", "))
}

// nugetLatest: the package base address (flat container) lists the versions: GET <base>/<id lower>/index.json. The
// highest stable version by NuGet's ordering is the latest, else the highest pre-release. A URL ending in index.json
// is a V3 service index, from which the PackageBaseAddress/3.0.0 resource is read first. The flat container carries
// no dates; Dependency-Track pages the registration catalog for them, which is not done here.
func nugetLatest(ctx context.Context, f *fetcher, p Package) (Latest, error) {
	base := f.base()
	if strings.HasSuffix(strings.ToLower(base), "index.json") {
		var err error
		if base, err = nugetResource(ctx, f, "PackageBaseAddress/3.0.0"); err != nil {
			return Latest{}, err
		}
	}
	id := strings.ToLower(p.Name)
	body, _, err := f.get(ctx, base+"/"+url.PathEscape(id)+"/index.json", "application/json")
	if err != nil {
		return Latest{}, err
	}
	var doc struct {
		Versions []string `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Latest{}, err
	}
	best, bestStable := "", ""
	for _, v := range doc.Versions {
		if higher("NuGet", v, best) {
			best = v
		}
		if !strings.Contains(v, "-") && higher("NuGet", v, bestStable) {
			bestStable = v
		}
	}
	if v := firstNonEmpty(bestStable, best); v != "" {
		return Latest{Version: v}, nil
	}
	return Latest{}, ErrNotFound
}

// gemLatest: GET /api/v1/versions/<name>/latest.json (GemMetaAnalyzer). RubyGems answers {"version":"unknown"} for a
// gem it does not have. The answer has no date.
func gemLatest(ctx context.Context, f *fetcher, p Package) (Latest, error) {
	body, _, err := f.get(ctx, f.base()+"/api/v1/versions/"+url.PathEscape(p.Name)+"/latest.json", "application/json")
	if err != nil {
		return Latest{}, err
	}
	var doc struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Latest{}, err
	}
	if doc.Version == "" || doc.Version == "unknown" {
		return Latest{}, ErrNotFound
	}
	return Latest{Version: doc.Version}, nil
}

// higher reports whether v is above cur in the ecosystem's ordering (cur "" is below everything). A version the
// comparator cannot read is never higher, so one odd entry cannot become the latest.
func higher(ecosystem, v, cur string) bool {
	pv, err := semantic.Parse(v, ecosystem)
	if err != nil {
		return false
	}
	if cur == "" {
		return true
	}
	c, err := pv.CompareStr(cur)
	return err == nil && c > 0
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
