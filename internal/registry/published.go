package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// When a version was published, asked of the same registries as the latest version (docs/54 W3, D222). A version's date does not
// change, so it is asked for once.

// publishedClient gives the dates of the versions that the registry has one for. A version that it does not have, or has no date
// of, is left out.
type publishedClient func(ctx context.Context, f *fetcher, p Package, versions []string) (map[string]time.Time, error)

var publishedClients = map[string]publishedClient{
	"npm": npmPublished, "pypi": each(pypiPublished), "maven": each(mavenPublished), "golang": each(goPublished),
	"cargo": each(cargoPublished), "nuget": each(nugetPublished), "rubygems": each(gemPublished),
	"github": each(githubPublished), "wolfi": apkPublished, "chainguard": apkPublished,
}

// each asks for one version at a time. The first request was waited for by the resolver, the others wait here.
func each(one func(ctx context.Context, f *fetcher, p Package, version string) (time.Time, error)) publishedClient {
	return func(ctx context.Context, f *fetcher, p Package, versions []string) (map[string]time.Time, error) {
		out := map[string]time.Time{}
		for i, v := range versions {
			if i > 0 && f.wait != nil {
				if err := f.wait(ctx); err != nil {
					return out, err
				}
			}
			t, err := one(ctx, f, p, v)
			switch {
			case errors.Is(err, ErrNotFound):
			case err != nil:
				return out, err
			case t.Year() > 1970: // NuGet gives 1900 for a version that was unlisted, and a proxy can give the epoch
				out[v] = t.UTC()
			}
		}
		return out, nil
	}
}

// Published asks the eligible registries, in order, when the versions of a package were published. A version keeps the first answer,
// and the next registry is asked only for those without one. The dates that were found are returned also with an error.
func (r *Resolver) Published(ctx context.Context, hc *http.Client, regs []Registry, p Package, versions []string) (map[string]time.Time, error) {
	c, ok := publishedClients[p.Ecosystem]
	if !ok {
		return nil, fmt.Errorf("no client for ecosystem %q", p.Ecosystem)
	}
	eligible := Eligible(regs, p)
	if len(eligible) == 0 {
		return nil, fmt.Errorf("no %s registry may be asked about %s", p.Ecosystem, p.FullName())
	}
	out := map[string]time.Time{}
	var errs []error
	for _, reg := range eligible {
		var missing []string
		for _, v := range versions {
			if _, ok := out[v]; !ok {
				missing = append(missing, v)
			}
		}
		if len(missing) == 0 {
			return out, nil
		}
		l := r.limiter(reg)
		if err := l.Wait(ctx); err != nil {
			return out, err
		}
		got, err := c(ctx, &fetcher{http: hc, reg: reg, resolver: r, wait: l.Wait}, p, missing)
		if err != nil && !errors.Is(err, ErrNotFound) {
			errs = append(errs, fmt.Errorf("%s: %w", reg.Key, err))
		}
		for v, t := range got {
			out[v] = t
		}
	}
	if len(out) == len(versions) {
		return out, nil
	}
	return out, errors.Join(errs...)
}

func (f *fetcher) json(ctx context.Context, url string, into any) error {
	body, _, err := f.get(ctx, url, "application/json")
	if err != nil {
		return err
	}
	return json.Unmarshal(body, into)
}

// npmPublished: GET /<name>, `time`. Only the full document has the dates, so one request answers for every version.
func npmPublished(ctx context.Context, f *fetcher, p Package, versions []string) (map[string]time.Time, error) {
	var doc struct {
		Time map[string]any `json:"time"` // an unpublished package has an object under "unpublished"
	}
	if err := f.json(ctx, f.base()+"/"+url.PathEscape(p.FullName()), &doc); err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for _, v := range versions {
		s, _ := doc.Time[v].(string)
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			out[v] = t.UTC()
		}
	}
	return out, nil
}

// pypiPublished: GET /pypi/<name>/<version>/json, the first of its files.
func pypiPublished(ctx context.Context, f *fetcher, p Package, version string) (time.Time, error) {
	var doc struct {
		URLs []struct {
			UploadTime string `json:"upload_time_iso_8601"`
		} `json:"urls"`
	}
	name := pep503.ReplaceAllString(strings.ToLower(p.Name), "-")
	if err := f.json(ctx, f.base()+"/pypi/"+url.PathEscape(name)+"/"+url.PathEscape(version)+"/json", &doc); err != nil {
		return time.Time{}, err
	}
	var first time.Time
	for _, file := range doc.URLs {
		if t, err := time.Parse(time.RFC3339, file.UploadTime); err == nil && (first.IsZero() || t.Before(first)) {
			first = t
		}
	}
	return found(first)
}

// mavenPublished: HEAD the POM, Last-Modified, which Maven Central sets to the time of the upload.
func mavenPublished(ctx context.Context, f *fetcher, p Package, version string) (time.Time, error) {
	if p.Namespace == "" {
		return time.Time{}, ErrNotFound
	}
	v, name := url.PathEscape(version), url.PathEscape(p.Name)
	h, err := f.head(ctx, f.base()+"/"+strings.ReplaceAll(p.Namespace, ".", "/")+"/"+name+"/"+v+"/"+name+"-"+v+".pom")
	if err != nil {
		return time.Time{}, err
	}
	t, _ := http.ParseTime(h.Get("Last-Modified"))
	return found(t)
}

// goPublished: GET /<module>/@v/<version>.info, Time, which is the time of the commit.
func goPublished(ctx context.Context, f *fetcher, p Package, version string) (time.Time, error) {
	if !semver.IsValid(version) { // the standard library, or (devel): no module proxy has it
		return time.Time{}, ErrNotFound
	}
	var doc struct{ Time time.Time }
	err := f.json(ctx, f.base()+"/"+goModuleEscape(p.FullName())+"/@v/"+goModuleEscape(version)+".info", &doc)
	if err != nil {
		return time.Time{}, err
	}
	return found(doc.Time)
}

// cargoPublished: GET /api/v1/crates/<name>/<version>, version.created_at.
func cargoPublished(ctx context.Context, f *fetcher, p Package, version string) (time.Time, error) {
	var doc struct {
		Version struct {
			CreatedAt time.Time `json:"created_at"`
		} `json:"version"`
	}
	if err := f.json(ctx, f.base()+"/api/v1/crates/"+url.PathEscape(p.Name)+"/"+url.PathEscape(version), &doc); err != nil {
		return time.Time{}, err
	}
	return found(doc.Version.CreatedAt)
}

// nugetPublished: the registration leaf, `published`. Its address is in the service index, so a registry that is declared by its flat
// container has no dates.
func nugetPublished(ctx context.Context, f *fetcher, p Package, version string) (time.Time, error) {
	if !strings.HasSuffix(strings.ToLower(f.base()), "index.json") {
		return time.Time{}, ErrNotFound
	}
	if f.registration == "" {
		base, err := nugetResource(ctx, f, "RegistrationsBaseUrl/3.6.0")
		if err != nil {
			base, err = nugetResource(ctx, f, "RegistrationsBaseUrl")
		}
		if err != nil {
			return time.Time{}, err
		}
		f.registration = base
	}
	version, _, _ = strings.Cut(strings.ToLower(version), "+") // the build metadata is not part of a NuGet version's address
	var doc struct {
		Published time.Time `json:"published"`
	}
	if err := f.json(ctx, f.registration+"/"+url.PathEscape(strings.ToLower(p.Name))+"/"+url.PathEscape(version)+".json", &doc); err != nil {
		return time.Time{}, err
	}
	return found(doc.Published)
}

// gemPublished: GET /api/v2/rubygems/<name>/versions/<version>.json. A gem built for a platform is written 1.15.0-x86_64-linux, and no
// version of a gem has a hyphen of its own.
func gemPublished(ctx context.Context, f *fetcher, p Package, version string) (time.Time, error) {
	number, _, _ := strings.Cut(version, "-")
	var doc struct {
		CreatedAt time.Time `json:"version_created_at"`
	}
	if err := f.json(ctx, f.base()+"/api/v2/rubygems/"+url.PathEscape(p.Name)+"/versions/"+url.PathEscape(number)+".json", &doc); err != nil {
		return time.Time{}, err
	}
	return found(doc.CreatedAt)
}

func found(t time.Time) (time.Time, error) {
	if t.IsZero() {
		return t, ErrNotFound
	}
	return t, nil
}
