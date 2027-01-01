// Package collector reads the reports that tools keep inside a Kubernetes cluster and gives them to the ingest pipeline (D236). Which
// resources, and which parser reads them, is written in a ClusterScanSource; no tool is known here.
//
// It looks at the cluster every few minutes and compares, instead of watching it. The reports of one resource about one workload are one
// upload, so a report that is gone takes only its own findings with it.
package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

const (
	// SubjectAnnotation tells the parser whose report it is, by a name that a new version of the workload does not change.
	SubjectAnnotation = "rampart.aspm.dev/subject"
	// ApplicationLabel on a workload or its namespace names the application its findings belong to.
	ApplicationLabel = "rampart.aspm.dev/application"

	// maxStarts bounds the runs of one look, so that the first look at a large cluster does not fill the queue.
	maxStarts = 200
	// fewerWait is how long fewer reports than before are not believed. A scanner deletes a report when it expires and writes it
	// again after the next scan; between the two, what it found is not fixed.
	fewerWait = time.Hour
	// maxOwners bounds the way up from a report to its workload.
	maxOwners = 10
)

// What a Cluster answers when it cannot give something.
var (
	ErrNotServed = errors.New("the cluster does not have this resource")
	ErrForbidden = errors.New("the server may not read this")
	ErrGone      = errors.New("there is no such object")
)

// Resource is a kind of object by the name of its API.
type Resource struct{ Group, Version, Name string }

func (r Resource) String() string { return r.Name + "." + r.Group }

// Owner is one entry of an object's ownerReferences.
type Owner struct {
	APIVersion, Kind, Name string
	Controller             bool
}

// Object is what is read of an object to know whether, and whose, it is.
type Object struct {
	Namespace, Name, UID, Version string
	Labels                        map[string]string
	Owners                        []Owner
}

// Cluster is what the collector reads. It never writes.
type Cluster interface {
	// Namespaces gives the namespaces with their labels, and an identity of the cluster that no other has.
	Namespaces(ctx context.Context) (namespaces map[string]map[string]string, identity string, err error)
	// List gives the objects of a resource in every namespace, without their contents.
	List(ctx context.Context, r Resource) ([]Object, error)
	// Get gives one whole object.
	Get(ctx context.Context, r Resource, namespace, name string) (map[string]any, error)
	// Find gives the object that a workload names. Namespace is empty in the answer for an object of the cluster.
	Find(ctx context.Context, w domain.Workload) (Object, error)
	// Pods gives every pod to each, without holding them all. An error of each ends it.
	Pods(ctx context.Context, each func(Pod) error) error
}

// Report is the reports of one resource about one workload, as one upload.
type Report struct {
	SourceID    uuid.UUID
	Workload    domain.Workload
	Resource    string
	Parser      string
	Application string
	Body        []byte
	SHA256      string
}

// Ingest is the pipeline behind it.
type Ingest interface {
	// SourceOf makes the scan source of a ClusterScanSource in a tenant, or brings its policy up to date.
	SourceOf(ctx context.Context, tenant uuid.UUID, name string, policy *domain.IngestionPolicy) (uuid.UUID, error)
	// Start starts the run of a report. *NotStarted says why there is none.
	Start(ctx context.Context, tenant uuid.UUID, r Report) (run, asset uuid.UUID, err error)
	// Gone closes what the resource's reports found on a workload that is no longer in the cluster. ErrBusy: a run of it has not ended.
	Gone(ctx context.Context, source uuid.UUID, st domain.ClusterReportState) (closed int, err error)
}

// ErrBusy is Gone's answer while a run about the workload is still going: it would open again what is closed now.
var ErrBusy = errors.New("a run about this workload has not ended")

// NotStarted is why a report has no run. All says that no other report of the resource would have one either.
type NotStarted struct {
	Reason, Message string
	All             bool
}

func (e *NotStarted) Error() string { return e.Reason + ": " + e.Message }

// Store is the memory of the collector.
type Store interface {
	domain.ClusterScanSourceStatusStore
	ListClusterReportStates(ctx context.Context, source, resource string) ([]domain.ClusterReportState, error)
	SaveClusterReportState(ctx context.Context, st domain.ClusterReportState) error
	DeleteClusterReportState(ctx context.Context, st domain.ClusterReportState) error
	GetTenantByNamespace(ctx context.Context, namespace string) (*domain.Tenant, error)
	GetTenantBySlug(ctx context.Context, slug string) (*domain.Tenant, error)
	LookupApplication(ctx context.Context, tenantID uuid.UUID, slug string) (*domain.Application, error)
	// SaveRunningImages replaces what a source saw running, of every tenant.
	SaveRunningImages(ctx context.Context, source string, images []*domain.RunningImage) error
}

// Collector reads one cluster.
type Collector struct {
	Cluster Cluster
	Ingest  Ingest
	Store   Store
	Log     *slog.Logger
	Now     func() time.Time
}

// look is one look at one source.
type look struct {
	*Collector
	name       string
	spec       domain.ClusterScanSourceSpec
	namespaces map[string]map[string]string
	tenants    map[string]*domain.Tenant // of a namespace; nil: of nobody
	sources    map[uuid.UUID]uuid.UUID
	found      map[domain.Workload]foundObject
	apps       map[string]string // tenant/label: the application, empty when there is none of that name
	notes      map[string]bool
	starts     int
}

type foundObject struct {
	o   Object
	err error
}

// Look looks at everything a source names, starts the runs, and says how it went. previous is the status of the look before.
func (c *Collector) Look(ctx context.Context, name string, sp domain.ClusterScanSourceSpec, previous *domain.ClusterScanSourceStatus) domain.ClusterScanSourceStatus {
	st := domain.ClusterScanSourceStatus{Name: name, Cluster: sp.Cluster, SpecHash: SpecHash(sp), CheckedAt: c.Now().UTC(), Resources: []domain.ClusterResourceStatus{}}
	if previous != nil && previous.Cluster == sp.Cluster {
		st.Identity = previous.Identity
	}
	if sp.Suspend {
		st.Reason, st.Message = "Suspended", "spec.suspend is true: the reports are not read, and nothing is closed"
		return st
	}
	namespaces, identity, err := c.Cluster.Namespaces(ctx)
	if err != nil {
		st.Reason, st.Message = reasonOf(err), "the namespaces cannot be read: "+err.Error()
		return st
	}
	if st.Identity != "" && st.Identity != identity {
		// The database moved to another cluster, or the other way round. None of the workloads is here, and none of them is gone.
		st.Reason, st.Message = "AnotherCluster", fmt.Sprintf("this is not the cluster that was read as %q before. Give it another name in spec.cluster to read it; what the other one reported stays", sp.Cluster)
		return st
	}
	st.Identity = identity
	l := &look{Collector: c, name: name, spec: sp, namespaces: namespaces, tenants: map[string]*domain.Tenant{}, sources: map[uuid.UUID]uuid.UUID{}, found: map[domain.Workload]foundObject{}, apps: map[string]string{}, notes: map[string]bool{}}
	if err := l.assignNamespaces(ctx); err != nil {
		st.Reason, st.Message = "StoreError", "the tenants cannot be read; it is tried again"
		c.Log.Error("cluster reports: reading the tenants", "source", name, "err", err)
		return st
	}
	for _, g := range sp.Reports {
		for _, res := range g.Resources {
			st.Resources = append(st.Resources, l.resource(ctx, Resource{g.Group, g.Version, res}, g.Parser))
		}
	}
	switch {
	case sp.RunningImages:
		st.Running = l.runningImages(ctx)
	case previous != nil && previous.Running != nil: // it is not asked for any more
		if err := c.Store.SaveRunningImages(ctx, name, nil); err != nil {
			st.Running = previous.Running // the next look tries again
			c.Log.Warn("cluster reports: forgetting what runs", "source", name, "err", err)
		}
	}
	st.Message = strings.Join(slices.Sorted(maps.Keys(l.notes)), "; ")
	return st
}

// SpecHash tells whether a source was changed since the last look.
func SpecHash(sp domain.ClusterScanSourceSpec) string {
	b, _ := json.Marshal(sp)
	return hash(b)[:16]
}

func hash(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func reasonOf(err error) string {
	switch {
	case errors.Is(err, ErrNotServed):
		return "NotInCluster"
	case errors.Is(err, ErrForbidden):
		return "Forbidden"
	}
	return "ReadFailed"
}

// assignNamespaces finds the tenant of each namespace: the one that owns it (D20), else the first the source gives it to.
func (l *look) assignNamespaces(ctx context.Context) error {
	bySlug := map[string]*domain.Tenant{}
	named := func(slug string) (*domain.Tenant, error) {
		if t, ok := bySlug[slug]; ok {
			return t, nil
		}
		t, err := l.Store.GetTenantBySlug(ctx, slug)
		if err != nil {
			return nil, err
		}
		if t == nil {
			l.notes[fmt.Sprintf("there is no tenant %q", slug)] = true
		}
		bySlug[slug] = t
		return t, nil
	}
	for ns, labels := range l.namespaces {
		t, err := l.Store.GetTenantByNamespace(ctx, ns)
		if err != nil {
			return err
		}
		for _, r := range l.spec.Tenants {
			if t != nil {
				break
			}
			if r.NamespaceSelector.Matches(labels) {
				if t, err = named(r.Tenant); err != nil {
					return err
				}
				break // the first that matches; a tenant that does not exist does not pass the namespace on to the next
			}
		}
		l.tenants[ns] = t
	}
	if l.spec.ClusterReportsTenant != "" {
		t, err := named(l.spec.ClusterReportsTenant)
		if err != nil {
			return err
		}
		l.tenants[""] = t
	}
	return nil
}

// group is the reports of one resource about one workload.
type group struct {
	tenant      uuid.UUID
	workload    domain.Workload
	application string
	members     []Object
}

func (l *look) resource(ctx context.Context, r Resource, parser string) domain.ClusterResourceStatus {
	st := domain.ClusterResourceStatus{Resource: r.String(), Parser: parser}
	fail := func(reason, message string, err error) domain.ClusterResourceStatus {
		st.Reason, st.Message = reason, message
		if err != nil {
			l.Log.Warn("cluster reports: "+message, "source", l.name, "resource", st.Resource, "err", err)
		}
		return st
	}
	objects, err := l.Cluster.List(ctx, r)
	if err != nil { // nothing is known, so nothing is closed
		return fail(reasonOf(err), err.Error(), err)
	}
	st.Reports = len(objects)
	groups := map[string]*group{}
	reported := map[string]bool{} // the workloads, whoever's they are
	for _, o := range objects {
		t := l.tenants[o.Namespace]
		if t == nil {
			st.NoTenant++
			continue
		}
		w, labels, err := l.workloadOf(ctx, o)
		if errors.Is(err, ErrGone) {
			continue // its owner is deleted, and it is about to be
		}
		if err != nil {
			return fail("ReadFailed", "the owner of a report cannot be read; it is tried again", err)
		}
		key := t.ID.String() + "/" + w.Key()
		g := groups[key]
		if g == nil {
			app, err := l.application(ctx, t, firstOf(labels[ApplicationLabel], l.namespaces[o.Namespace][ApplicationLabel]))
			if err != nil {
				return fail("StoreError", "the applications cannot be read; it is tried again", err)
			}
			g = &group{tenant: t.ID, workload: w, application: app}
			groups[key] = g
			reported[w.Key()] = true
		}
		g.members = append(g.members, o)
	}
	st.Workloads = len(groups)
	states, err := l.Store.ListClusterReportStates(ctx, l.name, st.Resource)
	if err != nil {
		return fail("StoreError", "what was read before is not known; it is tried again", err)
	}
	before := map[string]domain.ClusterReportState{}
	for _, s := range states {
		if s.Workload.Cluster == l.spec.Cluster { // what another cluster reported under this source stays
			before[s.TenantID.String()+"/"+s.Workload.Key()] = s
		}
	}
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		if ctx.Err() != nil {
			return fail("Stopped", "the server is stopping", nil)
		}
		prev, known := before[key]
		started, err := l.read(ctx, r, parser, groups[key], prev, known)
		var no *NotStarted
		switch {
		case errors.As(err, &no) && no.All:
			return fail(no.Reason, no.Message, nil)
		case errors.Is(err, errLater):
			st.Waiting++
		case err != nil: // this one is tried again; the others are read
			st.Waiting++
			st.Reason, st.Message = "SomeFailed", "some reports could not be read or started; they are tried again"
			if no != nil {
				st.Reason, st.Message = no.Reason, no.Message
			}
			l.Log.Warn("cluster reports: a report was not started", "source", l.name, "resource", st.Resource, "workload", groups[key].workload.Key(), "err", err)
		case started:
			st.Started++
		}
	}
	for key, prev := range before {
		if groups[key] != nil || ctx.Err() != nil {
			continue
		}
		if err := l.absent(ctx, prev, reported); errors.Is(err, ErrBusy) {
			st.Waiting++
		} else if err != nil {
			st.Reason, st.Message = "SomeFailed", "whether some workloads are still there is not known; it is tried again"
			l.Log.Warn("cluster reports: looking for a workload without reports", "source", l.name, "resource", st.Resource, "workload", prev.Workload.Key(), "err", err)
		}
	}
	return st
}

// application is the application a label names. One that does not exist (yet) is none: the findings are the tenant's unassigned ones, and
// the reports are read again when it is there.
func (l *look) application(ctx context.Context, t *domain.Tenant, label string) (string, error) {
	slug := strings.ToLower(label)
	if slug == "" {
		return "", nil
	}
	key := t.ID.String() + "/" + slug
	if app, ok := l.apps[key]; ok {
		return app, nil
	}
	app := slug
	if _, err := l.Store.LookupApplication(ctx, t.ID, slug); errors.Is(err, store.ErrNotFound) {
		app = ""
		l.notes[fmt.Sprintf("the label %s names %q, and tenant %q has no such application", ApplicationLabel, slug, t.Slug)] = true
	} else if err != nil {
		return "", err
	}
	l.apps[key] = app
	return app, nil
}

func firstOf(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

var errLater = errors.New("later")

// read starts a run for a group whose reports changed.
func (l *look) read(ctx context.Context, r Resource, parser string, g *group, prev domain.ClusterReportState, known bool) (bool, error) {
	slices.SortFunc(g.members, func(a, b Object) int {
		return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
	})
	id := []string{parser, g.application}
	for _, o := range g.members {
		id = append(id, o.UID, o.Version)
	}
	raw, _ := json.Marshal(id)
	st := domain.ClusterReportState{TenantID: g.tenant, Source: l.name, Resource: r.String(), Workload: g.workload, Digest: hash(raw), Reports: len(g.members),
		ContentSHA: prev.ContentSHA, AssetID: prev.AssetID, RunID: prev.RunID}
	if known && prev.Digest == st.Digest {
		if prev.FewerSince == nil {
			return false, nil
		}
		prev.FewerSince = nil // they are all there again
		return false, l.Store.SaveClusterReportState(ctx, prev)
	}
	now := l.Now().UTC()
	if known && st.Reports < prev.Reports {
		if prev.FewerSince == nil {
			prev.FewerSince = &now
			return false, l.Store.SaveClusterReportState(ctx, prev)
		}
		if now.Sub(*prev.FewerSince) < fewerWait {
			return false, nil
		}
	}
	if l.starts >= maxStarts {
		return false, errLater
	}
	items := make([]any, 0, len(g.members))
	for _, o := range g.members {
		whole, err := l.Cluster.Get(ctx, r, o.Namespace, o.Name)
		if errors.Is(err, ErrGone) {
			return false, errLater // it changed under our eyes: the next look sees what it became
		}
		if err != nil {
			return false, err
		}
		items = append(items, clean(whole, g.workload.Key()))
	}
	body, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "List", "items": items})
	if err != nil {
		return false, err
	}
	// The application is part of it: a workload that got another one is read again.
	content := hash(append([]byte(parser+"\x00"+g.application+"\x00"), body...))
	started := false
	if !known || content != prev.ContentSHA {
		source, ok := l.sources[g.tenant]
		if !ok {
			if source, err = l.Ingest.SourceOf(ctx, g.tenant, SourceName(l.name), l.spec.IngestionPolicy); err != nil {
				return false, err
			}
			l.sources[g.tenant] = source
		}
		run, asset, err := l.Ingest.Start(ctx, g.tenant, Report{SourceID: source, Workload: g.workload, Resource: r.String(), Parser: parser, Application: g.application, Body: body, SHA256: hash(body)})
		if err != nil {
			return false, err
		}
		l.starts++
		started = true
		st.ContentSHA, st.AssetID, st.RunID = content, asset, &run
	}
	return started, l.Store.SaveClusterReportState(ctx, st)
}

// SourceName is the name of the scan source that the reports of a ClusterScanSource come from.
func SourceName(name string) string { return "cluster:" + name }

// clean takes out of an object what changes without the report changing, and writes whose report it is.
func clean(o map[string]any, subject string) map[string]any {
	o = maps.Clone(o)
	meta, _ := o["metadata"].(map[string]any)
	meta = maps.Clone(meta)
	if meta == nil {
		meta = map[string]any{}
	}
	for _, k := range []string{"managedFields", "resourceVersion", "generation", "uid", "creationTimestamp", "selfLink"} {
		delete(meta, k)
	}
	old, _ := meta["annotations"].(map[string]any)
	annotations := maps.Clone(old)
	if annotations == nil {
		annotations = map[string]any{}
	}
	delete(annotations, "kubectl.kubernetes.io/last-applied-configuration")
	annotations[SubjectAnnotation] = subject // never the one that is there: anybody who may write a report could name another workload
	meta["annotations"] = annotations
	o["metadata"] = meta
	return o
}

// absent looks at a workload that has no report of a resource any more. The findings are closed only when the workload is not in the
// cluster, or its reports are now under another name or another tenant: a report that is missing says nothing about it.
func (l *look) absent(ctx context.Context, prev domain.ClusterReportState, reported map[string]bool) error {
	if prev.Workload.Kind == clusterKind && prev.Workload.APIVersion == "" {
		return nil
	}
	now, _, err := l.climb(ctx, prev.Workload)
	switch {
	case err != nil && !errors.Is(err, ErrGone):
		return err
	case err == nil && !reported[now.Key()]:
		return nil // it is there, or whether it is cannot be told (find has noted it)
	}
	source, err := l.Ingest.SourceOf(ctx, prev.TenantID, SourceName(l.name), l.spec.IngestionPolicy)
	if err != nil {
		return err
	}
	closed, err := l.Ingest.Gone(ctx, source, prev)
	if err != nil {
		return err
	}
	l.Log.Info("cluster reports: a workload is gone", "source", l.name, "resource", prev.Resource, "workload", prev.Workload.Key(), "closed", closed)
	if err := l.Store.DeleteClusterReportState(ctx, prev); err != nil {
		// Invalidate digest/content so a returning workload with identical reports restarts ingestion even if deletion fails.
		prev.Digest, prev.ContentSHA, prev.Reports, prev.FewerSince = "", "", 0, nil
		if serr := l.Store.SaveClusterReportState(ctx, prev); serr != nil {
			l.Log.Warn("cluster reports: invalidating closed workload state failed", "source", l.name, "resource", prev.Resource, "workload", prev.Workload.Key(), "err", serr)
		}
		return err
	}
	return nil
}

// clusterKind is the kind of the workload that stands for the cluster itself, for reports of the cluster without an owner.
const clusterKind = "Cluster"

// find is Cluster.Find, asked once for each object in a look.
func (l *look) find(ctx context.Context, w domain.Workload) foundObject {
	if f, ok := l.found[w]; ok {
		return f
	}
	if ns := (domain.Workload{Cluster: w.Cluster, APIVersion: "v1", Kind: "Namespace", Name: w.Name}); w == ns {
		labels, ok := l.namespaces[w.Name] // they are known already
		if !ok {
			return foundObject{err: ErrGone}
		}
		return foundObject{o: Object{Name: w.Name, Labels: labels}}
	}
	o, err := l.Cluster.Find(ctx, w)
	if errors.Is(err, ErrForbidden) || errors.Is(err, ErrNotServed) {
		l.notes[fmt.Sprintf("the server may not read %s of %s, so it cannot tell what they belong to or whether they are still there (collector.workloads in the chart)", w.Kind, w.APIVersion)] = true
	}
	f := foundObject{o, err}
	l.found[w] = f
	return f
}

// workloadOf goes up from a report to the object that nothing else owns: Pod, ReplicaSet, Deployment. A report without an owner is about
// its namespace, or about the cluster.
func (l *look) workloadOf(ctx context.Context, o Object) (domain.Workload, map[string]string, error) {
	owner, ok := ownerOf(o)
	if !ok {
		if o.Namespace == "" {
			return domain.Workload{Cluster: l.spec.Cluster, Kind: clusterKind, Name: l.spec.Cluster}, nil, nil
		}
		return domain.Workload{Cluster: l.spec.Cluster, APIVersion: "v1", Kind: "Namespace", Name: o.Namespace}, l.namespaces[o.Namespace], nil
	}
	return l.climb(ctx, domain.Workload{Cluster: l.spec.Cluster, Namespace: o.Namespace, APIVersion: owner.APIVersion, Kind: owner.Kind, Name: owner.Name})
}

// climb goes up from an object to the one that nothing else owns, and gives its labels.
func (l *look) climb(ctx context.Context, w domain.Workload) (domain.Workload, map[string]string, error) {
	for range maxOwners {
		f := l.find(ctx, w)
		if errors.Is(f.err, ErrForbidden) || errors.Is(f.err, ErrNotServed) {
			return w, nil, nil // the name is known, and that is as far as it goes
		}
		if f.err != nil {
			return w, nil, f.err
		}
		w.Namespace = f.o.Namespace
		next, ok := ownerOf(f.o)
		if !ok || next.Kind == "Node" && next.APIVersion == "v1" { // the node owns its static pods; they are workloads of their own
			return w, f.o.Labels, nil
		}
		w = domain.Workload{Cluster: l.spec.Cluster, Namespace: f.o.Namespace, APIVersion: next.APIVersion, Kind: next.Kind, Name: next.Name}
	}
	return w, nil, fmt.Errorf("%s has more than %d owners above it", w.Key(), maxOwners)
}

// ownerOf is the controller of an object, or its only owner.
func ownerOf(o Object) (Owner, bool) {
	for _, w := range o.Owners {
		if w.Controller {
			return w, true
		}
	}
	if len(o.Owners) == 1 {
		return o.Owners[0], true
	}
	return Owner{}, false
}
