package kube

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"k8s.io/client-go/rest"

	"rampart/internal/collector"
	"rampart/internal/domain"
)

// api is the part of a Kubernetes API that is read.
type api struct {
	t      *testing.T
	kind   map[string]bool // kinds of apps/v1 that are served
	noPods bool
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		a.t.Errorf("%s %s: the collector only reads", r.Method, r.URL.Path)
	}
	list := func(continueWith string, items ...map[string]any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "PartialObjectMetadataList", "apiVersion": "meta.k8s.io/v1", "metadata": map[string]any{"continue": continueWith}, "items": items})
	}
	object := func(meta map[string]any) map[string]any {
		return map[string]any{"kind": "PartialObjectMetadata", "apiVersion": "meta.k8s.io/v1", "metadata": meta}
	}
	fail := func(code int, reason string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": reason, "code": code, "message": reason})
	}
	resources := func(gv string, rs ...map[string]any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "APIResourceList", "groupVersion": gv, "resources": rs})
	}
	w.Header().Set("Content-Type", "application/json")
	const reports = "/apis/reports.example.com/v1/"
	switch r.URL.Path {
	case "/api/v1/pods":
		if a.noPods {
			fail(http.StatusForbidden, "Forbidden")
			return
		}
		if r.URL.Query().Get("continue") == "" {
			_, _ = fmt.Fprint(w, `{"kind":"PodList","apiVersion":"v1","metadata":{"continue":"next"},"items":[{"kind":"Pod","apiVersion":"v1",
				"metadata":{"name":"web-1-x","namespace":"shop","labels":{"a":"b"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"web-1","uid":"x","controller":true}]},
				"spec":{"nodeName":"n1","initContainers":[{"name":"init","image":"init:1"}],"containers":[{"name":"web","image":"acme/web:1"},{"name":"late","image":"acme/late:1"}]},
				"status":{"phase":"Running","initContainerStatuses":[{"name":"init","image":"init:1","imageID":"init@sha256:0"}],
					"containerStatuses":[{"name":"late","image":"acme/late:1","imageID":"","ready":false,"restartCount":0},{"name":"web","image":"docker.io/acme/web:1","imageID":"docker.io/acme/web@sha256:1","ready":true,"restartCount":3,"started":true,"state":{"running":{"startedAt":"2026-01-01T00:00:00Z"}}}]}}]}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[{"kind":"Pod","apiVersion":"v1","metadata":{"name":"debug","namespace":"shop"},
			"spec":{"containers":[]},"status":{"containerStatuses":[{"name":"eph","image":"busybox:1","imageID":"busybox@sha256:2","state":{"running":{"startedAt":"2026-01-01T00:00:00Z"}}}]}},{"kind":"Pod","apiVersion":"v1","metadata":{"name":"waiting","namespace":"shop"}},{"kind":"Pod","apiVersion":"v1","metadata":{"name":"completed","namespace":"shop"},
			"spec":{"containers":[{"name":"job","image":"acme/job:1"}]},"status":{"phase":"Succeeded","containerStatuses":[{"name":"job","image":"acme/job:1","imageID":"acme/job@sha256:3","state":{"terminated":{"exitCode":0}}}]}}]}`)
	case "/api/v1/namespaces":
		list("", object(map[string]any{"name": "kube-system", "uid": "the-cluster"}), object(map[string]any{"name": "shop", "labels": map[string]any{"team": "a"}}))
	case reports + "vulnerabilityreports":
		if !strings.Contains(r.Header.Get("Accept"), "PartialObjectMetadataList") {
			a.t.Errorf("whole objects are asked for: %s", r.Header.Get("Accept"))
		}
		if r.URL.Query().Get("continue") == "" {
			list("next", object(map[string]any{"name": "one", "namespace": "shop", "uid": "u1", "resourceVersion": "7", "ownerReferences": []any{
				map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "web-1", "uid": "x", "controller": true}, map[string]any{"apiVersion": "v1", "kind": "Pod", "name": "p", "uid": "y"}}}))
			return
		}
		list("", object(map[string]any{"name": "two", "namespace": "shop"}))
	case reports + "brokenreports":
		if r.URL.Query().Get("continue") == "" {
			list("next", object(map[string]any{"name": "one"}))
			return
		}
		fail(http.StatusGone, "Expired")
	case reports + "secretreports", "/apis/apps/v1/namespaces/shop/deployments/hidden":
		fail(http.StatusForbidden, "Forbidden")
	case reports + "namespaces/shop/vulnerabilityreports/one":
		_, _ = fmt.Fprint(w, `{"apiVersion":"reports.example.com/v1","kind":"VulnerabilityReport","metadata":{"name":"one"},"report":{"n":1}}`)
	case "/api":
		_, _ = fmt.Fprint(w, `{"kind":"APIVersions","versions":["v1"]}`)
	case "/apis":
		v := []any{map[string]any{"groupVersion": "apps/v1", "version": "v1"}}
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "APIGroupList", "apiVersion": "v1", "groups": []any{map[string]any{"name": "apps", "versions": v, "preferredVersion": v[0]}}})
	case "/api/v1":
		resources("v1", map[string]any{"name": "nodes", "kind": "Node", "namespaced": false, "verbs": []string{"get"}})
	case "/apis/apps/v1":
		var rs []map[string]any
		if a.kind["Deployment"] {
			rs = append(rs, map[string]any{"name": "deployments", "kind": "Deployment", "namespaced": true, "verbs": []string{"get"}})
		}
		resources("apps/v1", rs...)
	case "/apis/apps/v1/namespaces/shop/deployments/web":
		_ = json.NewEncoder(w).Encode(object(map[string]any{"name": "web", "namespace": "shop", "labels": map[string]any{"a": "b"}}))
	case "/api/v1/nodes/n1":
		_ = json.NewEncoder(w).Encode(object(map[string]any{"name": "n1"}))
	default:
		fail(http.StatusNotFound, "NotFound")
	}
}

func newCluster(t *testing.T) (*Cluster, *api) {
	a := &api{t: t, kind: map[string]bool{"Deployment": true}}
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	c, err := New(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return c, a
}

func TestNamespaces(t *testing.T) {
	c, _ := newCluster(t)
	ns, id, err := c.Namespaces(t.Context())
	if err != nil || id != "the-cluster" || len(ns) != 2 || ns["shop"]["team"] != "a" {
		t.Fatalf("%v %q %v", ns, id, err)
	}
}

func TestList(t *testing.T) {
	c, _ := newCluster(t)
	res := func(name string) collector.Resource {
		return collector.Resource{Group: "reports.example.com", Version: "v1", Name: name}
	}
	got, err := c.List(t.Context(), res("vulnerabilityreports"))
	if err != nil || len(got) != 2 || got[1].Name != "two" {
		t.Fatalf("both pages: %+v %v", got, err)
	}
	if o := got[0]; o.UID != "u1" || o.Version != "7" || len(o.Owners) != 2 || !o.Owners[0].Controller || o.Owners[1].Controller || o.Owners[0].Kind != "ReplicaSet" {
		t.Fatalf("the object is %+v", o)
	}
	for name, want := range map[string]error{"nosuchreports": collector.ErrNotServed, "secretreports": collector.ErrForbidden} {
		if _, err := c.List(t.Context(), res(name)); !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, err := c.List(t.Context(), res("brokenreports")); err == nil || got != nil || errors.Is(err, collector.ErrNotServed) || errors.Is(err, collector.ErrForbidden) {
		t.Errorf("a list that ended half-way is an error, not a short list: %v %v", got, err)
	}
}

func TestGet(t *testing.T) {
	c, _ := newCluster(t)
	r := collector.Resource{Group: "reports.example.com", Version: "v1", Name: "vulnerabilityreports"}
	o, err := c.Get(t.Context(), r, "shop", "one")
	if err != nil || o["report"] == nil {
		t.Fatalf("%v %v", o, err)
	}
	if _, err := c.Get(t.Context(), r, "shop", "none"); !errors.Is(err, collector.ErrGone) {
		t.Errorf("a report that is not there: %v", err)
	}
}

func TestFind(t *testing.T) {
	c, a := newCluster(t)
	find := func(apiVersion, kind, namespace, name string) (collector.Object, error) {
		return c.Find(t.Context(), domain.Workload{APIVersion: apiVersion, Kind: kind, Namespace: namespace, Name: name})
	}
	if o, err := find("apps/v1", "Deployment", "shop", "web"); err != nil || o.Namespace != "shop" || o.Labels["a"] != "b" {
		t.Fatalf("%+v %v", o, err)
	}
	if o, err := find("v1", "Node", "shop", "n1"); err != nil || o.Namespace != "" {
		t.Fatalf("an owner of the cluster: %+v %v", o, err)
	}
	for _, tc := range []struct {
		apiVersion, kind, namespace, name string
		want                              error
	}{
		{"apps/v1", "Deployment", "shop", "none", collector.ErrGone},
		{"apps/v1", "Deployment", "shop", "hidden", collector.ErrForbidden},
		{"apps/v1", "Rollout", "shop", "web", collector.ErrNotServed},
		{"argoproj.io/v1alpha1", "Rollout", "shop", "web", collector.ErrNotServed},
		{"a/b/c", "Deployment", "shop", "web", collector.ErrNotServed},
		{"apps/v1", "Deployment", "", "web", collector.ErrNotServed},
	} {
		if _, err := find(tc.apiVersion, tc.kind, tc.namespace, tc.name); !errors.Is(err, tc.want) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	// A kind that is installed later is found from the next look on, and one that is removed is not "gone".
	a.kind["Deployment"] = false
	if _, _, err := c.Namespaces(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := find("apps/v1", "Deployment", "shop", "none"); !errors.Is(err, collector.ErrNotServed) {
		t.Errorf("the kind is not served any more: %v", err)
	}
}

// The image is the one the pod names, and the id is what the node pulled. A container that has not started has none.
func TestPods(t *testing.T) {
	c, a := newCluster(t)
	var got []collector.Pod
	each := func(p collector.Pod) error { got = append(got, p); return nil }
	if err := c.Pods(t.Context(), each); err != nil || len(got) != 4 {
		t.Fatalf("both pages: %+v %v", got, err)
	}
	if p := got[0]; p.Name != "web-1-x" || p.Namespace != "shop" || p.Labels["a"] != "b" || len(p.Owners) != 1 || p.Owners[0].Kind != "ReplicaSet" || !p.Owners[0].Controller ||
		len(p.Containers) != 1 || p.Containers[0] != (collector.Container{Name: "web", Image: "acme/web:1", ImageID: "docker.io/acme/web@sha256:1"}) {
		t.Errorf("the pod is %+v", p)
	}
	if p := got[1]; len(p.Containers) != 1 || p.Containers[0].Image != "busybox:1" {
		t.Errorf("a container that the pod does not name: %+v", p)
	}
	if len(got[2].Containers) != 0 {
		t.Errorf("a pod without a status: %+v", got[2])
	}
	if len(got[3].Containers) != 0 {
		t.Errorf("a terminated pod must not emit running images: %+v", got[3])
	}
	stop := errors.New("stop")
	n := 0
	if err := c.Pods(t.Context(), func(collector.Pod) error { n++; return stop }); !errors.Is(err, stop) || n != 1 {
		t.Errorf("it went on after %d: %v", n, err)
	}
	a.noPods = true
	if err := c.Pods(t.Context(), each); !errors.Is(err, collector.ErrForbidden) {
		t.Errorf("a refusal: %v", err)
	}
}
