package collector

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

var digestA, digestB = "sha256:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("b", 64)

func podOf(namespace, name, kind, owner string, cs ...Container) Pod {
	p := Pod{Object: Object{Namespace: namespace, Name: name}, Containers: cs}
	if owner != "" {
		version := "apps/v1"
		if kind == "Node" {
			version = "v1"
		}
		p.Owners = []Owner{{APIVersion: version, Kind: kind, Name: owner, Controller: true}}
	}
	return p
}

// runs gives what was kept, one line for each: workload container reference digest application pods.
func (f *fixture) runs() []string {
	out := []string{}
	for _, r := range f.s.running["tools"] {
		digest := strings.TrimPrefix(r.Digest, "sha256:")
		out = append(out, fmt.Sprintf("%s %s %s %.1s %s %d", r.Workload.Key(), r.Container, r.Reference, cmp.Or(digest, "-"), cmp.Or(r.Application, "-"), r.Pods))
	}
	return out
}

func (f *fixture) wantRuns(what string, want ...string) {
	f.t.Helper()
	if got := f.runs(); !slices.Equal(got, want) {
		f.t.Fatalf("%s:\n%s\nnot\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRunning_PodsAreCountedForTheirWorkload(t *testing.T) {
	f := newFixture(t)
	f.spec.RunningImages, f.spec.Reports = true, nil
	web := Container{"web", "ghcr.io/acme/web:1", "ghcr.io/acme/web@" + digestA}
	f.c.pods = []Pod{
		podOf("shop", "web-1-x", "ReplicaSet", "web-1", web, Container{"proxy", "envoy:1.30", "docker.io/library/envoy@" + digestB}),
		podOf("shop", "web-1-y", "ReplicaSet", "web-1", web),
		podOf("shop", "web-1-z", "ReplicaSet", "web-1", Container{"web", "ghcr.io/acme/web:1", "ghcr.io/acme/web@" + digestB}), // the same tag, and another image
		podOf("shop", "alone", "", "", Container{"sh", "busybox", "sha256:" + strings.Repeat("c", 64)}),
		podOf("shop", "static", "Node", "n1", Container{"etcd", "etcd:3", ""}),
		podOf("shop", "unnamed", "", "", Container{"x", " ", ""}),
		podOf("shop", "orphan", "ReplicaSet", "deleted", web),
		podOf("kube-system", "dns", "", "", web), // of no tenant
	}
	f.s.apps["shop/checkout"] = true
	f.c.objects["shop/Deployment/web"] = Object{Namespace: "shop", Name: "web", Labels: map[string]string{ApplicationLabel: "Checkout"}}
	st := f.look()
	f.wantRuns("the first look",
		"prod/shop/Deployment/web proxy envoy:1.30 b checkout 1",
		"prod/shop/Deployment/web web ghcr.io/acme/web:1 a checkout 2",
		"prod/shop/Deployment/web web ghcr.io/acme/web:1 b checkout 1",
		"prod/shop/Pod/alone sh busybox - - 1",
		"prod/shop/Pod/static etcd etcd:3 - - 1")
	if r := st.Running; r == nil || r.Pods != 8 || r.Workloads != 3 || r.Images != 5 || r.NoTenant != 1 || r.Reason != "" || st.Reason != "" {
		t.Errorf("the status: %+v", r)
	}
	if f.s.running["tools"][0].TenantID != f.s.tenants["shop"].ID {
		t.Error("another tenant's")
	}
	// The label of the namespace is for what has none of its own.
	f.s.apps["shop/storefront"] = true
	f.c.namespaces["shop"] = map[string]string{ApplicationLabel: "storefront"}
	f.c.pods = []Pod{podOf("shop", "alone", "", "", Container{"sh", "busybox", ""}), podOf("shop", "web-1-x", "ReplicaSet", "web-1", web)}
	f.look()
	f.wantRuns("a label on the namespace",
		"prod/shop/Deployment/web web ghcr.io/acme/web:1 a checkout 1",
		"prod/shop/Pod/alone sh busybox - storefront 1")
}

// What cannot be read says why, and leaves what is known as it is.
func TestRunning_NotAllOfThem(t *testing.T) {
	f := newFixture(t)
	f.spec.RunningImages = true
	f.c.pods = []Pod{podOf("shop", "a", "", "", Container{"a", "a:1", ""})}
	f.look()
	kept := f.runs()
	for name, tc := range map[string]struct {
		set    func()
		reason string
	}{
		"forbidden": {func() { f.c.podErr = fmt.Errorf("%w: pods", ErrForbidden) }, "Forbidden"},
		"ended half-way": {func() {
			f.c.pods, f.c.podErr = []Pod{podOf("shop", "first", "", "", Container{"a", "a:1", ""})}, errors.New("expired")
		}, "ReadFailed"},
		"an owner unknown": {func() {
			f.c.findErr["ReplicaSet"] = errors.New("timeout")
			f.c.pods = append(f.c.pods, podOf("shop", "b", "ReplicaSet", "web-1"))
		}, "ReadFailed"},
		"not stored": {func() { f.s.runErr = errors.New("down") }, "StoreError"},
	} {
		pods := f.c.pods
		tc.set()
		st := f.look()
		if st.Running == nil || st.Running.Reason != tc.reason || st.Running.Message == "" {
			t.Errorf("%s: %+v", name, st.Running)
		}
		if got := f.runs(); !slices.Equal(got, kept) {
			t.Errorf("%s: %v is left of %v", name, got, kept)
		}
		f.c.pods, f.c.podErr, f.s.runErr = pods, nil, nil
		delete(f.c.findErr, "ReplicaSet")
	}
	// An owner that the server may not read: the name is known.
	f.c.findErr["ReplicaSet"] = ErrForbidden
	f.c.pods = []Pod{podOf("shop", "b", "ReplicaSet", "web-1", Container{"b", "b:1", ""})}
	f.look()
	f.wantRuns("an owner that may not be read", "prod/shop/ReplicaSet/web-1 b b:1 - - 1")
}

// A source that stops reading the pods forgets them; one that never did asks nothing.
func TestRunning_SwitchedOff(t *testing.T) {
	f := newFixture(t)
	f.look()
	if _, saved := f.s.running["tools"]; saved || f.last.Running != nil {
		t.Fatal("the pods were read, and nobody asked")
	}
	f.spec.RunningImages = true
	f.c.pods = []Pod{podOf("shop", "a", "", "", Container{"a", "a:1", ""})}
	f.look()
	f.wantRuns("on", "prod/shop/Pod/a a a:1 - - 1")
	f.spec.RunningImages, f.s.runErr = false, errors.New("down")
	if st := f.look(); st.Running == nil {
		t.Error("it did not forget, and will not try again")
	}
	f.s.runErr = nil
	if st := f.look(); st.Running != nil {
		t.Errorf("the status still has %+v", st.Running)
	}
	f.wantRuns("off")
}
