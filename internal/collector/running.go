package collector

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// Pod is what is read of a pod: whose it is, and what it runs.
type Pod struct {
	Object
	Containers []Container
}

// Container is one that a node has started. Image is what the pod names, ImageID what the node pulled for it.
type Container struct{ Name, Image, ImageID string }

// runningImages looks at the pods, and keeps which workload runs which image. All of them or nothing: a part of the list would look like
// workloads that are gone.
func (l *look) runningImages(ctx context.Context) *domain.ClusterRunningStatus {
	st := &domain.ClusterRunningStatus{}
	type key struct {
		tenant                       uuid.UUID
		workload, container, ref, id string
	}
	found := map[key]*domain.RunningImage{}
	workloads := map[string]bool{}
	err := l.Cluster.Pods(ctx, func(p Pod) error {
		st.Pods++
		t := l.tenants[p.Namespace]
		if t == nil {
			st.NoTenant++
			return nil
		}
		w, labels := domain.Workload{Cluster: l.spec.Cluster, Namespace: p.Namespace, APIVersion: "v1", Kind: "Pod", Name: p.Name}, p.Labels
		if o, ok := ownerOf(p.Object); ok && (o.Kind != "Node" || o.APIVersion != "v1") {
			var err error
			w, labels, err = l.climb(ctx, domain.Workload{Cluster: l.spec.Cluster, Namespace: p.Namespace, APIVersion: o.APIVersion, Kind: o.Kind, Name: o.Name})
			if errors.Is(err, ErrGone) {
				return nil // its owner is deleted, and it is about to be
			}
			if err != nil {
				return err
			}
		}
		app, err := l.application(ctx, t, firstOf(labels[ApplicationLabel], l.namespaces[p.Namespace][ApplicationLabel]))
		if err != nil {
			return err
		}
		for _, c := range p.Containers {
			digest, ref := domain.ManifestDigest(c.ImageID), strings.TrimSpace(c.Image)
			if ref == "" {
				continue
			}
			k := key{t.ID, w.Key(), c.Name, ref, digest}
			if found[k] == nil {
				found[k] = &domain.RunningImage{TenantID: t.ID, Workload: w, Container: c.Name, Reference: ref, Digest: digest, Application: app}
				workloads[t.ID.String()+"/"+w.Key()] = true
			}
			found[k].Pods++
		}
		return nil
	})
	if err != nil {
		st.Reason, st.Message = reasonOf(err), "the pods cannot be read; what was seen before stays: "+err.Error()
		l.Log.Warn("cluster reports: reading the pods", "source", l.name, "err", err)
		return st
	}
	images := slices.SortedFunc(maps.Values(found), func(a, b *domain.RunningImage) int {
		return cmp.Or(strings.Compare(a.Workload.Key(), b.Workload.Key()), strings.Compare(a.Container, b.Container), strings.Compare(a.Digest, b.Digest))
	})
	st.Workloads, st.Images = len(workloads), len(images)
	if err := l.Store.SaveRunningImages(ctx, l.name, images); err != nil {
		st.Reason, st.Message = "StoreError", "what runs could not be kept; it is tried again"
		l.Log.Error("cluster reports: keeping what runs", "source", l.name, "err", err)
	}
	return st
}
