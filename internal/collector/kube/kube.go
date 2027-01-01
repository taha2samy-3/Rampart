// Package kube is the cluster the collector reads, through the Kubernetes API. It only gets and lists.
package kube

import (
	"context"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/restmapper"

	"rampart/internal/collector"
	"rampart/internal/domain"
)

// pageSize is how many objects one answer of a list holds.
const pageSize = 500

var namespaces = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}

// Cluster implements collector.Cluster.
type Cluster struct {
	meta    metadata.Interface
	objects dynamic.Interface
	kinds   *restmapper.DeferredDiscoveryRESTMapper
}

var _ collector.Cluster = (*Cluster)(nil)

// New reads the cluster of cfg.
func New(cfg *rest.Config) (*Cluster, error) {
	cfg = rest.CopyConfig(cfg)
	// Enough for the first look at a large cluster, and little enough not to be felt by it; the server's own fairness bounds it too.
	cfg.QPS, cfg.Burst, cfg.Timeout = 20, 40, time.Minute
	cfg.UserAgent = "rampart-collector"
	m, err := metadata.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	d, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	disc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Cluster{meta: m, objects: d, kinds: restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(disc))}, nil
}

// Namespaces implements collector.Cluster. The identity of a cluster is the UID of its kube-system namespace, which is never deleted.
func (c *Cluster) Namespaces(ctx context.Context) (map[string]map[string]string, string, error) {
	c.kinds.Reset() // a look begins: the kinds of the cluster are asked for again
	list, err := c.list(ctx, namespaces)
	if err != nil {
		return nil, "", err
	}
	out, identity := make(map[string]map[string]string, len(list)), ""
	for _, ns := range list {
		out[ns.Name] = ns.Labels
		if ns.Name == metav1.NamespaceSystem {
			identity = ns.UID
		}
	}
	if identity == "" {
		return nil, "", fmt.Errorf("the namespace %s is not in the list, so the cluster cannot be told from another", metav1.NamespaceSystem)
	}
	return out, identity, nil
}

// List implements collector.Cluster.
func (c *Cluster) List(ctx context.Context, r collector.Resource) ([]collector.Object, error) {
	return c.list(ctx, gvr(r))
}

func gvr(r collector.Resource) schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: r.Group, Version: r.Version, Resource: r.Name}
}

// list gives all or an error: a part of the list would look like reports that are gone.
func (c *Cluster) list(ctx context.Context, r schema.GroupVersionResource) ([]collector.Object, error) {
	var out []collector.Object
	opts := metav1.ListOptions{Limit: pageSize}
	for {
		page, err := c.meta.Resource(r).List(ctx, opts)
		if apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%w: %s", collector.ErrNotServed, r.GroupResource())
		}
		if err != nil {
			return nil, refused(err)
		}
		for i := range page.Items {
			out = append(out, object(&page.Items[i]))
		}
		if opts.Continue = page.Continue; opts.Continue == "" {
			return out, nil
		}
	}
}

// Get implements collector.Cluster.
func (c *Cluster) Get(ctx context.Context, r collector.Resource, namespace, name string) (map[string]any, error) {
	u, err := c.objects.Resource(gvr(r)).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, missing(err)
	}
	return u.Object, nil
}

// pod is what is decoded of a pod. The converter reads a field by its tag only.
type pod struct {
	metav1.ObjectMeta `json:"metadata"`
	Spec              struct {
		Containers []container `json:"containers"`
	} `json:"spec"`
	Status struct {
		ContainerStatuses []container `json:"containerStatuses"`
	} `json:"status"`
}

type container struct {
	Name    string `json:"name"`
	Image   string `json:"image"`
	ImageID string `json:"imageID"`
	State   struct {
		Running *struct{} `json:"running"`
	} `json:"state"`
}

// Pods implements collector.Cluster. A container without an imageID has not started. Init containers have ended.
func (c *Cluster) Pods(ctx context.Context, each func(collector.Pod) error) error {
	opts := metav1.ListOptions{Limit: pageSize}
	for {
		page, err := c.objects.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).List(ctx, opts)
		if err != nil {
			return refused(err)
		}
		for i := range page.Items {
			var p pod
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(page.Items[i].Object, &p); err != nil {
				return fmt.Errorf("pod %s/%s: %w", page.Items[i].GetNamespace(), page.Items[i].GetName(), err)
			}
			named := map[string]string{}
			for _, k := range p.Spec.Containers {
				named[k.Name] = k.Image
			}
			out := collector.Pod{Object: object(&metav1.PartialObjectMetadata{ObjectMeta: p.ObjectMeta})}
			for _, k := range p.Status.ContainerStatuses {
				if k.ImageID != "" && k.State.Running != nil {
					image := named[k.Name] // what the node says is another name of it, and sometimes only an id
					if image == "" {
						image = k.Image
					}
					out.Containers = append(out.Containers, collector.Container{Name: k.Name, Image: image, ImageID: k.ImageID})
				}
			}
			if err := each(out); err != nil {
				return err
			}
		}
		if opts.Continue = page.GetContinue(); opts.Continue == "" {
			return nil
		}
	}
}

// Find implements collector.Cluster.
func (c *Cluster) Find(ctx context.Context, w domain.Workload) (collector.Object, error) {
	gv, err := schema.ParseGroupVersion(w.APIVersion)
	if err != nil {
		return collector.Object{}, fmt.Errorf("%w: %w", collector.ErrNotServed, err)
	}
	m, err := c.kinds.RESTMapping(schema.GroupKind{Group: gv.Group, Kind: w.Kind}, gv.Version)
	if meta.IsNoMatchError(err) {
		return collector.Object{}, fmt.Errorf("%w: %s of %s", collector.ErrNotServed, w.Kind, w.APIVersion)
	}
	if err != nil {
		return collector.Object{}, refused(err)
	}
	namespace := w.Namespace
	if m.Scope.Name() == meta.RESTScopeNameRoot {
		namespace = ""
	} else if namespace == "" { // an object of the cluster cannot be owned by one in a namespace
		return collector.Object{}, fmt.Errorf("%w: %s %s is in a namespace, and its owner names none", collector.ErrNotServed, w.Kind, w.Name)
	}
	o, err := c.meta.Resource(m.Resource).Namespace(namespace).Get(ctx, w.Name, metav1.GetOptions{})
	if err != nil {
		return collector.Object{}, missing(err)
	}
	return object(o), nil
}

func object(o *metav1.PartialObjectMetadata) collector.Object {
	out := collector.Object{Namespace: o.Namespace, Name: o.Name, UID: string(o.UID), Version: o.ResourceVersion, Labels: o.Labels}
	for _, w := range o.OwnerReferences {
		out.Owners = append(out.Owners, collector.Owner{APIVersion: w.APIVersion, Kind: w.Kind, Name: w.Name, Controller: w.Controller != nil && *w.Controller})
	}
	return out
}

func missing(err error) error {
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("%w: %w", collector.ErrGone, err)
	}
	return refused(err)
}

func refused(err error) error {
	if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
		return fmt.Errorf("%w: %w", collector.ErrForbidden, err)
	}
	return err
}
