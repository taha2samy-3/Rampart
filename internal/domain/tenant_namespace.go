package domain

import (
	"fmt"
	"regexp"
	"strings"
)

var dns1123LabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// reservedTenantNamespaces lists Kubernetes system and common platform namespaces
// that a Tenant resource may never claim or bind Rampart's secret-reader role in.
// Note: "default" is intentionally allowed unless it is Rampart's own namespace,
// because deploy/compose/resources/default-resources.yaml and single-tenant setups bind it.
var reservedTenantNamespaces = map[string]bool{
	"kube-system":          true,
	"kube-public":          true,
	"kube-node-lease":      true,
	"cert-manager":         true,
	"cnpg-system":          true,
	"ingress-nginx":        true,
	"envoy-gateway-system": true,
	"local-path-storage":   true,
	"rampart-system":       true,
}

// ValidateTenantNamespace checks whether ns is a safe namespace name for a Tenant
// to claim. ownNamespace is the namespace Rampart itself runs in (when known).
func ValidateTenantNamespace(ns, ownNamespace string) error {
	name := strings.TrimSpace(ns)
	if name == "" || name != ns || !dns1123LabelRe.MatchString(name) {
		return fmt.Errorf("namespace %q is not a valid DNS-1123 label", ns)
	}
	if reservedTenantNamespaces[name] {
		return fmt.Errorf("namespace %q is reserved and cannot be claimed by a tenant", ns)
	}
	if own := strings.TrimSpace(ownNamespace); own != "" && name == own {
		return fmt.Errorf("namespace %q is Rampart's own namespace and cannot be claimed by a tenant", ns)
	}
	return nil
}
