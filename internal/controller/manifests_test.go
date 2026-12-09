package controller

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"sigs.k8s.io/yaml"
)

// readDocs splits a multi-document YAML file into generic objects.
func readDocs(t *testing.T, path string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, doc := range bytes.Split(raw, []byte("\n---")) {
		var m map[string]any
		if err := yaml.Unmarshal(doc, &m); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if len(m) > 0 {
			out = append(out, m)
		}
	}
	return out
}

// TestDeployManifestsNamespaces guards `kubectl apply -k config/deploy`:
// a kustomization-level namespace would be stamped onto the cluster-scoped
// GatewayClass (kustomize does not know the CRD), so namespaced objects must
// declare their namespace themselves and cluster-scoped ones must not.
func TestDeployManifestsNamespaces(t *testing.T) {
	root := "../../config"
	k := readDocs(t, filepath.Join(root, "deploy", "kustomization.yaml"))[0]
	if _, ok := k["namespace"]; ok {
		t.Fatal("config/deploy/kustomization.yaml must not set namespace: (breaks cluster-scoped GatewayClass)")
	}
	clusterScoped := map[string]bool{
		"Namespace": true, "GatewayClass": true, "ClusterRole": true,
		"ClusterRoleBinding": true, "CustomResourceDefinition": true,
	}
	files, _ := filepath.Glob(filepath.Join(root, "deploy", "*.yaml"))
	rbac, _ := filepath.Glob(filepath.Join(root, "rbac", "*.yaml"))
	for _, f := range append(files, rbac...) {
		if filepath.Base(f) == "kustomization.yaml" {
			continue
		}
		for _, obj := range readDocs(t, f) {
			kind, _ := obj["kind"].(string)
			md, _ := obj["metadata"].(map[string]any)
			ns, hasNS := md["namespace"]
			switch {
			case clusterScoped[kind] && hasNS:
				t.Errorf("%s: cluster-scoped %s has namespace %v", f, kind, ns)
			case !clusterScoped[kind] && ns != "exon-system":
				t.Errorf("%s: namespaced %s must declare namespace exon-system, got %v", f, kind, ns)
			}
		}
	}
}
