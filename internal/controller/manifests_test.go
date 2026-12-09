package controller

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	"sigs.k8s.io/yaml"

	"github.com/mordor-forge/exon/api/v1alpha1"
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

// TestDeployGOMEMLIMIT keeps GOMEMLIMIT a literal the Go runtime accepts
// (a Kubernetes suffix such as "Mi" is not) and below limits.memory, so the
// GC has headroom before the OOM killer.
func TestDeployGOMEMLIMIT(t *testing.T) {
	var d appsv1.Deployment
	raw, err := os.ReadFile("../../config/deploy/deployment.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	c := d.Spec.Template.Spec.Containers[0]
	limit := c.Resources.Limits.Memory().Value()
	var val string
	for _, e := range c.Env {
		if e.Name == "GOMEMLIMIT" {
			if e.ValueFrom != nil {
				t.Fatal("GOMEMLIMIT must be a literal, not valueFrom (100% of the limit leaves no headroom)")
			}
			val = e.Value
		}
	}
	m := regexp.MustCompile(`^([0-9]+)(B|KiB|MiB|GiB)?$`).FindStringSubmatch(val)
	if m == nil {
		t.Fatalf("GOMEMLIMIT=%q is not a Go runtime size (use B, KiB, MiB or GiB)", val)
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	n <<= map[string]uint{"": 0, "B": 0, "KiB": 10, "MiB": 20, "GiB": 30}[m[2]]
	if n >= limit || n < limit*3/4 {
		t.Fatalf("GOMEMLIMIT=%s (%d B) should sit between 75%% and 100%% of limits.memory (%d B)", val, n, limit)
	}
}

// TestDockerfileShipsOnlyExon: the runtime image carries the exon binary
// alone; exonctl is an offline tool.
func TestDockerfileShipsOnlyExon(t *testing.T) {
	raw, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	var copies []string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "COPY --from=build") {
			copies = append(copies, strings.TrimSpace(l))
		}
	}
	if len(copies) != 1 || copies[0] != "COPY --from=build /out/exon /exon" {
		t.Fatalf("runtime stage must copy only /exon, got %q", copies)
	}
	if strings.Contains(string(raw), "./cmd/...") {
		t.Fatal("build stage compiles every command; build ./cmd/exon only")
	}
}

// TestExamplesOverlayConsistency guards the k3s overlay: JSON-RPC error
// classification reads the body, so it needs Buffered streaming, and
// resources must stay inside the overlay (LoadRestrictionsRootOnly).
func TestExamplesOverlayConsistency(t *testing.T) {
	dir := "../../examples/k3s-tailscale-mcp-llm"
	for _, doc := range readDocs(t, filepath.Join(dir, "exon-policies.yaml")) {
		raw, err := yaml.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		var p v1alpha1.ExonPolicy
		if err := yaml.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		c := p.Spec.Classifier
		if c != nil && c.JSONRPCErrorAsErr != nil && *c.JSONRPCErrorAsErr &&
			(p.Spec.Streaming == nil || p.Spec.Streaming.Mode != "Buffered") {
			t.Errorf("%s: jsonRPCErrorAsErr needs streaming.mode: Buffered", p.Name)
		}
	}
	k := readDocs(t, filepath.Join(dir, "kustomization.yaml"))[0]
	res, _ := k["resources"].([]any)
	for _, r := range res {
		if s, _ := r.(string); strings.HasPrefix(s, "..") {
			t.Errorf("resource %q is outside the overlay root", s)
		}
	}
}

// TestRBACCoversCRDs keeps the ClusterRole in step with config/crd/bases:
// every exon CRD must be watchable and its status patchable, or the
// controller silently fails to reconcile a newly added kind in-cluster.
func TestRBACCoversCRDs(t *testing.T) {
	granted := map[string]map[string]bool{}
	for _, role := range readDocs(t, "../../config/rbac/cluster_role.yaml") {
		rules, _ := role["rules"].([]any)
		for _, r := range rules {
			rm, _ := r.(map[string]any)
			groups, _ := rm["apiGroups"].([]any)
			if len(groups) != 1 || groups[0] != v1alpha1.GroupVersion.Group {
				continue
			}
			res, _ := rm["resources"].([]any)
			verbs, _ := rm["verbs"].([]any)
			for _, x := range res {
				if granted[x.(string)] == nil {
					granted[x.(string)] = map[string]bool{}
				}
				for _, v := range verbs {
					granted[x.(string)][v.(string)] = true
				}
			}
		}
	}
	crds, _ := filepath.Glob("../../config/crd/bases/*.yaml")
	n := 0
	for _, f := range crds {
		for _, crd := range readDocs(t, f) {
			if crd["kind"] != "CustomResourceDefinition" {
				continue
			}
			n++
			spec, _ := crd["spec"].(map[string]any)
			names, _ := spec["names"].(map[string]any)
			plural, _ := names["plural"].(string)
			for _, v := range []string{"get", "list", "watch"} {
				if !granted[plural][v] {
					t.Errorf("ClusterRole lacks %s on %s", v, plural)
				}
			}
			if !granted[plural+"/status"]["patch"] {
				t.Errorf("ClusterRole lacks patch on %s/status", plural)
			}
		}
	}
	if n < 4 {
		t.Fatalf("found %d CRDs, want >= 4", n)
	}
}

// TestRBACSecretsReadOnly enforces that no shipped Role or ClusterRole
// grants write access to Secrets: credential pools refresh OAuth2 tokens
// in memory and only ever read Secrets (get/list/watch).
func TestRBACSecretsReadOnly(t *testing.T) {
	var files []string
	for _, dir := range []string{"../../config", "../../examples"} {
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
				files = append(files, p)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	readOnly := map[string]bool{"get": true, "list": true, "watch": true}
	roles := 0
	for _, f := range files {
		for _, doc := range readDocs(t, f) {
			if k := doc["kind"]; k != "Role" && k != "ClusterRole" {
				continue
			}
			roles++
			rules, _ := doc["rules"].([]any)
			for _, r := range rules {
				rm, _ := r.(map[string]any)
				groups, _ := rm["apiGroups"].([]any)
				core := false
				for _, g := range groups {
					core = core || g == "" || g == "*"
				}
				res, _ := rm["resources"].([]any)
				secrets := false
				for _, x := range res {
					secrets = secrets || x == "secrets" || x == "*"
				}
				if !core || !secrets {
					continue
				}
				verbs, _ := rm["verbs"].([]any)
				for _, v := range verbs {
					if s, _ := v.(string); !readOnly[s] {
						t.Errorf("%s: %s grants %q on secrets", f, doc["kind"], s)
					}
				}
			}
		}
	}
	if roles == 0 {
		t.Fatal("no Role or ClusterRole found under config/")
	}
}
