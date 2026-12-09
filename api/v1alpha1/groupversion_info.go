// Package v1alpha1 contains the exon.mordor-forge.io/v1alpha1 API types:
// ExonPolicy (BPRG governance via Gateway API direct policy attachment) and
// ExternalBackend (off-cluster HTTPRoute backends).
//
// +kubebuilder:object:generate=true
// +groupName=exon.mordor-forge.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion is the API group and version of these types.
	GroupVersion = schema.GroupVersion{Group: "exon.mordor-forge.io", Version: "v1alpha1"}
	// SchemeBuilder registers the types with a runtime.Scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)
	// AddToScheme adds the types to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &ExonPolicy{}, &ExonPolicyList{}, &ExternalBackend{}, &ExternalBackendList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
