package controller

import (
	"testing"

	"github.com/mordor-forge/exon/api/v1alpha1"
	"github.com/mordor-forge/exon/internal/aimodel"
)

// An explicit failoverOnStatus: [] disables status failover; it must
// survive the CRD-to-aimodel conversion instead of collapsing to the
// default list. Unset stays unset.
func TestSpecIntoKeepsEmptyFailoverOnStatus(t *testing.T) {
	for _, tc := range []struct {
		in      []int32
		wantNil bool
	}{{[]int32{}, false}, {nil, true}} {
		var spec aimodel.PolicySpec
		if err := specInto(v1alpha1.ModelRouterPolicySpec{FailoverOnStatus: tc.in}, &spec); err != nil {
			t.Fatal(err)
		}
		if (spec.FailoverOnStatus == nil) != tc.wantNil || len(spec.FailoverOnStatus) != 0 {
			t.Errorf("in %#v: got %#v", tc.in, spec.FailoverOnStatus)
		}
	}
}
