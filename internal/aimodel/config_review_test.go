package aimodel

import "testing"

// With the primary target unresolved, advertised models default their
// owned_by to the first target that resolved, not the dropped one.
func TestAdvertisedOwnerFirstResolvedTarget(t *testing.T) {
	spec := PolicySpec{Routes: []RouteSpec{{Name: "m", Match: MatchSpec{Model: "m-1"},
		AdvertisedModels: []AdvertisedModelSpec{{ID: "m-1-alias"}},
		Targets:          []TargetSpec{tgt("gone", "missing-one"), tgt("deepseek", "deepseek")}}}}
	c, err := spec.Build("ns/p", resolver)
	if err != nil {
		t.Fatal(err)
	}
	if a := c.Routes[0].Advertised; len(a) != 1 || a[0].OwnedBy != "deepseek" {
		t.Fatalf("advertised %+v", a)
	}
	spec.Routes[0].AdvertisedModels = nil
	if c, err = spec.Build("ns/p", resolver); err != nil {
		t.Fatal(err)
	}
	if a := c.Routes[0].Advertised; len(a) != 1 || a[0].ID != "m-1" || a[0].OwnedBy != "deepseek" {
		t.Fatalf("implicit advertised %+v", a)
	}
}
