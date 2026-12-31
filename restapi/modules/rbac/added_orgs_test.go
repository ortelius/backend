package rbac

import (
	"slices"
	"testing"
)

func TestAddedOrgs(t *testing.T) {
	got := addedOrgs([]string{"Ortelius", "ossf"}, []string{"ossf", "ortelius", "openvex", "openvex"})
	if want := []string{"openvex"}; !slices.Equal(got, want) {
		t.Errorf("addedOrgs = %q, want %q", got, want)
	}
}
