package products

import (
	"testing"

	"github.com/ortelius/ortelius/v12/model"
)

func TestWithMember(t *testing.T) {
	start := []model.ProductMember{{Username: "ann", Role: "viewer"}, {Username: "bo", Role: "editor"}}
	changed := withMember(start, "ann", "owner")
	if len(changed) != 2 || changed[1] != (model.ProductMember{Username: "ann", Role: "owner"}) {
		t.Errorf("change = %v", changed)
	}
	if removed := withMember(start, "bo", ""); len(removed) != 1 || removed[0].Username != "ann" {
		t.Errorf("remove = %v", removed)
	}
	if start[0].Username != "ann" || start[1].Username != "bo" {
		t.Errorf("input was modified: %v", start)
	}
}
