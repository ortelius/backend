package products

import (
	"slices"
	"testing"

	"github.com/ortelius/ortelius/v12/model"
)

func TestFavoritesWith(t *testing.T) {
	user := &model.User{Orgs: []string{"mine"}, FavoriteOrgs: []string{"golang"}}
	for _, org := range []string{"", "mine", "golang"} {
		if _, changed := favoritesWith(user, org); changed {
			t.Errorf("%q should not change the list", org)
		}
	}
	got, changed := favoritesWith(user, "hapijs")
	if !changed || !slices.Equal(got, []string{"golang", "hapijs"}) {
		t.Fatalf("got %v %v", got, changed)
	}
}
