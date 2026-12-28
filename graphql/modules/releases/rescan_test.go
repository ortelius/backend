package releases

import (
	"testing"

	"github.com/ortelius/ortelius/v12/model"
)

func TestMayRescan(t *testing.T) {
	user := &model.User{Orgs: []string{"Acme"}, FavoriteOrgs: []string{"golang"}}
	for org, want := range map[string][2]bool{
		"acme": {true, true}, "golang": {false, true}, "other": {false, false},
	} {
		member, allowed := mayRescan(user, org)
		if member != want[0] || allowed != want[1] {
			t.Errorf("%s: got %v %v", org, member, allowed)
		}
	}
}
