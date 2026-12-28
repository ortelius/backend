package products

import (
	"context"
	"log"
	"slices"

	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/restapi/modules/auth"
)

// Components added before organizations were monitored automatically are
// caught up once per product, marked by orgs_monitored, so an organization the
// user later stops monitoring is not added back.
const unmonitoredQuery = `
FOR p IN product
	FILTER p.userid == @userid AND p.orgs_monitored != true
	LET orgs = (
		FOR item IN (p.releases || [])
			LET org = FIRST(
				FOR rel IN release
					FILTER rel.name == item.name
					FILTER rel.is_public == true OR rel.org IN @userOrgs
					LIMIT 1
					RETURN rel.org
			)
			LET tracked = org != null ? null : FIRST(
				FOR t IN system_tracked_repos
					FILTER CONCAT(t.owner, "/", t.name) == item.name
					LIMIT 1
					RETURN t.owner
			)
			FILTER org != null OR tracked != null
			RETURN org != null ? org : tracked
	)
	RETURN { key: p._key, orgs: orgs }
`

const markMonitoredQuery = `
FOR p IN product
	FILTER p._key IN @keys
	UPDATE p WITH { orgs_monitored: true } IN product
`

type unmonitored struct {
	Key  string   `json:"key"`
	Orgs []string `json:"orgs"`
}

// MonitorExistingComponents adds the organizations of components already in the
// user's products to My Software and returns the monitored list. Failures are
// logged and leave the products to be tried again.
func MonitorExistingComponents(ctx context.Context, db database.DBConnection, user *model.User) []string {
	userOrgs := user.Orgs
	if userOrgs == nil {
		userOrgs = []string{}
	}
	pending, err := query[unmonitored](ctx, db, unmonitoredQuery, map[string]interface{}{
		"userid": user.Key, "userOrgs": userOrgs,
	})
	if err != nil {
		log.Printf("could not read product organizations for %s: %v", user.Username, err)
		return user.FavoriteOrgs
	}
	if len(pending) == 0 {
		return user.FavoriteOrgs
	}

	updated, keys, changed := *user, []string{}, false
	for _, p := range pending {
		keys = append(keys, p.Key)
		for _, org := range p.Orgs {
			if favorites, added := favoritesWith(&updated, org); added {
				updated.FavoriteOrgs, changed = favorites, true
			}
		}
	}
	if changed {
		if err := auth.SaveFavoriteOrgs(ctx, db, user.Username, updated.FavoriteOrgs); err != nil {
			log.Printf("could not add product organizations to My Software for %s: %v", user.Username, err)
			return user.FavoriteOrgs
		}
	}
	markMonitored(ctx, db, keys)
	return updated.FavoriteOrgs
}

func markMonitored(ctx context.Context, db database.DBConnection, keys []string) {
	if _, err := query[string](ctx, db, markMonitoredQuery, map[string]interface{}{"keys": keys}); err != nil {
		log.Printf("could not mark products as monitored: %v", err)
	}
}

// favoritesWith returns the monitored organizations with org added, and false
// when nothing changes: no organization, already monitored, or one of the
// user's own, which My Software always shows.
func favoritesWith(user *model.User, org string) ([]string, bool) {
	if org == "" || slices.Contains(user.Orgs, org) || slices.Contains(user.FavoriteOrgs, org) {
		return user.FavoriteOrgs, false
	}
	return append(slices.Clone(user.FavoriteOrgs), org), true
}

// monitorOrg adds a component's organization to the user's My Software. The
// component is already in the product by now, so a failure is only logged.
func monitorOrg(ctx context.Context, db database.DBConnection, user *model.User, org string) {
	favorites, changed := favoritesWith(user, org)
	if !changed {
		return
	}
	if err := auth.SaveFavoriteOrgs(ctx, db, user.Username, favorites); err != nil {
		log.Printf("could not add %s to My Software for %s: %v", org, user.Username, err)
	}
}
