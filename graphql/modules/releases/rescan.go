package releases

import (
	"context"
	"fmt"
	"strings"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/graphql-go/graphql"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/restapi/modules/auth"
	"github.com/ortelius/ortelius/v12/restapi/modules/github"
)

// The repositories of an organization that the scanner is set up to scan.
// Private ones are only included for members.
const orgScanReposQuery = `
LET org = LOWER(@org)
LET system = (
	FOR t IN system_tracked_repos
		FILTER LOWER(t.owner) == org
		RETURN CONCAT(t.owner, "/", t.name)
)
LET tracked = (
	FOR o IN orgs
		FILTER LOWER(o.name) == org
		FOR t IN (o.tracked_repos || [])
			FILTER @member OR t.private != true
			RETURN CONCAT(t.owner, "/", t.name)
)
LET installed = (
	FOR u IN users
		FILTER @member
		FOR repo IN (u.github_scanned_repos || [])
			FILTER STARTS_WITH(LOWER(repo), CONCAT(org, "/"))
			RETURN repo
)
FOR repo IN UNION_DISTINCT(system, tracked, installed)
	RETURN repo
`

// Dropping a failure makes the next run try the repository again, without
// waiting out the retry delay.
const clearScanFailuresQuery = `
LET wanted = (FOR r IN @repos RETURN LOWER(r))
FOR m IN metadata
	FILTER m.type == "scan_status" AND m.status == "failed"
	FILTER LOWER(CONCAT(m.owner, "/", m.name)) IN wanted
	REMOVE m IN metadata
`

// mayRescan reports whether the user is a member of the organization, and
// whether they may ask for it to be rescanned at all.
func mayRescan(user *model.User, org string) (member, allowed bool) {
	has := func(list []string) bool {
		for _, name := range list {
			if strings.EqualFold(name, org) {
				return true
			}
		}
		return false
	}
	member = has(user.Orgs)
	return member, member || has(user.FavoriteOrgs)
}

// rescanOrg makes the next scanner run look at the organization's repositories
// afresh and returns how many there are.
func rescanOrg(ctx context.Context, db database.DBConnection, org string) (int, error) {
	username := ""
	if ctx != nil {
		username, _ = ctx.Value(auth.UserKey).(string)
	}
	if username == "" {
		return 0, fmt.Errorf("authentication required")
	}
	user, err := auth.LoadUserByUsername(ctx, db, username)
	if err != nil {
		return 0, fmt.Errorf("failed to load user: %w", err)
	}
	member, allowed := mayRescan(user, org)
	if !allowed {
		return 0, fmt.Errorf("add %s to My Software before rescanning it", org)
	}

	cursor, err := db.Database.Query(ctx, orgScanReposQuery, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"org": org, "member": member},
	})
	if err != nil {
		return 0, err
	}
	defer cursor.Close()
	repos := []string{}
	for cursor.HasMore() {
		var repo string
		if _, err := cursor.ReadDocument(ctx, &repo); err != nil {
			return 0, err
		}
		repos = append(repos, repo)
	}
	if len(repos) == 0 {
		return 0, fmt.Errorf("no repositories of %s are set up for scanning", org)
	}

	if err := github.ResetReleaseWatermarks(ctx, db, repos); err != nil {
		return 0, err
	}
	cleared, err := db.Database.Query(ctx, clearScanFailuresQuery, &arangodb.QueryOptions{
		BindVars: map[string]interface{}{"repos": repos},
	})
	if err != nil {
		return 0, err
	}
	cleared.Close()
	return len(repos), nil
}

// GetMutationFields returns the release mutations to be mounted in the root schema.
func GetMutationFields(db database.DBConnection) graphql.Fields {
	return graphql.Fields{
		"rescanOrg": &graphql.Field{
			Type: graphql.Int, // repositories queued
			Args: graphql.FieldConfigArgument{"org": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				org, _ := p.Args["org"].(string)
				return rescanOrg(p.Context, db, org)
			},
		},
	}
}
