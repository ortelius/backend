package releasesync

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
)

// Ended deployments are moved out of sync and cve_lifecycle into
// deployment_history, so reports of what is running no longer count them.
const (
	pairSyncsQuery = `
FOR s IN sync
	FILTER s.endpoint_name == @endpoint AND s.release_name == @release
	SORT DATE_TIMESTAMP(s.synced_at)
	RETURN UNSET(s, "_key", "_id", "_rev")
`
	pairLifecycleQuery = `
FOR l IN cve_lifecycle
	FILTER l.endpoint_name == @endpoint AND l.release_name == @release
	RETURN UNSET(l, "_key", "_id", "_rev")
`
	removeSyncsQuery = `
FOR s IN sync
	FILTER s.endpoint_name == @endpoint AND s.release_name == @release
	REMOVE s IN sync
`
	removeLifecycleQuery = `
FOR l IN cve_lifecycle
	FILTER l.endpoint_name == @endpoint AND l.release_name == @release
	REMOVE l IN cve_lifecycle
`
)

// HistoryCollection is created on first use rather than at startup, so a
// backend with read-only database access still starts.
const HistoryCollection = "deployment_history"

func historyCollection(ctx context.Context, db database.DBConnection) (arangodb.Collection, error) {
	exists, err := db.Database.CollectionExists(ctx, HistoryCollection)
	if err != nil {
		return nil, err
	}
	if exists {
		return db.Database.GetCollection(ctx, HistoryCollection, nil)
	}
	return db.Database.CreateCollectionV2(ctx, HistoryCollection, nil)
}

// OwnerQuery reads the organization an endpoint belongs to. It is set on the
// endpoint document by an administrator; syncs cannot set it.
const ownerQuery = `
FOR e IN endpoint
	FILTER e.name == @endpoint AND e.owner_org != null
	LIMIT 1
	RETURN { owner_org: e.owner_org }
`

// MayEnd reports whether the user may end a deployment: their organization owns
// the endpoint, or they or their organization added every record of it by hand.
// ownerOrg is empty for an endpoint nobody owns.
func MayEnd(syncs []map[string]interface{}, ownerOrg string, by Author) bool {
	if ownerOrg != "" && slices.Contains(by.Orgs, ownerOrg) {
		return len(syncs) > 0
	}
	for _, s := range syncs {
		if user, _ := s["added_by"].(string); user != "" && user == by.User {
			continue
		}
		orgs, _ := s["added_by_orgs"].([]interface{})
		if !slices.ContainsFunc(orgs, func(org interface{}) bool {
			name, _ := org.(string)
			return slices.Contains(by.Orgs, name)
		}) {
			return false
		}
	}
	return len(syncs) > 0
}

func documents(ctx context.Context, db database.DBConnection, aql string, vars map[string]interface{}) ([]map[string]interface{}, error) {
	cursor, err := db.Database.Query(ctx, aql, &arangodb.QueryOptions{BindVars: vars})
	if err != nil {
		return nil, err
	}
	defer cursor.Close()
	out := []map[string]interface{}{}
	for cursor.HasMore() {
		var doc map[string]interface{}
		if _, err := cursor.ReadDocument(ctx, &doc); err != nil {
			return nil, err
		}
		out = append(out, doc)
	}
	return out, nil
}

// EndDeployment records that a release no longer runs on an endpoint, keeping
// what was known about it in deployment_history.
func EndDeployment(ctx context.Context, db database.DBConnection, endpointName, releaseName string, by Author) error {
	vars := map[string]interface{}{"endpoint": endpointName, "release": releaseName}
	syncs, err := documents(ctx, db, pairSyncsQuery, vars)
	if err != nil {
		return err
	}
	owners, err := documents(ctx, db, ownerQuery, map[string]interface{}{"endpoint": endpointName})
	if err != nil {
		return err
	}
	ownerOrg := ""
	if len(owners) > 0 {
		ownerOrg, _ = owners[0]["owner_org"].(string)
	}
	if !MayEnd(syncs, ownerOrg, by) {
		return fmt.Errorf("only your organization's endpoints, or deployments you added, can be removed")
	}
	lifecycle, err := documents(ctx, db, pairLifecycleQuery, vars)
	if err != nil {
		return err
	}

	// History is saved before anything is removed, so a failure loses nothing.
	history, err := historyCollection(ctx, db)
	if err != nil {
		return fmt.Errorf("could not save deployment history: %w", err)
	}
	if _, err := history.CreateDocument(ctx, map[string]interface{}{
		"objtype":         "DeploymentHistory",
		"endpoint_name":   endpointName,
		"release_name":    releaseName,
		"release_version": syncs[len(syncs)-1]["release_version"],
		"deployed_at":     syncs[0]["synced_at"],
		"ended_at":        time.Now().UTC().Format(time.RFC3339),
		"ended_by":        by.User,
		"ended_by_orgs":   by.Orgs,
		"syncs":           syncs,
		"lifecycle":       lifecycle,
	}); err != nil {
		return err
	}
	for _, aql := range []string{removeSyncsQuery, removeLifecycleQuery} {
		cursor, err := db.Database.Query(ctx, aql, &arangodb.QueryOptions{BindVars: vars})
		if err != nil {
			return err
		}
		cursor.Close()
	}
	return database.RefreshReleaseStats(ctx, db.Database, releaseName)
}
