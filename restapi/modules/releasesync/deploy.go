package releasesync

import (
	"context"
	"fmt"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/restapi/modules/lifecycle"
)

// Author is who added or ended a deployment by hand.
type Author struct {
	User string
	Orgs []string
}

// RecordDeployment records that an existing release version is running on an
// endpoint, creating the endpoint if needed. It keeps the same records a sync
// does, and does nothing when the endpoint already runs that version.
func RecordDeployment(ctx context.Context, db database.DBConnection, endpointName, releaseName, version string, by Author) error {
	cursor, err := db.Database.Query(ctx, `FOR e IN endpoint FILTER e.name == @name LIMIT 1 RETURN 1`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"name": endpointName}})
	if err != nil {
		return err
	}
	exists := cursor.HasMore()
	cursor.Close()
	if !exists {
		endpoint := model.NewEndpoint()
		endpoint.Name = endpointName
		endpoint.EndpointType = model.EndpointTypeCluster
		endpoint.Environment = "production"
		endpoint.ParseAndSetNameComponents()
		if _, err := db.Collections["endpoint"].CreateDocument(ctx, endpoint); err != nil {
			return err
		}
	}

	current, err := getCurrentEndpointState(ctx, db, endpointName)
	if err != nil {
		return err
	}
	if current[releaseName] == version {
		return nil
	}

	syncedAt := time.Now()
	results := []ReleaseResult{{Name: releaseName, Version: version}}
	count, err := createSyncRecords(ctx, db, endpointName, map[string]string{releaseName: version}, syncedAt, results)
	if err != nil {
		return err
	}
	if count == 0 {
		return fmt.Errorf("could not record %s %s on %s", releaseName, version, endpointName)
	}
	// Marks the record as added by hand, which is what allows ending it later.
	mark, err := db.Database.Query(ctx, `UPDATE @key WITH { added_by: @user, added_by_orgs: @orgs } IN sync`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"key": results[0].SyncKey, "user": by.User, "orgs": by.Orgs}})
	if err != nil {
		return err
	}
	mark.Close()
	if err := database.RefreshReleaseStats(ctx, db.Database, releaseName); err != nil {
		return err
	}
	if err := lifecycle.SupersedeAllActiveCVEs(ctx, db, endpointName, releaseName, syncedAt); err != nil {
		return err
	}
	cves, err := getCVEsForRelease(ctx, db, releaseName, version)
	if err != nil {
		return err
	}
	return lifecycle.CreateOrUpdateLifecycleRecords(ctx, db, endpointName, releaseName, version, cves, syncedAt)
}
