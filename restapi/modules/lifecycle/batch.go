package lifecycle

import (
	"context"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
)

// RecordedCVE is a lifecycle record already on the endpoint.
type RecordedCVE struct {
	Key     string    `json:"key"`
	CVEID   string    `json:"cve_id"`
	Package string    `json:"package"`
	Root    time.Time `json:"root"`
}

const sameVersionQuery = `
FOR r IN cve_lifecycle
	FILTER r.endpoint_name == @endpoint AND r.release_name == @release AND r.introduced_version == @version
	RETURN { key: r._key, cve_id: r.cve_id, package: r.package,
		root: r.root_introduced_at != null ? r.root_introduced_at : r.introduced_at }
`

const previousVersionQuery = `
LET previous = FIRST(
	FOR s IN sync
		FILTER s.release_name == @release AND s.endpoint_name == @endpoint
		FILTER DATE_TIMESTAMP(s.synced_at) < DATE_TIMESTAMP(@now)
		SORT s.synced_at DESC
		LIMIT 1
		RETURN s.release_version
)
FOR r IN cve_lifecycle
	FILTER r.endpoint_name == @endpoint AND r.release_name == @release AND r.introduced_version == previous
	RETURN { key: r._key, cve_id: r.cve_id, package: r.package,
		root: r.root_introduced_at != null ? r.root_introduced_at : r.introduced_at }
`

// planRecords splits a deployed version's CVEs into records to insert and
// records to reopen. built is zero when the release has no build date.
func planRecords(endpointName, releaseName, releaseVersion string, cves []CVEInfo,
	same, previous []RecordedCVE, built, introducedAt, now time.Time) (inserts, updates []map[string]interface{}) {

	id := func(cve, pkg string) string { return cve + "\x00" + pkg }
	existing, earlier := map[string]RecordedCVE{}, map[string]time.Time{}
	for _, r := range same {
		existing[id(r.CVEID, r.Package)] = r
	}
	for _, r := range previous {
		earlier[id(r.CVEID, r.Package)] = r.Root
	}
	// The earlier of two times, ignoring one that is unknown.
	first := func(t, other time.Time) time.Time {
		if !other.IsZero() && other.Before(t) {
			return other
		}
		return t
	}

	seen := map[string]bool{}
	for _, cve := range cves {
		key := id(cve.CVEID, cve.Package)
		if seen[key] {
			continue
		}
		seen[key] = true

		if r, ok := existing[key]; ok {
			root := first(r.Root, built)
			updates = append(updates, map[string]interface{}{
				"_key": r.Key, "updated_at": now, "is_remediated": false, "remediated_at": nil,
				"remediation_status": nil, "remediation_notes": nil, "root_introduced_at": root,
				"disclosed_after_deployment": !cve.Published.IsZero() && cve.Published.After(root),
			})
			continue
		}
		root := first(first(introducedAt, built), earlier[key])
		inserts = append(inserts, map[string]interface{}{
			"cve_id": cve.CVEID, "endpoint_name": endpointName, "release_name": releaseName,
			"package": cve.Package, "severity_rating": cve.SeverityRating, "severity_score": cve.SeverityScore,
			"introduced_at": introducedAt, "root_introduced_at": root, "introduced_version": releaseVersion,
			"remediated_at": nil, "remediated_version": nil, "days_to_remediate": nil, "is_remediated": false,
			"disclosed_after_deployment": !cve.Published.IsZero() && cve.Published.After(root),
			"published":                  cve.Published, "objtype": "CVELifecycleEvent",
			"created_at": now, "updated_at": now,
		})
	}
	return inserts, updates
}

// CreateOrUpdateLifecycleRecords does what CreateOrUpdateLifecycleRecord does
// for every CVE of a release version, in a few queries instead of several each.
func CreateOrUpdateLifecycleRecords(ctx context.Context, db database.DBConnection,
	endpointName, releaseName, releaseVersion string, cves []CVEInfo, introducedAt time.Time) error {

	if len(cves) == 0 {
		return nil
	}
	read := func(aql string, vars map[string]interface{}) ([]RecordedCVE, error) {
		cursor, err := db.Database.Query(ctx, aql, &arangodb.QueryOptions{BindVars: vars})
		if err != nil {
			return nil, err
		}
		defer cursor.Close()
		out := []RecordedCVE{}
		for cursor.HasMore() {
			var r RecordedCVE
			if _, err := cursor.ReadDocument(ctx, &r); err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, nil
	}
	same, err := read(sameVersionQuery, map[string]interface{}{"endpoint": endpointName, "release": releaseName, "version": releaseVersion})
	if err != nil {
		return err
	}
	previous, err := read(previousVersionQuery, map[string]interface{}{"endpoint": endpointName, "release": releaseName, "now": introducedAt})
	if err != nil {
		return err
	}
	// The fallback is the deployment time, so an equal result means no earlier build date.
	built := resolveBuildDate(ctx, db, releaseName, releaseVersion, introducedAt)

	inserts, updates := planRecords(endpointName, releaseName, releaseVersion, cves, same, previous, built, introducedAt, time.Now().UTC())
	for aql, docs := range map[string][]map[string]interface{}{
		`FOR d IN @docs INSERT d INTO cve_lifecycle`: inserts,
		`FOR d IN @docs UPDATE d IN cve_lifecycle`:   updates,
	} {
		if len(docs) == 0 {
			continue
		}
		cursor, err := db.Database.Query(ctx, aql, &arangodb.QueryOptions{BindVars: map[string]interface{}{"docs": docs}})
		if err != nil {
			return err
		}
		cursor.Close()
	}
	return nil
}
