// Package products implements user-owned collections of releases spanning organizations.
package products

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/restapi/modules/auth"
)

// A release is visible when it is public or belongs to one of the user's orgs.
// The rule is applied when a release is added and again on every read, so a
// product stops exposing data once the user loses access.
const listQuery = `
FOR p IN product
	FILTER p.userid == @userid OR @username IN (p.members || [])[*].username
	SORT LOWER(p.name)
	RETURN {
		role: p.userid == @userid ? "owner" : FIRST(FOR m IN p.members FILTER m.username == @username RETURN m.role),
		key: p._key, name: p.name, description: p.description,
		release_count: LENGTH(p.releases), updated_at: p.updated_at
	}
`

const detailQuery = `
FOR p IN product
	FILTER p._key == @key AND p.userid == @userid
	LIMIT 1
	LET releases = (
		FOR item IN (p.releases || [])` + releaseSummary + `
	)
	RETURN {
		key: p._key, name: p.name, description: p.description,
		release_count: LENGTH(releases), updated_at: p.updated_at, releases: releases,
		role: @role
	}
`

// releaseSummary is the body of a loop over items of {name, version, org?}. It
// returns the summary card figures for the release each item refers to.
const releaseSummary = `
			LET r = FIRST(
				FOR rel IN release
					FILTER rel.name == item.name
					FILTER item.version == @latest OR rel.version == item.version
					FILTER item.org == null OR rel.org == item.org
					FILTER rel.is_public == true OR rel.org IN @userOrgs
					SORT rel.is_latest == true DESC, rel.version_major DESC, rel.version_minor DESC,
						rel.version_patch DESC, rel.builddate DESC, rel.version DESC
					LIMIT 1
					RETURN rel
			)
			LET severities = r == null ? [] : (
				FOR e IN release2cve
					FILTER e._from == r._id
					COLLECT cve = e.cve_id, package = e.package_purl
						AGGREGATE rating = MAX(e.severity_rating)
					RETURN UPPER(rating)
			)
			LET dependency_count = r == null ? 0 : LENGTH(
				FOR s IN release2sbom
					FILTER s._from == r._id
					LIMIT 1
					FOR edge IN sbom2purl
						FILTER edge._from == s._to
						COLLECT purl = edge.full_purl
						RETURN 1
			)
			// Open vulnerabilities published after this release was built.
			LET build_ts = r != null AND r.builddate != null AND DATE_TIMESTAMP(r.builddate) > DATE_TIMESTAMP("2000-01-01")
				? DATE_TIMESTAMP(r.builddate)
				: null
			LET since = build_ts == null ? [] : (
				FOR e IN release2cve
					FILTER e._from == r._id
					LET pub = DOCUMENT(e._to).published
					FILTER pub != null AND DATE_TIMESTAMP(pub) > build_ts
					COLLECT cve = e.cve_id, package = e.package_purl
						AGGREGATE rating = MAX(e.severity_rating), published = MIN(DATE_TIMESTAMP(pub))
					RETURN { sev: UPPER(rating), published }
			)
			// The version of this component currently synced to each endpoint,
			// limited to versions the user is allowed to see.
			LET deployed = r == null ? [] : (
				FOR s IN sync
					FILTER s.release_name == item.name
					COLLECT endpoint = s.endpoint_name AGGREGATE synced = MAX(s.synced_at)
					LET version = FIRST(
						FOR s2 IN sync
							FILTER s2.release_name == item.name
							FILTER s2.endpoint_name == endpoint AND s2.synced_at == synced
							LIMIT 1
							RETURN s2.release_version
					)
					FILTER LENGTH(
						FOR v IN release
							FILTER v.name == item.name AND v.version == version AND v.org == r.org
							FILTER v.is_public == true OR v.org IN @userOrgs
							LIMIT 1
							RETURN 1
					) > 0
					RETURN { endpoint, version, synced }
			)
			LET open_new = (
				FOR d IN deployed
					FOR l IN cve_lifecycle
						FILTER l.endpoint_name == d.endpoint
						FILTER l.release_name == item.name
						FILTER l.introduced_version == d.version
						FILTER l.endpoint_name != "_release_tracking_"
						FILTER l.is_remediated == false
						FILTER l.disclosed_after_deployment == true
						RETURN {
							endpoint: d.endpoint, cve: l.cve_id, package: l.package,
							sev: UPPER(l.severity_rating),
							ts: DATE_TIMESTAMP(l.root_introduced_at != null ? l.root_introduced_at : l.introduced_at)
						}
			)
			// Counted once per CVE + package, however many endpoints have it.
			LET deployed_new = (
				FOR o IN open_new
					COLLECT cve = o.cve, package = o.package INTO g = o.sev
					RETURN g[0]
			)
			SORT item.name, item.version
			RETURN {
				name: item.name,
				version: item.version,
				resolved_version: r.version,
				org: r.org,
				available: r != null,
				// Registered for scanning, with no release imported yet.
				pending: r == null AND LENGTH(
					FOR t IN system_tracked_repos
						FILTER CONCAT(t.owner, "/", t.name) == item.name
						LIMIT 1
						RETURN 1
				) > 0,
				critical: LENGTH(severities[* FILTER CURRENT == "CRITICAL"]),
				high: LENGTH(severities[* FILTER CURRENT == "HIGH"]),
				medium: LENGTH(severities[* FILTER CURRENT == "MEDIUM"]),
				low: LENGTH(severities[* FILTER CURRENT == "LOW"]),
				dependency_count: dependency_count,
				synced_endpoint_count: LENGTH(deployed),
				endpoint_names: SORTED(deployed[*].endpoint),
				since_publish: build_ts == null ? null : {
					new_total: LENGTH(since),
					new_critical: LENGTH(since[* FILTER CURRENT.sev == "CRITICAL"]),
					new_high: LENGTH(since[* FILTER CURRENT.sev == "HIGH"]),
					new_medium: LENGTH(since[* FILTER CURRENT.sev == "MEDIUM"]),
					new_low: LENGTH(since[* FILTER CURRENT.sev == "LOW"]),
					last_published: DATE_ISO8601(build_ts),
					oldest_unresolved_days: LENGTH(since) == 0 ? null : DATE_DIFF(MIN(since[*].published), DATE_NOW(), "d")
				},
				// known_exploited and fixes_available have no data source yet.
				post_deployment: LENGTH(deployed) == 0 ? null : {
					new_total: LENGTH(deployed_new),
					new_critical: LENGTH(deployed_new[* FILTER CURRENT == "CRITICAL"]),
					new_high: LENGTH(deployed_new[* FILTER CURRENT == "HIGH"]),
					new_medium: LENGTH(deployed_new[* FILTER CURRENT == "MEDIUM"]),
					new_low: LENGTH(deployed_new[* FILTER CURRENT == "LOW"]),
					known_exploited: null,
					impacted_endpoints: LENGTH(UNIQUE(open_new[*].endpoint)),
					// So that a product can count each endpoint once.
					impacted_endpoint_names: UNIQUE(open_new[*].endpoint),
					fixes_available: null,
					last_deployment: MAX(deployed[*].synced),
					oldest_unresolved_days: LENGTH(open_new) == 0 ? null : DATE_DIFF(MIN(open_new[*].ts), DATE_NOW(), "d")
				}
			}
`

// The latest release of each project in an organization, followed by the
// repositories registered for scanning that have no release yet.
const orgQuery = `
LET released = (
	FOR rel IN release
		FILTER rel.org == @org
		FILTER rel.is_public == true OR rel.org IN @userOrgs
		COLLECT name = rel.name
		RETURN name
)
LET known = (FOR name IN released RETURN LOWER(name))
LET waiting = (
	FOR t IN system_tracked_repos
		FILTER LOWER(t.owner) == LOWER(@org) AND t.private != true
		LET name = CONCAT(t.owner, "/", t.name)
		FILTER LOWER(name) NOT IN known
		SORT name
		RETURN name
)
FOR item IN (
	FOR name IN APPEND(released, waiting)
		RETURN { name, org: @org, version: @latest }
)` + releaseSummary

// One row per release name, so the limit counts releases rather than versions.
// Versions are listed newest first, starting with the one marked is_latest.
const candidateQuery = `
FOR r IN release
	FILTER r.is_public == true OR r.org IN @userOrgs
	FILTER CONTAINS(LOWER(CONCAT(r.name, " ", r.version)), LOWER(@search))
	COLLECT name = r.name, org = r.org, version = r.version
		AGGREGATE latest = MAX(r.is_latest == true ? 1 : 0), major = MAX(r.version_major),
			minor = MAX(r.version_minor), patch = MAX(r.version_patch), built = MAX(r.builddate)
	COLLECT releaseName = name, releaseOrg = org
		INTO rows = { version, latest, major, minor, patch, built }
	SORT releaseName
	LIMIT 50
	LET versions = (
		FOR v IN rows
			SORT v.latest DESC, v.major DESC, v.minor DESC, v.patch DESC, v.built DESC, v.version DESC
			RETURN v.version
	)
	RETURN { name: releaseName, org: releaseOrg, versions: versions }
`

const visibleQuery = `
FOR r IN release
	FILTER r.name == @name
	FILTER @version == @latest OR r.version == @version
	FILTER r.is_public == true OR r.org IN @userOrgs
	LIMIT 1
	RETURN r.org != null ? r.org : ""
`

// A repository registered for scanning can be added before its first release is
// imported. The stored spelling is returned, because releases are named by it.
const trackedQuery = `
FOR t IN system_tracked_repos
	FILTER LOWER(CONCAT(t.owner, "/", t.name)) == LOWER(@name)
	LIMIT 1
	RETURN CONCAT(t.owner, "/", t.name)
`

const addQuery = `
FOR p IN product
	FILTER p._key == @key AND p.userid == @userid
	UPDATE p WITH {
		releases: APPEND(
			(FOR x IN (p.releases || []) FILTER x.name != @release.name RETURN x),
			[@release]
		),
		updated_at: @now
	} IN product
	RETURN NEW._key
`

const removeQuery = `
FOR p IN product
	FILTER p._key == @key AND p.userid == @userid
	UPDATE p WITH {
		releases: REMOVE_VALUE(p.releases || [], @release),
		updated_at: @now
	} IN product
	RETURN NEW._key
`

const updateQuery = `
FOR p IN product
	FILTER p._key == @key AND p.userid == @userid
	UPDATE p WITH { name: @name, description: @description, updated_at: @now } IN product
	RETURN NEW._key
`

const deleteQuery = `
FOR p IN product
	FILTER p._key == @key AND p.userid == @userid
	REMOVE p IN product
	RETURN OLD._key
`

func currentUser(ctx context.Context, db database.DBConnection) (*model.User, error) {
	var username string
	if ctx != nil {
		username, _ = ctx.Value(auth.UserKey).(string)
	}
	if username == "" {
		return nil, fmt.Errorf("authentication required")
	}
	user, err := auth.LoadUserByUsername(ctx, db, username)
	if err != nil {
		return nil, fmt.Errorf("failed to load user: %w", err)
	}
	if user.Orgs == nil {
		user.Orgs = []string{}
	}
	return user, nil
}

func query[T any](ctx context.Context, db database.DBConnection, aql string, vars map[string]interface{}) ([]T, error) {
	cursor, err := db.Database.Query(ctx, aql, &arangodb.QueryOptions{BindVars: vars})
	if err != nil {
		return nil, err
	}
	defer cursor.Close()

	out := []T{}
	for cursor.HasMore() {
		var item T
		if _, err := cursor.ReadDocument(ctx, &item); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func listProducts(ctx context.Context, db database.DBConnection) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	return query[map[string]interface{}](ctx, db, listQuery, map[string]interface{}{"userid": user.Key, "username": user.Username})
}

func productDetail(ctx context.Context, db database.DBConnection, user *model.User, key string) (interface{}, error) {
	a, err := access(ctx, db, user, key, nil)
	if err != nil {
		return nil, err
	}
	found, err := query[map[string]interface{}](ctx, db, detailQuery, map[string]interface{}{
		"key": key, "userid": a.UserID, "role": a.Role, "userOrgs": user.Orgs, "latest": model.LatestVersion,
	})
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("product not found")
	}
	return found[0], nil
}

func getProduct(ctx context.Context, db database.DBConnection, key string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	return productDetail(ctx, db, user, key)
}

// orgComponents summarizes an organization's projects. Signed-out visitors only
// get public releases.
func orgComponents(ctx context.Context, db database.DBConnection, org string) (interface{}, error) {
	userOrgs := []string{}
	if ctx != nil {
		if username, _ := ctx.Value(auth.UserKey).(string); username != "" {
			user, err := currentUser(ctx, db)
			if err != nil {
				return nil, err
			}
			userOrgs = user.Orgs
		}
	}
	return query[map[string]interface{}](ctx, db, orgQuery, map[string]interface{}{
		"org": org, "userOrgs": userOrgs, "latest": model.LatestVersion,
	})
}

func releaseCandidates(ctx context.Context, db database.DBConnection, search string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	return query[map[string]interface{}](ctx, db, candidateQuery, map[string]interface{}{
		"search": strings.TrimSpace(search), "userOrgs": user.Orgs,
	})
}

func createProduct(ctx context.Context, db database.DBConnection, name, description string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	meta, err := db.Collections["product"].CreateDocument(ctx, model.Product{
		UserID:      user.Key,
		Name:        name,
		Description: strings.TrimSpace(description),
		Releases:    []model.ProductRelease{},
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create product: %w", err)
	}
	// A new product has nothing to catch up on.
	markMonitored(ctx, db, []string{meta.Key})
	return productDetail(ctx, db, user, meta.Key)
}

func updateProduct(ctx context.Context, db database.DBConnection, key, name, description string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	a, err := access(ctx, db, user, key, model.CanContribute)
	if err != nil {
		return nil, err
	}
	updated, err := query[string](ctx, db, updateQuery, map[string]interface{}{
		"key": key, "userid": a.UserID, "name": name,
		"description": strings.TrimSpace(description),
		"now":         time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return nil, err
	}
	if len(updated) == 0 {
		return nil, fmt.Errorf("product not found")
	}
	return productDetail(ctx, db, user, key)
}

func deleteProduct(ctx context.Context, db database.DBConnection, key string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	a, err := access(ctx, db, user, key, model.CanAdminister)
	if err != nil {
		return nil, err
	}
	removed, err := query[string](ctx, db, deleteQuery, map[string]interface{}{"key": key, "userid": a.UserID})
	if err != nil {
		return nil, err
	}
	if len(removed) == 0 {
		return nil, fmt.Errorf("product not found")
	}
	return true, nil
}

// changeRelease adds or removes one release and returns the updated product.
// A product holds one entry per release name, so adding replaces the version.
func changeRelease(ctx context.Context, db database.DBConnection, key, name, version string, add bool) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}

	a, err := access(ctx, db, user, key, model.CanContribute)
	if err != nil {
		return nil, err
	}

	aql := removeQuery
	org := "" // the added component's organization
	if add {
		aql = addQuery
		visible, err := query[string](ctx, db, visibleQuery, map[string]interface{}{
			"name": name, "version": version, "userOrgs": user.Orgs, "latest": model.LatestVersion,
		})
		if err != nil {
			return nil, err
		}
		if len(visible) > 0 {
			org = visible[0]
		} else {
			tracked := []string{}
			if version == model.LatestVersion {
				tracked, err = query[string](ctx, db, trackedQuery, map[string]interface{}{"name": name})
				if err != nil {
					return nil, err
				}
			}
			if len(tracked) == 0 {
				return nil, fmt.Errorf("release not found")
			}
			name = tracked[0]
			org, _, _ = strings.Cut(name, "/")
		}
	}

	updated, err := query[string](ctx, db, aql, map[string]interface{}{
		"key":     key,
		"userid":  a.UserID,
		"release": model.ProductRelease{Name: name, Version: version},
		"now":     time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return nil, err
	}
	if len(updated) == 0 {
		return nil, fmt.Errorf("product not found")
	}
	monitorOrg(ctx, db, user, org) // empty when removing
	return productDetail(ctx, db, user, key)
}
