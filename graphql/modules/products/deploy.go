package products

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/restapi/modules/releasesync"
)

const (
	maxEndpointMappings = 100
	maxEndpointName     = 100
	maxEndpointsEach    = 10
	// defaultNamespace completes a bare endpoint name, as repository mapping does.
	defaultNamespace = "default"
)

var endpointNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]*(/[A-Za-z0-9][A-Za-z0-9 ._-]*)?$`)

// The release version each named component of the user's product resolves to.
const deployableQuery = `
FOR p IN product
	FILTER p._key == @key AND p.userid == @userid
	FOR item IN (p.releases || [])
		FILTER item.name IN @names
		LET r = FIRST(
			FOR rel IN release
				FILTER rel.name == item.name
				FILTER item.version == @latest OR rel.version == item.version
				FILTER rel.is_public == true OR rel.org IN @userOrgs
				SORT rel.is_latest == true DESC, rel.version_major DESC, rel.version_minor DESC,
					rel.version_patch DESC, rel.builddate DESC, rel.version DESC
				LIMIT 1
				RETURN rel
		)
		FILTER r != null
		RETURN { name: item.name, version: r.version }
`

type deployable struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type endpointMapping struct{ name, endpoint string }

// parseMappings validates the mutation argument. An endpoint entry may list
// several names separated by commas, which gives one mapping for each.
func parseMappings(raw []interface{}) ([]endpointMapping, error) {
	if len(raw) == 0 || len(raw) > maxEndpointMappings {
		return nil, fmt.Errorf("select between 1 and %d components", maxEndpointMappings)
	}
	out := make([]endpointMapping, 0, len(raw))
	for _, item := range raw {
		fields, _ := item.(map[string]interface{})
		name, _ := fields["name"].(string)
		endpoint, _ := fields["endpoint"].(string)
		count := 0
		for _, part := range strings.Split(endpoint, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue // a trailing or doubled comma
			}
			if len(part) > maxEndpointName || !endpointNameRe.MatchString(part) {
				return nil, fmt.Errorf("%q is not an endpoint name; use <name> or <name>/<namespace>", part)
			}
			out = append(out, endpointMapping{name, part})
			count++
		}
		if count == 0 || count > maxEndpointsEach {
			return nil, fmt.Errorf("enter between 1 and %d endpoints for %s", maxEndpointsEach, name)
		}
	}
	return out, nil
}

func author(user *model.User) releasesync.Author {
	return releasesync.Author{User: user.Username, Orgs: user.Orgs}
}

// The names of the components in the user's product.
const componentNamesQuery = `
FOR p IN product
	FILTER p._key == @key AND p.userid == @userid
	FOR item IN (p.releases || [])
		RETURN item.name
`

// What is running now, one row per component and endpoint. Versions the user
// may not see are left out.
const currentDeploymentsQuery = `
FOR s IN sync
	FILTER s.release_name IN @names
	SORT DATE_TIMESTAMP(s.synced_at)
	COLLECT name = s.release_name, target = s.endpoint_name INTO rows = s
	LET latest = LAST(rows)
	FILTER LENGTH(
		FOR r IN release
			FILTER r.name == name AND r.version == latest.release_version
			FILTER r.is_public == true OR r.org IN @userOrgs
			LIMIT 1
			RETURN 1
	) > 0
	LET owner = FIRST(FOR e IN endpoint FILTER e.name == target AND e.owner_org != null RETURN e.owner_org)
	RETURN { name, endpoint: target, version: latest.release_version, since: FIRST(rows).synced_at, syncs: rows, owner_org: owner }
`

// What the user or their organization ended.
const endedDeploymentsQuery = `
FOR h IN deployment_history
	FILTER h.release_name IN @names
	FILTER h.ended_by == @user OR LENGTH(INTERSECTION(h.ended_by_orgs || [], @userOrgs)) > 0
	SORT h.ended_at DESC
	LIMIT 200
	RETURN {
		name: h.release_name, endpoint: h.endpoint_name, version: h.release_version,
		since: h.deployed_at, ended_at: h.ended_at, ended_by: h.ended_by
	}
`

type deploymentRow struct {
	Name     string                   `json:"name"`
	Endpoint string                   `json:"endpoint"`
	Version  string                   `json:"version"`
	Since    string                   `json:"since"`
	EndedAt  string                   `json:"ended_at"`
	EndedBy  string                   `json:"ended_by"`
	Syncs    []map[string]interface{} `json:"syncs,omitempty"`
	OwnerOrg string                   `json:"owner_org,omitempty"`
}

func productComponentNames(ctx context.Context, db database.DBConnection, key, userid string) ([]string, error) {
	return query[string](ctx, db, componentNamesQuery, map[string]interface{}{"key": key, "userid": userid})
}

// productDeployments lists where the product's components run and have run.
func productDeployments(ctx context.Context, db database.DBConnection, key string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	a, err := access(ctx, db, user, key, nil)
	if err != nil {
		return nil, err
	}
	names, err := productComponentNames(ctx, db, key, a.UserID)
	if err != nil {
		return nil, err
	}
	current, err := query[deploymentRow](ctx, db, currentDeploymentsQuery, map[string]interface{}{"names": names, "userOrgs": user.Orgs})
	if err != nil {
		return nil, err
	}
	// Nothing has been ended until the history collection exists.
	ended := []deploymentRow{}
	exists, err := db.Database.CollectionExists(ctx, releasesync.HistoryCollection)
	if err != nil {
		return nil, err
	}
	if exists {
		ended, err = query[deploymentRow](ctx, db, endedDeploymentsQuery, map[string]interface{}{
			"names": names, "user": user.Username, "userOrgs": user.Orgs,
		})
		if err != nil {
			return nil, err
		}
	}

	out := []map[string]interface{}{}
	for _, row := range append(current, ended...) {
		var endedAt interface{}
		if row.EndedAt != "" {
			endedAt = row.EndedAt
		}
		out = append(out, map[string]interface{}{
			"name": row.Name, "endpoint": row.Endpoint, "version": row.Version, "since": row.Since,
			"ended_at": endedAt, "ended_by": row.EndedBy,
			"removable": row.EndedAt == "" && releasesync.MayEnd(row.Syncs, row.OwnerOrg, author(user)),
		})
	}
	return out, nil
}

// replaced picks the current deployments that replacing ends: those of the
// listed components that were not just given and that the user may remove.
func replaced(current []deploymentRow, kept map[string][]string, by releasesync.Author) []deploymentRow {
	out := []deploymentRow{}
	for _, row := range current {
		endpoints, listed := kept[row.Name]
		if listed && !slices.Contains(endpoints, row.Endpoint) && releasesync.MayEnd(row.Syncs, row.OwnerOrg, by) {
			out = append(out, row)
		}
	}
	return out
}

// removeEndpoint ends one component's deployment on an endpoint.
func removeEndpoint(ctx context.Context, db database.DBConnection, key, name, endpoint string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	a, err := access(ctx, db, user, key, model.CanContribute)
	if err != nil {
		return nil, err
	}
	names, err := productComponentNames(ctx, db, key, a.UserID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(names, name) {
		return nil, fmt.Errorf("%s is not in this product", name)
	}
	if err := releasesync.EndDeployment(ctx, db, endpoint, name, author(user)); err != nil {
		return nil, err
	}
	return productDetail(ctx, db, user, key)
}

// addEndpoints records the version each listed component resolves to as
// deployed on the given endpoint. With replace, each listed component is then
// removed from its other endpoints, as far as the user may remove them.
func addEndpoints(ctx context.Context, db database.DBConnection, key string, raw []interface{}, replace bool) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	mappings, err := parseMappings(raw)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(mappings))
	for i, m := range mappings {
		names[i] = m.name
	}
	a, err := access(ctx, db, user, key, model.CanContribute)
	if err != nil {
		return nil, err
	}
	found, err := query[deployable](ctx, db, deployableQuery, map[string]interface{}{
		"key": key, "userid": a.UserID, "userOrgs": user.Orgs, "names": names, "latest": model.LatestVersion,
	})
	if err != nil {
		return nil, err
	}
	versions := map[string]string{}
	for _, d := range found {
		versions[d.Name] = d.Version
	}
	for _, m := range mappings {
		if versions[m.name] == "" {
			return nil, fmt.Errorf("%s has no release in this product to deploy", m.name)
		}
	}

	kept := map[string][]string{} // endpoints each component was just given
	for _, m := range mappings {
		endpoint, err := resolveEndpoint(ctx, db, m.endpoint)
		if err != nil {
			return nil, err
		}
		if err := releasesync.RecordDeployment(ctx, db, endpoint, m.name, versions[m.name], author(user)); err != nil {
			return nil, fmt.Errorf("%s: %w", m.name, err)
		}
		kept[m.name] = append(kept[m.name], endpoint)
	}

	// Everything is added before anything is removed, so a failure part way
	// leaves no component without its new endpoints.
	if replace {
		current, err := query[deploymentRow](ctx, db, currentDeploymentsQuery, map[string]interface{}{"names": names, "userOrgs": user.Orgs})
		if err != nil {
			return nil, err
		}
		for _, row := range replaced(current, kept, author(user)) {
			if err := releasesync.EndDeployment(ctx, db, row.Endpoint, row.Name, author(user)); err != nil {
				return nil, fmt.Errorf("%s: %w", row.Name, err)
			}
		}
	}
	return productDetail(ctx, db, user, key)
}

// An existing endpoint with the typed name, with or without the default
// namespace, ignoring case. An exact name wins.
const endpointQuery = `
FOR e IN endpoint
	FILTER LOWER(e.name) IN [LOWER(@name), LOWER(@namespaced)]
	SORT LOWER(e.name) == LOWER(@name) DESC, e.name IN [@name, @namespaced] DESC
	LIMIT 1
	RETURN e.name
`

// resolveEndpoint reuses an existing endpoint, so a difference in case does not
// create a second one. A new bare name gets the default namespace.
func resolveEndpoint(ctx context.Context, db database.DBConnection, name string) (string, error) {
	namespaced := name
	if !strings.Contains(name, "/") {
		namespaced = name + "/" + defaultNamespace
	}
	found, err := query[string](ctx, db, endpointQuery, map[string]interface{}{"name": name, "namespaced": namespaced})
	if err != nil {
		return "", err
	}
	if len(found) > 0 {
		return found[0], nil
	}
	return namespaced, nil
}
