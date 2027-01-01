// Finding a package across the user's products: which components contain it and
// which endpoints are running them.
package products

import (
	"context"
	"fmt"
	"strings"

	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
)

// The most uses one search returns.
const packageSearchLimit = 500

// matchingPackages is the part of a search that reads one release's SBOM and
// keeps the packages asked for. The package type in "pkg:<type>/" is not part of
// the name.
const matchingPackages = `	FOR edge IN sbom2purl
		FILTER edge._from == sbom
		LET purl = DOCUMENT(edge._to).purl
		FILTER CONTAINS(SUBSTITUTE(REGEX_REPLACE(LOWER(purl), "^pkg:[^/]+/", ""), "%40", "@"), @search)
		FILTER @version == "" OR STARTS_WITH(edge.version, @version) OR STARTS_WITH(edge.version, CONCAT("v", @version))`

// For each component of the user's products, both the version the product shows
// (the latest published, or the pinned one) and every version running on an
// endpoint are searched, since an endpoint may be behind. Only releases the user
// may see are read.
const packageSearchQuery = `
LET mine = (
	FOR p IN product
		FILTER p.userid == @userid OR @username IN (p.members || [])[*].username
		FOR item IN (p.releases || [])
			RETURN { product: { key: p._key, name: p.name }, item }
)
LET names = UNIQUE(mine[*].item.name)
LET deployed = (
	FOR s IN sync
		FILTER s.release_name IN names
		SORT DATE_TIMESTAMP(s.synced_at)
		COLLECT name = s.release_name, endpoint = s.endpoint_name INTO versions = s.release_version
		RETURN { name, endpoint, version: LAST(versions) }
)
LET published = (
	FOR m IN mine
		LET r = FIRST(
			FOR rel IN release
				FILTER rel.name == m.item.name
				FILTER m.item.version == @latest OR rel.version == m.item.version
				FILTER rel.is_public == true OR rel.org IN @userOrgs
				SORT rel.is_latest == true DESC, rel.version_major DESC, rel.version_minor DESC,
					rel.version_patch DESC, rel.builddate DESC, rel.version DESC
				LIMIT 1
				RETURN rel
		)
		FILTER r != null
		RETURN { name: m.item.name, version: r.version, product: m.product }
)
LET running = (
	FOR d IN deployed
		FOR m IN mine
			FILTER m.item.name == d.name
			RETURN { name: d.name, version: d.version, product: m.product }
)
FOR used IN APPEND(published, running)
	COLLECT name = used.name, version = used.version INTO products = used.product
	LET r = FIRST(
		FOR rel IN release
			FILTER rel.name == name AND rel.version == version
			FILTER rel.is_public == true OR rel.org IN @userOrgs
			LIMIT 1
			RETURN rel
	)
	FILTER r != null
	LET sbom = FIRST(FOR s IN release2sbom FILTER s._from == r._id LIMIT 1 RETURN s._to)
	LET endpoints = SORTED(UNIQUE(FOR d IN deployed FILTER d.name == name AND d.version == version RETURN d.endpoint))
` + matchingPackages + `
		COLLECT component = name, component_version = version, package = purl, package_version = edge.version
			INTO found = { products, endpoints }
		LET use = FIRST(found)
		SORT LENGTH(use.endpoints) == 0, package, component, component_version
		LIMIT @limit
		RETURN {
			component, version: component_version, package, package_version,
			endpoints: use.endpoints, products: UNIQUE(use.products)
		}
`

// The latest published release of each project of the given organizations, and
// of the individual projects given.
const publishedSearchQuery = `
LET names = UNION_DISTINCT(
	(
		FOR rel IN release
			FILTER rel.org IN @orgs
			FILTER rel.is_public == true OR rel.org IN @userOrgs
			RETURN DISTINCT rel.name
	),
	@projects
)
FOR name IN names
	LET r = FIRST(
		FOR rel IN release
			FILTER rel.name == name
			FILTER rel.is_public == true OR rel.org IN @userOrgs
			SORT rel.is_latest == true DESC, rel.version_major DESC, rel.version_minor DESC,
				rel.version_patch DESC, rel.builddate DESC, rel.version DESC
			LIMIT 1
			RETURN rel
	)
	FILTER r != null
	LET sbom = FIRST(FOR s IN release2sbom FILTER s._from == r._id LIMIT 1 RETURN s._to)
` + matchingPackages + `
		COLLECT component = name, component_version = r.version, package = purl, package_version = edge.version
		SORT package, component
		LIMIT @limit
		RETURN { component, version: component_version, package, package_version, endpoints: [], products: [] }
`

// searchTerm checks what was asked for.
func searchTerm(search string) (string, error) {
	search = strings.ToLower(strings.TrimSpace(search))
	if len(search) < 2 {
		return "", fmt.Errorf("enter at least 2 characters of a package name")
	}
	return search, nil
}

// publishedPackageSearch searches the published releases of a collection, or
// without one those of My Software: the user's own and monitored organizations.
func publishedPackageSearch(ctx context.Context, db database.DBConnection, search, version, collection string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	if search, err = searchTerm(search); err != nil {
		return nil, err
	}
	orgs, projects := append(append([]string{}, user.Orgs...), user.FavoriteOrgs...), []string{}
	if collection != "" {
		if _, err := collectionAccess(ctx, db, user, collection, nil); err != nil {
			return nil, err
		}
		found, err := query[map[string]interface{}](ctx, db, collectionQuery, map[string]interface{}{"key": collection})
		if err != nil {
			return nil, err
		}
		if len(found) == 0 {
			return nil, fmt.Errorf("collection not found")
		}
		orgs, projects = strs(found[0]["orgs"]), strs(found[0]["projects"])
	}
	return query[map[string]interface{}](ctx, db, publishedSearchQuery, map[string]interface{}{
		"orgs": orgs, "projects": projects, "userOrgs": user.Orgs,
		"search": search, "version": strings.TrimSpace(version), "limit": packageSearchLimit,
	})
}

// packageSearch lists where packages whose name contains search are used. A
// version narrows it to package versions starting with that.
func packageSearch(ctx context.Context, db database.DBConnection, search, version string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	if search, err = searchTerm(search); err != nil {
		return nil, err
	}
	return query[map[string]interface{}](ctx, db, packageSearchQuery, map[string]interface{}{
		"userid": user.Key, "username": user.Username, "userOrgs": user.Orgs, "latest": model.LatestVersion,
		"search": search, "version": strings.TrimSpace(version), "limit": packageSearchLimit,
	})
}
