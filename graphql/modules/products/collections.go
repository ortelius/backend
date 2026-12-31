// Software collections: shareable lists of whole organizations and individual
// projects. They live beside products to share the role rules and release figures.
package products

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/restapi/modules/auth"
)

// Sharing a collection never grants access to software: every entry is checked
// against the person viewing, and entries they cannot see are only counted.

const listCollectionsQuery = `
FOR c IN software_collection
	FILTER c.userid == @userid OR @username IN (c.members || [])[*].username
	SORT LOWER(c.name)
	RETURN {
		role: c.userid == @userid ? "owner" : FIRST(FOR m IN c.members FILTER m.username == @username RETURN m.role),
		key: c._key, name: c.name, description: c.description,
		org_count: LENGTH(c.orgs), project_count: LENGTH(c.projects), updated_at: c.updated_at
	}
`

const collectionAccessQuery = `
FOR c IN software_collection
	FILTER c._key == @key
	LET role = c.userid == @userid ? "owner" : FIRST(
		FOR m IN (c.members || []) FILTER m.username == @username RETURN m.role
	)
	FILTER role != null
	RETURN { userid: c.userid, role, members: c.members || [] }
`

const collectionQuery = `
FOR c IN software_collection
	FILTER c._key == @key
	RETURN {
		key: c._key, name: c.name, description: c.description, updated_at: c.updated_at,
		orgs: c.orgs || [], projects: c.projects || []
	}
`

// The named organizations the user can see.
const visibleOrgsQuery = `
FOR name IN @orgs
	FILTER name IN @userOrgs
		OR LENGTH(FOR r IN release FILTER r.org == name AND r.is_public == true LIMIT 1 RETURN 1) > 0
		OR LENGTH(FOR t IN system_tracked_repos FILTER t.owner == name AND t.private != true LIMIT 1 RETURN 1) > 0
	SORT LOWER(name)
	RETURN name
`

// The stored spelling of an organization the user can see.
const findOrgQuery = `
LET wanted = LOWER(@org)
FOR name IN UNION_DISTINCT(
	(FOR r IN release FILTER LOWER(r.org) == wanted AND (r.is_public == true OR r.org IN @userOrgs) LIMIT 1 RETURN r.org),
	(FOR t IN system_tracked_repos FILTER LOWER(t.owner) == wanted AND t.private != true LIMIT 1 RETURN t.owner),
	(FOR o IN @userOrgs FILTER LOWER(o) == wanted LIMIT 1 RETURN o)
)
	LIMIT 1
	RETURN name
`

// The latest release of each project, with the product component figures.
const collectionProjectsQuery = `
FOR item IN (
	FOR name IN @projects
		LET org = FIRST(
			FOR r IN release
				FILTER r.name == name AND (r.is_public == true OR r.org IN @userOrgs)
				LIMIT 1
				RETURN r.org
		)
		RETURN { name, org, version: @latest }
)` + releaseSummary

// @field is "orgs" or "projects".
const addItemQuery = `
FOR c IN software_collection
	FILTER c._key == @key AND c.userid == @userid
	UPDATE c WITH { [@field]: APPEND(REMOVE_VALUE(c.@field || [], @name), [@name]), updated_at: @now } IN software_collection
	RETURN NEW._key
`

const removeItemQuery = `
FOR c IN software_collection
	FILTER c._key == @key AND c.userid == @userid
	UPDATE c WITH { [@field]: REMOVE_VALUE(c.@field || [], @name), updated_at: @now } IN software_collection
	RETURN NEW._key
`

const updateCollectionQuery = `
FOR c IN software_collection
	FILTER c._key == @key AND c.userid == @userid
	UPDATE c WITH { name: @name, description: @description, updated_at: @now } IN software_collection
	RETURN NEW._key
`

const collectionMembersQuery = `
FOR c IN software_collection
	FILTER c._key == @key
	UPDATE c WITH { members: @members, updated_at: @now } IN software_collection
	RETURN NEW._key
`

const deleteCollectionQuery = `
FOR c IN software_collection
	FILTER c._key == @key AND c.userid == @userid
	REMOVE c IN software_collection
	RETURN OLD._key
`

func collectionAccess(ctx context.Context, db database.DBConnection, user *model.User, key string, allowed func(string) bool) (productAccess, error) {
	found, err := query[productAccess](ctx, db, collectionAccessQuery, map[string]interface{}{
		"key": key, "userid": user.Key, "username": user.Username,
	})
	if err != nil {
		return productAccess{}, err
	}
	if len(found) == 0 {
		return productAccess{}, fmt.Errorf("collection not found")
	}
	if allowed != nil && !allowed(found[0].Role) {
		return productAccess{}, fmt.Errorf("your role in this collection does not allow this change")
	}
	return found[0], nil
}

func listCollections(ctx context.Context, db database.DBConnection) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	return query[map[string]interface{}](ctx, db, listCollectionsQuery, map[string]interface{}{
		"userid": user.Key, "username": user.Username,
	})
}

func strs(v interface{}) []string {
	out := []string{}
	list, _ := v.([]interface{})
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// shownProjects drops the projects the viewer may not see.
func shownProjects(rows []map[string]interface{}) []map[string]interface{} {
	return slices.DeleteFunc(rows, func(r map[string]interface{}) bool {
		return r["available"] != true && r["pending"] != true
	})
}

func collectionDetail(ctx context.Context, db database.DBConnection, user *model.User, key string) (interface{}, error) {
	a, err := collectionAccess(ctx, db, user, key, nil)
	if err != nil {
		return nil, err
	}
	found, err := query[map[string]interface{}](ctx, db, collectionQuery, map[string]interface{}{"key": key})
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("collection not found")
	}
	c := found[0]
	orgs, projects := strs(c["orgs"]), strs(c["projects"])

	visible, err := query[string](ctx, db, visibleOrgsQuery, map[string]interface{}{"orgs": orgs, "userOrgs": user.Orgs})
	if err != nil {
		return nil, err
	}
	rows, err := query[map[string]interface{}](ctx, db, collectionProjectsQuery, map[string]interface{}{
		"projects": projects, "userOrgs": user.Orgs, "latest": model.LatestVersion,
	})
	if err != nil {
		return nil, err
	}
	rows = shownProjects(rows)

	c["role"] = a.Role
	c["orgs"] = visible
	c["projects"] = rows
	c["org_count"] = len(orgs)
	c["project_count"] = len(projects)
	c["hidden_count"] = len(orgs) - len(visible) + len(projects) - len(rows)
	return c, nil
}

func getCollection(ctx context.Context, db database.DBConnection, key string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	return collectionDetail(ctx, db, user, key)
}

func createCollection(ctx context.Context, db database.DBConnection, name, description string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	meta, err := db.Collections["software_collection"].CreateDocument(ctx, model.SoftwareCollection{
		UserID:      user.Key,
		Name:        name,
		Description: strings.TrimSpace(description),
		Orgs:        []string{},
		Projects:    []string{},
		CreatedAt:   now,
		UpdatedAt:   now,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create collection: %w", err)
	}
	return collectionDetail(ctx, db, user, meta.Key)
}

// writeCollection checks the user's role, then runs a query that returns the
// key of the collection it changed.
func writeCollection(ctx context.Context, db database.DBConnection, user *model.User, key string,
	allowed func(string) bool, aql string, vars map[string]interface{}) error {
	a, err := collectionAccess(ctx, db, user, key, allowed)
	if err != nil {
		return err
	}
	vars["key"], vars["userid"] = key, a.UserID
	changed, err := query[string](ctx, db, aql, vars)
	if err != nil {
		return err
	}
	if len(changed) == 0 {
		return fmt.Errorf("collection not found")
	}
	return nil
}

func updateCollection(ctx context.Context, db database.DBConnection, key, name, description string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	if err := writeCollection(ctx, db, user, key, model.CanContribute, updateCollectionQuery, map[string]interface{}{
		"name": name, "description": strings.TrimSpace(description),
		"now": time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		return nil, err
	}
	return collectionDetail(ctx, db, user, key)
}

func deleteCollection(ctx context.Context, db database.DBConnection, key string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	if err := writeCollection(ctx, db, user, key, model.CanAdminister, deleteCollectionQuery, map[string]interface{}{}); err != nil {
		return nil, err
	}
	return true, nil
}

// itemField maps the kind of an entry to the attribute that holds it.
func itemField(kind string) (string, error) {
	switch kind {
	case "org":
		return "orgs", nil
	case "project":
		return "projects", nil
	}
	return "", fmt.Errorf("kind must be org or project")
}

// changeItem adds or removes one organization or project.
func changeItem(ctx context.Context, db database.DBConnection, key, kind, name string, add bool) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	field, err := itemField(kind)
	if err != nil {
		return nil, err
	}
	if _, err := collectionAccess(ctx, db, user, key, model.CanContribute); err != nil {
		return nil, err
	}

	name = strings.TrimSpace(name)
	aql := removeItemQuery
	if add {
		aql = addItemQuery
		if name, err = findItem(ctx, db, user, kind, name); err != nil {
			return nil, err
		}
	}
	if err := writeCollection(ctx, db, user, key, model.CanContribute, aql, map[string]interface{}{
		"field": field, "name": name, "now": time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		return nil, err
	}
	return collectionDetail(ctx, db, user, key)
}

// findItem returns the stored name of an organization or project the user can see.
func findItem(ctx context.Context, db database.DBConnection, user *model.User, kind, name string) (string, error) {
	if kind == "org" {
		found, err := query[string](ctx, db, findOrgQuery, map[string]interface{}{"org": name, "userOrgs": user.Orgs})
		if err != nil {
			return "", err
		}
		if len(found) == 0 {
			return "", fmt.Errorf("there is no organization named %q", name)
		}
		return found[0], nil
	}

	visible, err := query[string](ctx, db, visibleQuery, map[string]interface{}{
		"name": name, "version": model.LatestVersion, "userOrgs": user.Orgs, "latest": model.LatestVersion,
	})
	if err != nil {
		return "", err
	}
	if len(visible) > 0 {
		return name, nil
	}
	tracked, err := query[string](ctx, db, trackedQuery, map[string]interface{}{"name": name})
	if err != nil {
		return "", err
	}
	if len(tracked) == 0 {
		return "", fmt.Errorf("there is no project named %q", name)
	}
	return tracked[0], nil
}

func collectionMembers(ctx context.Context, db database.DBConnection, key string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	a, err := collectionAccess(ctx, db, user, key, nil)
	if err != nil {
		return nil, err
	}
	return memberList(ctx, db, a)
}

func setCollectionMember(ctx context.Context, db database.DBConnection, key, username, role, email string) (interface{}, error) {
	return setMember(ctx, db, sharing{auth.SharedCollection, "software_collection", collectionAccess, collectionMembersQuery}, key, username, role, email)
}
