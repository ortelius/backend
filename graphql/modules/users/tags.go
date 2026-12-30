// Package users provides the tags a user puts on organizations.
package users

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/graphql-go/graphql"
	"github.com/ortelius/ortelius/v12/database"
)

const (
	maxTags      = 10
	maxTagLength = 30
)

// cleanTags trims tags and drops blanks and repeats, ignoring letter case.
func cleanTags(tags []string) ([]string, error) {
	clean := []string{}
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" || slices.ContainsFunc(clean, func(t string) bool { return strings.EqualFold(t, tag) }) {
			continue
		}
		if len([]rune(tag)) > maxTagLength {
			return nil, fmt.Errorf("a tag can have at most %d characters", maxTagLength)
		}
		clean = append(clean, tag)
	}
	if len(clean) > maxTags {
		return nil, fmt.Errorf("an organization can have at most %d tags", maxTags)
	}
	return clean, nil
}

type orgTags struct {
	Org  string   `json:"org"`
	Tags []string `json:"tags"`
}

// Tags are private to the user, so they are kept on the user's own record.
func myOrgTags(ctx context.Context, db database.DBConnection) ([]orgTags, error) {
	username, err := usernameFromContext(ctx)
	if err != nil {
		return nil, err
	}
	cursor, err := db.Database.Query(ctx, `
		FOR u IN users FILTER u.username == @username LIMIT 1
		RETURN (FOR org IN ATTRIBUTES(u.org_tags || {}) RETURN { org: org, tags: u.org_tags[org] })
	`, &arangodb.QueryOptions{BindVars: map[string]interface{}{"username": username}})
	if err != nil {
		return nil, fmt.Errorf("failed to load tags: %w", err)
	}
	defer cursor.Close()

	list := []orgTags{}
	if cursor.HasMore() {
		if _, err := cursor.ReadDocument(ctx, &list); err != nil {
			return nil, fmt.Errorf("failed to read tags: %w", err)
		}
	}
	return list, nil
}

// setOrgTags replaces the tags on one organization; none removes them.
func setOrgTags(ctx context.Context, db database.DBConnection, org string, tags []string) ([]orgTags, error) {
	username, err := usernameFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if org == "" {
		return nil, fmt.Errorf("orgName is required")
	}
	if tags, err = cleanTags(tags); err != nil {
		return nil, err
	}
	entry := map[string][]string{}
	if len(tags) > 0 {
		entry[org] = tags
	}
	cursor, err := db.Database.Query(ctx, `
		FOR u IN users FILTER u.username == @username
		UPDATE u WITH { org_tags: MERGE(UNSET(u.org_tags || {}, @org), @entry) } IN users
		OPTIONS { mergeObjects: false }
	`, &arangodb.QueryOptions{BindVars: map[string]interface{}{"username": username, "org": org, "entry": entry}})
	if err != nil {
		return nil, fmt.Errorf("failed to save tags: %w", err)
	}
	_ = cursor.Close()
	return myOrgTags(ctx, db)
}

var orgTagsType = graphql.NewObject(graphql.ObjectConfig{
	Name: "OrgTags",
	Fields: graphql.Fields{
		"org":  &graphql.Field{Type: graphql.String},
		"tags": &graphql.Field{Type: graphql.NewList(graphql.String)},
	},
})
