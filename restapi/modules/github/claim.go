// Package github provides ownership of newly imported organizations.
package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/restapi/modules/gitops"
	"github.com/ortelius/ortelius/v12/restapi/modules/rbac"
	"github.com/ortelius/ortelius/v12/util"
)

// claimOwners makes the user Administrator of each imported repository owner
// that no one belongs to yet, once GitHub confirms they control that account.
// It returns a sentence for each owner worth telling the user about.
func claimOwners(ctx context.Context, db database.DBConnection, user *model.User, repos []string, createUser rbac.UserCreator) []string {
	var notes, seen []string
	token, tokenErr := util.DecryptToken(user.GitHubToken)

	for _, repo := range repos {
		owner, _, _ := strings.Cut(repo, "/")
		name := strings.ToLower(owner)
		if slices.Contains(seen, name) {
			continue
		}
		seen = append(seen, name)

		if taken, err := orgHasMembers(ctx, db, name); err != nil || taken {
			continue
		}
		unconfirmed := fmt.Sprintf("You were not made Administrator of %s: GitHub did not confirm that you control it.", owner)
		if tokenErr != nil || !controlsAccount(ctx, githubAPI, token, owner) {
			notes = append(notes, unconfirmed)
			continue
		}

		claim := user.Username + "/" + name
		rbac.Claiming.Store(claim, true)
		yaml, claimed, err := gitops.ClaimOrg(owner, user.Username)
		if err == nil && claimed {
			err = applyRBAC(db, yaml, createUser)
		}
		rbac.Claiming.Delete(claim)
		switch {
		case err != nil:
			fmt.Printf("Failed to make %s the owner of %s: %v\n", user.Username, name, err)
			notes = append(notes, fmt.Sprintf("Could not make you Administrator of %s. Please try again.", owner))
		case claimed:
			notes = append(notes, fmt.Sprintf("You are now the Administrator of %s (reload to see it).", owner))
		}
	}
	return notes
}

func applyRBAC(db database.DBConnection, yaml string, createUser rbac.UserCreator) error {
	config, err := rbac.LoadRBACConfig(yaml)
	if err != nil {
		return err
	}
	_, err = rbac.ApplyRBAC(db, config, createUser)
	return err
}

func orgHasMembers(ctx context.Context, db database.DBConnection, name string) (bool, error) {
	cursor, err := db.Database.Query(ctx, `FOR u IN users FILTER @name IN (u.orgs[* RETURN LOWER(CURRENT)]) LIMIT 1 RETURN 1`,
		&arangodb.QueryOptions{BindVars: map[string]interface{}{"name": name}})
	if err != nil {
		return false, err
	}
	defer cursor.Close()
	return cursor.HasMore(), nil
}

// controlsAccount reports whether the GitHub user behind token is the account
// named owner, or an administrator of the organization of that name. The token
// comes from GitHub's sign-in, unlike the installation id in the callback URL.
func controlsAccount(ctx context.Context, api, token, owner string) bool {
	client := &http.Client{Timeout: 10 * time.Second}
	get := func(path string, into interface{}) bool {
		req, err := http.NewRequestWithContext(ctx, "GET", api+path, nil)
		if err != nil {
			return false
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(into) == nil
	}

	var me struct {
		Login string `json:"login"`
	}
	if get("/user", &me) && strings.EqualFold(me.Login, owner) {
		return true
	}
	var membership struct {
		State string `json:"state"`
		Role  string `json:"role"`
	}
	return get("/user/memberships/orgs/"+url.PathEscape(owner), &membership) &&
		membership.State == "active" && membership.Role == "admin"
}
