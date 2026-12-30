// Package gitops provides ownership of newly added organizations.
package gitops

import (
	"fmt"
	"strings"
)

// ClaimOrg makes username the owner of an organization that nobody belongs to
// yet. It reports false, changing nothing, when the organization has members.
func ClaimOrg(orgName, username string) (string, bool, error) {
	name := strings.ToLower(strings.TrimSpace(orgName))
	claimed := false
	yaml, err := mutateRBACRepo(fmt.Sprintf("feat: %s added org %s and owns it", username, name),
		func(config *Config) (bool, error) {
			claimed = claim(config, name, orgName, username)
			return claimed, nil
		})
	if err != nil {
		return "", false, err
	}
	return yaml, claimed, nil
}

func claim(config *Config, name, displayName, username string) bool {
	org := findOrg(config, name)
	if org == nil {
		config.Orgs = append(config.Orgs, Org{Name: name, DisplayName: displayName})
		org = &config.Orgs[len(config.Orgs)-1]
	}
	if len(org.Members) > 0 {
		return false
	}
	org.Members = []Member{{Username: username, Role: "owner"}}
	for _, u := range config.Users {
		if u.Username == username {
			return true
		}
	}
	config.Users = append(config.Users, User{Username: username, AuthProvider: "local"})
	return true
}
