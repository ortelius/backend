package model

import "slices"

// Roles a person holds in an organization or a product. The UI calls the owner
// role Administrator and the editor role Contributor.
const (
	RoleOwner  = "owner"
	RoleEditor = "editor"
	RoleViewer = "viewer"
)

// CanAdminister reports whether the role may manage users.
func CanAdminister(role string) bool { return role == RoleOwner || role == "admin" }

// CanContribute reports whether the role may maintain inventories and tech stacks.
func CanContribute(role string) bool { return CanAdminister(role) || role == RoleEditor }

// RolesByOrg is the user's role in each of their organizations.
func (u *User) RolesByOrg() map[string]string {
	roles := map[string]string{}
	for _, org := range u.Orgs {
		roles[org] = u.OrgRole(org)
	}
	return roles
}

// OrgRole is the user's role in one organization, or "" for a non-member.
// Accounts not synced since per-organization roles were added have only the
// single Role.
func (u *User) OrgRole(org string) string {
	if !slices.Contains(u.Orgs, org) {
		return ""
	}
	if role := u.OrgRoles[org]; role != "" {
		return role
	}
	return u.Role
}
