package model

import "testing"

func TestOrgRole(t *testing.T) {
	u := &User{Role: "owner", Orgs: []string{"a", "b"}, OrgRoles: map[string]string{"a": "owner", "b": "viewer", "gone": "owner"}}
	for org, want := range map[string]string{"a": "owner", "b": "viewer", "gone": "", "c": ""} {
		if got := u.OrgRole(org); got != want {
			t.Errorf("OrgRole(%q) = %q, want %q", org, got, want)
		}
	}
	unsynced := &User{Role: "editor", Orgs: []string{"a"}}
	if got := unsynced.OrgRole("a"); got != "editor" {
		t.Errorf("unsynced role = %q, want editor", got)
	}
}
