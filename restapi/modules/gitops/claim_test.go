package gitops

import "testing"

func TestClaim(t *testing.T) {
	config := &Config{Orgs: []Org{{Name: "taken", Members: []Member{{Username: "bo", Role: "owner"}}}}}
	if claim(config, "taken", "Taken", "ada") {
		t.Error("an organization with members must not be claimed")
	}
	if !claim(config, "fresh", "Fresh", "ada") {
		t.Fatal("a new organization should be claimed")
	}
	if claim(config, "fresh", "Fresh", "eve") {
		t.Error("the second person must not claim it")
	}
	if got := findOrg(config, "fresh").Members; len(got) != 1 || got[0].Username != "ada" || got[0].Role != "owner" {
		t.Errorf("members = %+v", got)
	}
}
