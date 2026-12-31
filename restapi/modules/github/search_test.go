package github

import (
	"slices"
	"testing"
)

func TestGithubSearchQueries(t *testing.T) {
	cases := map[string][]string{
		"openvex":      {"user:openvex fork:true is:public", "openvex in:name is:public"},
		"openvex/spec": {"spec in:name user:openvex fork:true is:public"},
		"open vex":     {"open vex in:name is:public"},
	}
	for query, want := range cases {
		if got := githubSearchQueries(query); !slices.Equal(got, want) {
			t.Errorf("githubSearchQueries(%q) = %q, want %q", query, got, want)
		}
	}
}
