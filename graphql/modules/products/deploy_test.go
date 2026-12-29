package products

import (
	"testing"

	"github.com/ortelius/ortelius/v12/restapi/modules/releasesync"
)

func TestReplaced(t *testing.T) {
	mine := []map[string]interface{}{{"added_by": "sam"}}
	cluster := []map[string]interface{}{{}}
	got := replaced([]deploymentRow{
		{Name: "a", Endpoint: "old", Syncs: mine},
		{Name: "a", Endpoint: "new", Syncs: mine},
		{Name: "a", Endpoint: "cluster", Syncs: cluster},
		{Name: "b", Endpoint: "old", Syncs: mine}, // not being replaced
	}, map[string][]string{"a": {"new"}}, releasesync.Author{User: "sam"})
	if len(got) != 1 || got[0].Name != "a" || got[0].Endpoint != "old" {
		t.Errorf("got %v", got)
	}
}

func TestParseMappings(t *testing.T) {
	one := func(endpoint string) []interface{} {
		return []interface{}{map[string]interface{}{"name": "acme/app", "endpoint": endpoint}}
	}
	got, err := parseMappings(one("  dh-staging "))
	if err != nil || got[0] != (endpointMapping{"acme/app", "dh-staging"}) {
		t.Errorf("trimmed name: %v %v", got, err)
	}
	got, err = parseMappings(one("a/x, b,"))
	if err != nil || len(got) != 2 || got[0].endpoint != "a/x" || got[1].endpoint != "b" {
		t.Errorf("list: %v %v", got, err)
	}
	for _, bad := range []string{"", "  ", ",", "ok, a/b/c", "/x", "a/b/c", "a<script>"} {
		if _, err := parseMappings(one(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := parseMappings(nil); err == nil {
		t.Error("accepted no components")
	}
}
