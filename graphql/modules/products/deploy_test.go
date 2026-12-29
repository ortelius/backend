package products

import "testing"

func TestParseMappings(t *testing.T) {
	one := func(endpoint string) []interface{} {
		return []interface{}{map[string]interface{}{"name": "acme/app", "endpoint": endpoint}}
	}
	got, err := parseMappings(one("  dh-staging "))
	if err != nil || got[0] != (endpointMapping{"acme/app", "dh-staging"}) {
		t.Errorf("trimmed name: %v %v", got, err)
	}
	for _, bad := range []string{"", "  ", "/x", "a/b/c", "a<script>"} {
		if _, err := parseMappings(one(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := parseMappings(nil); err == nil {
		t.Error("accepted no components")
	}
}
