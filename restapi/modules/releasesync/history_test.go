package releasesync

import "testing"

func TestMayEnd(t *testing.T) {
	by := Author{User: "sam", Orgs: []string{"acme"}}
	mine := map[string]interface{}{"added_by": "sam"}
	colleague := map[string]interface{}{"added_by": "kim", "added_by_orgs": []interface{}{"acme"}}
	stranger := map[string]interface{}{"added_by": "lee", "added_by_orgs": []interface{}{"other"}}
	cluster := map[string]interface{}{}
	for name, c := range map[string]struct {
		syncs []map[string]interface{}
		want  bool
	}{
		"nothing":             {nil, false},
		"own":                 {[]map[string]interface{}{mine, colleague}, true},
		"another org":         {[]map[string]interface{}{stranger}, false},
		"also cluster synced": {[]map[string]interface{}{mine, cluster}, false},
	} {
		if got := MayEnd(c.syncs, "", by); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
	synced := []map[string]interface{}{cluster}
	if !MayEnd(synced, "acme", by) || MayEnd(synced, "other", by) {
		t.Error("cluster records are removable by the owning organization only")
	}
}
