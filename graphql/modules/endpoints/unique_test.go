package endpoints

import "testing"

func TestUniqueVulns(t *testing.T) {
	finding := func(cve, pkg string) map[string]interface{} {
		return map[string]interface{}{"cve_id": cve, "package": pkg, "severity_rating": "HIGH"}
	}
	got := countSeverities(uniqueVulns(
		[]map[string]interface{}{finding("CVE-1", "a@1"), finding("CVE-1", "a@2")},
		[]map[string]interface{}{finding("CVE-1", "a@1"), finding("CVE-2", "a@1")},
	))
	if got["high"] != 3 {
		t.Errorf("high = %d, want 3", got["high"])
	}
}

func TestVulnID(t *testing.T) {
	want := "CVE-2025-1"
	for _, got := range []string{vulnID("ALPINE-CVE-2025-1", nil), vulnID("GHSA-x", []string{"CVE-2025-1"}), vulnID("CVE-2025-1", nil)} {
		if got != want {
			t.Errorf("vulnID = %q, want %q", got, want)
		}
	}
}
