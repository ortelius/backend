package notify

import (
	"strings"
	"testing"
	"time"
)

func TestRenderEmail(t *testing.T) {
	subject, body, err := renderEmail("https://example.test/", "sam", []Finding{
		{CVE: "CVE-2", Release: "org/lib", Severity: "HIGH", Versions: []string{"1.0"}},
		{CVE: "CVE-1", Release: "org/app", Severity: "CRITICAL", Deployed: true, Endpoints: []string{"<prod>"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if subject != "2 new vulnerabilities in your software, including deployed endpoints" {
		t.Errorf("subject = %q", subject)
	}
	if strings.Index(body, "CVE-1") > strings.Index(body, "CVE-2") {
		t.Error("deployed findings should come first")
	}
	if strings.Contains(body, "<prod>") {
		t.Error("names must be escaped")
	}
	if !strings.Contains(body, "https://example.test/profile#notifications") {
		t.Error("missing the link to stop the emails")
	}
}

func TestWithoutRepeats(t *testing.T) {
	got := withoutRepeats([]Finding{
		{Key: "p1", DeployedKey: "d1"}, {Key: "p2", DeployedKey: "d2"}, {Key: "d1", DeployedKey: "d1", Deployed: true},
	}, []string{"d1"})
	if len(got) != 2 || got[0].Key != "p2" || got[1].Key != "d1" {
		t.Errorf("got %+v", got)
	}
}

func TestDue(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	if !due("2027-01-01T12:00:00Z", now, 24*time.Hour) || due("2027-01-02T00:00:00Z", now, 24*time.Hour) {
		t.Error("a daily email is due a day after the last one")
	}
}
