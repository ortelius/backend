package lifecycle

import (
	"testing"
	"time"
)

func TestPlanRecords(t *testing.T) {
	at := func(day int) time.Time { return time.Date(2026, 1, day, 0, 0, 0, 0, time.UTC) }
	cves := []CVEInfo{
		{CVEID: "new", Package: "p", Published: at(25)},
		{CVEID: "new", Package: "p", Published: at(25)}, // listed twice
		{CVEID: "carried", Package: "p", Published: at(5)},
		{CVEID: "again", Package: "p", Published: at(5)},
	}
	inserts, updates := planRecords("e", "r", "2", cves,
		[]RecordedCVE{{Key: "k", CVEID: "again", Package: "p", Root: at(8)}},
		[]RecordedCVE{{CVEID: "carried", Package: "p", Root: at(3)}},
		at(10), at(20), at(20))

	if len(inserts) != 2 || len(updates) != 1 {
		t.Fatalf("got %d inserts, %d updates", len(inserts), len(updates))
	}
	if inserts[0]["root_introduced_at"] != at(10) || inserts[0]["disclosed_after_deployment"] != true {
		t.Errorf("new: %v", inserts[0])
	}
	if inserts[1]["root_introduced_at"] != at(3) || inserts[1]["disclosed_after_deployment"] != true {
		t.Errorf("carried forward: %v", inserts[1])
	}
	if updates[0]["_key"] != "k" || updates[0]["root_introduced_at"] != at(8) {
		t.Errorf("reopened: %v", updates[0])
	}
}
