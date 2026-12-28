package releases

import "testing"

func TestScanErrorsByOrg(t *testing.T) {
	failures := []scanFailure{
		{Owner: "Acme", Name: "big", Reason: "took longer than 30m0s"},
		{Owner: "acme", Name: "secret", Private: true, Reason: "crashed"},
	}
	if got := scanErrorsByOrg(failures, nil)["acme"]; len(got) != 1 || got[0] != "Acme/big: took longer than 30m0s" {
		t.Fatalf("outsider saw %v", got)
	}
	if got := scanErrorsByOrg(failures, []string{"ACME"})["acme"]; len(got) != 2 {
		t.Fatalf("member saw %v", got)
	}
}
