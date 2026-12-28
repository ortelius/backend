package releases

import (
	"context"
	"sort"
	"strings"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
)

// The scanner records a repository here while it is failing to scan. The reason
// stays during a retry and the record is removed once a scan succeeds.
const scanFailureQuery = `
FOR m IN metadata
	FILTER m.type == "scan_status" AND m.reason != null AND m.reason != ""
	RETURN { owner: m.owner, name: m.name, private: m.private, reason: m.reason }
`

type scanFailure struct {
	Owner   string `json:"owner"`
	Name    string `json:"name"`
	Private bool   `json:"private"`
	Reason  string `json:"reason"`
}

// scanErrorsByOrg lists failures per lower-case organization name. A private
// repository is only listed for members of its organization.
func scanErrorsByOrg(failures []scanFailure, userOrgs []string) map[string][]string {
	member := map[string]bool{}
	for _, org := range userOrgs {
		member[strings.ToLower(org)] = true
	}
	out := map[string][]string{}
	for _, f := range failures {
		org := strings.ToLower(f.Owner)
		if f.Private && !member[org] {
			continue
		}
		out[org] = append(out[org], f.Owner+"/"+f.Name+": "+f.Reason)
	}
	for _, list := range out {
		sort.Strings(list)
	}
	return out
}

// addScanErrors sets scan_errors on the organization rows that have failures.
func addScanErrors(ctx context.Context, db database.DBConnection, rows []interface{}, userOrgs []string) error {
	cursor, err := db.Database.Query(ctx, scanFailureQuery, &arangodb.QueryOptions{})
	if err != nil {
		return err
	}
	defer cursor.Close()

	failures := []scanFailure{}
	for cursor.HasMore() {
		var f scanFailure
		if _, err := cursor.ReadDocument(ctx, &f); err != nil {
			return err
		}
		failures = append(failures, f)
	}

	byOrg := scanErrorsByOrg(failures, userOrgs)
	for _, r := range rows {
		if row, ok := r.(map[string]interface{}); ok {
			if name, ok := row["org_name"].(string); ok && len(byOrg[strings.ToLower(name)]) > 0 {
				row["scan_errors"] = byOrg[strings.ToLower(name)]
			}
		}
	}
	return nil
}
