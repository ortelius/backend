// Package notify emails people about CVEs newly found in the software they
// follow, in published releases and on deployed endpoints.
//
// notification_log holds one document per finding (release, CVE, package, and
// whether it is deployed). A finding is new the first time it is put there, so
// a later version or another endpoint with the same CVE does not alert again.
package notify

import (
	"context"
	"log"
	"os"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/restapi/modules/auth"
)

const (
	interval = 15 * time.Minute
	// Rows are read again for this long, in case a scan was still writing.
	overlap = time.Hour
	// The most findings one pass takes; the rest wait for the next.
	claimLimit = 5000
)

// When a finding is sent.
const (
	tierUrgent = "urgent" // critical or high on a deployed endpoint: the next pass
	tierDaily  = "daily"  // critical or high in a published release only
	tierWeekly = "weekly" // everything else
)

const stateQuery = `RETURN DOCUMENT(notification_log, "state")`

const saveStateQuery = `
UPSERT { _key: "state" }
INSERT MERGE(@state, { _key: "state" })
UPDATE @state
IN notification_log
`

// Records the findings not seen before. Inserting an existing key is ignored,
// which is what makes a finding new only once. @baseline marks them as already
// sent, so that turning notifications on does not send the whole backlog.
const collectQuery = `
FOR l IN cve_lifecycle
	FILTER l.created_at >= @since
	FILTER l.is_remediated == false
	COLLECT release = l.release_name, cve = l.cve_id, package = l.package,
		deployed = l.endpoint_name != "_release_tracking_"
		AGGREGATE ratings = UNIQUE(l.severity_rating), score = MAX(l.severity_score),
			versions = UNIQUE(l.introduced_version), endpoints = UNIQUE(l.endpoint_name)
	LET severity = UPPER(FIRST(ratings) || "UNKNOWN")
	LET serious = severity IN ["CRITICAL", "HIGH"]
	INSERT {
		_key: MD5(CONCAT_SEPARATOR("|", release, cve, package, deployed ? "d" : "p")),
		deployed_key: MD5(CONCAT_SEPARATOR("|", release, cve, package, "d")),
		release, cve, package, deployed, severity, score, versions,
		endpoints: deployed ? endpoints : [],
		tier: serious ? (deployed ? "urgent" : "daily") : "weekly",
		found_at: @now,
		sent_at: @baseline ? @now : null
	} INTO notification_log OPTIONS { ignoreErrors: true }
`

// Takes the findings due to be sent. Two servers cannot both take one: the
// second update conflicts and that pass does nothing.
const claimQuery = `
FOR n IN notification_log
	FILTER n.sent_at == null AND n.tier IN @tiers
	LIMIT @limit
	UPDATE n WITH { sent_at: @now } IN notification_log
	RETURN OLD
`

const releaseClaimQuery = `
FOR key IN @keys
	UPDATE key WITH { sent_at: null } IN notification_log
`

// Who is told about each release: members of its organization, of a product
// holding it and of a collection holding it or its organization, and those who
// monitor the organization and asked to be told. A private release is only
// ever sent to members of its organization.
const audienceQuery = `
FOR name IN @names
	LET versions = (FOR r IN release FILTER r.name == name RETURN { org: r.org, public: r.is_public == true })
	FILTER LENGTH(versions) > 0
	LET org = FIRST(versions).org
	LET public = false NOT IN versions[*].public
	LET inProducts = (
		FOR p IN product
			FILTER name IN (p.releases || [])[*].name
			RETURN APPEND([DOCUMENT("users", p.userid).username], (p.members || [])[*].username)
	)
	LET inCollections = (
		FOR c IN software_collection
			FILTER org IN (c.orgs || []) OR name IN (c.projects || [])
			RETURN APPEND([DOCUMENT("users", c.userid).username], (c.members || [])[*].username)
	)
	LET shared = FLATTEN(APPEND(inProducts, inCollections))
	FOR u IN users
		FILTER u.is_active == true AND u.status NOT IN ["pending", "removed"]
		FILTER u.email != null AND u.email != ""
		LET member = org IN (u.orgs || [])
		FILTER public OR member
		FILTER (u.notify_off != true AND (member OR u.username IN shared))
			OR (u.notify_monitored == true AND org IN (u.favorite_orgs || []))
		RETURN { release: name, username: u.username, email: u.email }
`

// Finding is one document of notification_log.
type Finding struct {
	Key         string   `json:"_key"`
	DeployedKey string   `json:"deployed_key"`
	Release     string   `json:"release"`
	CVE         string   `json:"cve"`
	Package     string   `json:"package"`
	Deployed    bool     `json:"deployed"`
	Severity    string   `json:"severity"`
	Score       float64  `json:"score"`
	Versions    []string `json:"versions"`
	Endpoints   []string `json:"endpoints"`
}

type recipient struct {
	Release  string `json:"release"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

type state struct {
	CollectedAt string `json:"collected_at"`
	DailyAt     string `json:"daily_at"`
	WeeklyAt    string `json:"weekly_at"`
}

type sender func(to, subject, body string) error

// Start checks for new findings until ctx ends. It does nothing unless
// NOTIFY_ENABLED is "true" and SMTP is configured, so that a developer's copy
// pointed at real data does not email anyone.
func Start(ctx context.Context, db database.DBConnection) {
	if os.Getenv("NOTIFY_ENABLED") != "true" {
		return
	}
	config := auth.LoadEmailConfig()
	if config.SMTPUsername == "" || config.SMTPPassword == "" {
		log.Println("CVE notifications are enabled but email is not configured; not starting")
		return
	}
	send := func(to, subject, body string) error { return auth.SendEmail(config, to, subject, body) }

	log.Printf("CVE notifications: checking every %s", interval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := run(ctx, db, config.BaseURL, send, time.Now().UTC()); err != nil {
			log.Printf("CVE notifications: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// run is one pass: record what is new, then send what is due.
func run(ctx context.Context, db database.DBConnection, baseURL string, send sender, now time.Time) error {
	stamp := now.Format(time.RFC3339)
	states, err := rows[*state](ctx, db, stateQuery, nil)
	if err != nil {
		return err
	}

	baseline := len(states) == 0 || states[0] == nil
	next := state{CollectedAt: stamp, DailyAt: stamp, WeeklyAt: stamp}
	since := ""
	tiers := []string{tierUrgent}
	if !baseline {
		last := *states[0]
		if t, err := time.Parse(time.RFC3339, last.CollectedAt); err == nil {
			since = t.Add(-overlap).Format(time.RFC3339)
		}
		if due(last.DailyAt, now, 24*time.Hour) {
			tiers = append(tiers, tierDaily)
		} else {
			next.DailyAt = last.DailyAt
		}
		if due(last.WeeklyAt, now, 7*24*time.Hour) {
			tiers = append(tiers, tierWeekly)
		} else {
			next.WeeklyAt = last.WeeklyAt
		}
	}

	if _, err := rows[any](ctx, db, collectQuery, map[string]interface{}{"since": since, "now": stamp, "baseline": baseline}); err != nil {
		return err
	}
	if !baseline {
		if err := deliver(ctx, db, baseURL, send, tiers, stamp); err != nil {
			return err
		}
	}
	_, err = rows[any](ctx, db, saveStateQuery, map[string]interface{}{"state": next})
	return err
}

func due(last string, now time.Time, every time.Duration) bool {
	t, err := time.Parse(time.RFC3339, last)
	return err != nil || now.Sub(t) >= every
}

// deliver sends each person one email with everything of theirs that is due.
func deliver(ctx context.Context, db database.DBConnection, baseURL string, send sender, tiers []string, now string) error {
	findings, err := rows[Finding](ctx, db, claimQuery, map[string]interface{}{"tiers": tiers, "now": now, "limit": claimLimit})
	if err != nil || len(findings) == 0 {
		return err
	}

	// A release finding already reported as deployed is not sent a second time.
	deployed, err := rows[string](ctx, db, `FOR k IN @keys FILTER DOCUMENT("notification_log", k) != null RETURN k`,
		map[string]interface{}{"keys": deployedKeys(findings)})
	if err != nil {
		return err
	}
	byRelease := map[string][]Finding{}
	names := []string{}
	for _, f := range withoutRepeats(findings, deployed) {
		if byRelease[f.Release] == nil {
			names = append(names, f.Release)
		}
		byRelease[f.Release] = append(byRelease[f.Release], f)
	}

	people, err := rows[recipient](ctx, db, audienceQuery, map[string]interface{}{"names": names})
	if err != nil {
		release(ctx, db, findings)
		return err
	}
	theirs := map[string][]Finding{}
	emails := map[string]string{}
	for _, p := range people {
		theirs[p.Username] = append(theirs[p.Username], byRelease[p.Release]...)
		emails[p.Username] = p.Email
	}

	sent, failed := 0, 0
	for username, list := range theirs {
		subject, body, err := renderEmail(baseURL, username, list)
		if err == nil {
			err = send(emails[username], subject, body)
		}
		if err != nil {
			failed++
			log.Printf("CVE notifications: could not email %s: %v", username, err)
			continue
		}
		sent++
	}
	// When no email at all got through, mail is down: try these again later.
	if failed > 0 && sent == 0 {
		release(ctx, db, findings)
	}
	return nil
}

func deployedKeys(findings []Finding) []string {
	keys := []string{}
	for _, f := range findings {
		if !f.Deployed {
			keys = append(keys, f.DeployedKey)
		}
	}
	return keys
}

func withoutRepeats(findings []Finding, deployed []string) []Finding {
	known := map[string]bool{}
	for _, k := range deployed {
		known[k] = true
	}
	out := []Finding{}
	for _, f := range findings {
		if f.Deployed || !known[f.DeployedKey] {
			out = append(out, f)
		}
	}
	return out
}

func release(ctx context.Context, db database.DBConnection, findings []Finding) {
	keys := make([]string, len(findings))
	for i, f := range findings {
		keys[i] = f.Key
	}
	if _, err := rows[any](ctx, db, releaseClaimQuery, map[string]interface{}{"keys": keys}); err != nil {
		log.Printf("CVE notifications: could not requeue %d findings: %v", len(keys), err)
	}
}

// rows runs a query and reads every result.
func rows[T any](ctx context.Context, db database.DBConnection, query string, bind map[string]interface{}) ([]T, error) {
	cursor, err := db.Database.Query(ctx, query, &arangodb.QueryOptions{BindVars: bind})
	if err != nil {
		return nil, err
	}
	defer cursor.Close()
	out := []T{}
	for cursor.HasMore() {
		var row T
		if _, err := cursor.ReadDocument(ctx, &row); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, nil
}
