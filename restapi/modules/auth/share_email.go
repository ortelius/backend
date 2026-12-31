// Emails telling an existing user that something was shared with them.
package auth

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"log"
	"mime"
	"net/url"
	"strings"
	"sync"

	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/restapi/modules/rbac"
)

// What can be shared, as it is named in the email.
const (
	SharedOrganization = "organization"
	SharedProduct      = "product"
	SharedCollection   = "collection"
)

// ShareNotice is one thing shared with one existing user.
type ShareNotice struct {
	Kind     string // SharedOrganization, SharedProduct or SharedCollection
	Name     string // the object's name, as the user knows it
	Key      string // key of a product or collection
	Role     string // stored role
	SharedBy string // empty when not known, e.g. a change made in rbac.yaml
}

// What a role allows, for each kind of object.
func roleAllows(kind, role string) string {
	switch roleTitle(role) {
	case "Administrator":
		return "You can view and change it, and manage who else has access."
	case "Contributor":
		return "You can view and change it. You cannot manage other users."
	}
	return "You can view it and its vulnerabilities. You cannot make changes."
}

func shareLink(base string, n ShareNotice) string {
	base = strings.TrimRight(base, "/")
	switch n.Kind {
	case SharedProduct:
		return base + "/products?id=" + url.QueryEscape(n.Key)
	case SharedCollection:
		return base + "/collections?id=" + url.QueryEscape(n.Key)
	}
	return base + "/organization?org=" + url.QueryEscape(n.Name)
}

var shareTemplate = template.Must(template.New("share").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="margin: 0; font-family: Arial, sans-serif; line-height: 1.6; color: #222222;">
	<div style="max-width: 640px; margin: 0 auto; padding: 16px;">
		<h2>{{.Heading}}</h2>
		<p>Hello {{.Username}},</p>
		<p>{{if .SharedBy}}<strong>{{.SharedBy}}</strong> shared{{else}}You have been given access to{{end}} the {{.Kind}} <strong>{{.Name}}</strong>{{if .SharedBy}} with you{{end}} in Ortelius.</p>
		<p>{{.What}}</p>
		<div style="background-color: #f2f2f2; padding: 8px 20px; border-radius: 8px;">
			<p><strong>Shared {{.Kind}}:</strong> {{.Name}}</p>
			{{if .SharedBy}}<p><strong>Shared by:</strong> {{.SharedBy}}</p>{{end}}
			<p><strong>Your role:</strong> {{.Role}}. {{.Allows}}</p>
		</div>
		<p><a href="{{.Link}}" style="display: block; background-color: #4CAF50; color: #ffffff; padding: 18px; text-align: center; text-decoration: none; font-weight: bold; border-radius: 8px;">Open the {{.Kind}}</a></p>
		{{if ne .Kind "organization"}}<p>Sharing does not grant access to private software you could not already see.</p>{{end}}
		<p>Sign in as {{.Username}} to open it.</p>
	</div>
</body>
</html>
`))

var sharedContents = map[string]string{
	SharedOrganization: "An organization holds the software published under one owner. You are now one of its members.",
	SharedProduct:      "A product is a tech stack: a set of software components that together make up something that is built or run.",
	SharedCollection:   "A collection is a group of organizations and projects that are followed together.",
}

// oneLine keeps names out of the mail headers' structure.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func renderShareEmail(baseURL, username string, n ShareNotice) (subject, body string, err error) {
	heading := fmt.Sprintf("%s %q was shared with you", strings.ToUpper(n.Kind[:1])+n.Kind[1:], n.Name)
	var buf bytes.Buffer
	err = shareTemplate.Execute(&buf, map[string]string{
		"Heading": heading, "Username": username, "SharedBy": n.SharedBy,
		"Kind": n.Kind, "Name": n.Name, "What": sharedContents[n.Kind],
		"Role": roleTitle(n.Role), "Allows": roleAllows(n.Kind, n.Role),
		"Link": shareLink(baseURL, n),
	})
	return mime.QEncoding.Encode("utf-8", oneLine(heading)), buf.String(), err
}

// NotifyShared emails the user in the background, so a slow or broken mail
// server never fails or delays the change itself. Someone who has not accepted
// their invitation cannot sign in yet, so they get SendShareInvitation instead.
func NotifyShared(user model.User, n ShareNotice) {
	if user.Email == "" || user.Status == "removed" || user.Status == "pending" || user.Username == n.SharedBy {
		return
	}
	config := LoadEmailConfig()
	go func() {
		subject, body, err := renderShareEmail(config.BaseURL, user.Username, n)
		if err == nil {
			if config.SMTPUsername == "" || config.SMTPPassword == "" {
				log.Printf("email not configured: did not tell %s about %s %q", user.Username, n.Kind, n.Name)
				return
			}
			err = sendEmail(config, user.Email, subject, body)
		}
		if err != nil {
			log.Printf("could not tell %s about %s %q: %v", user.Username, n.Kind, n.Name, err)
		}
	}()
}

// Organization membership is applied from rbac.yaml, which does not say who
// made a change. Handlers that know record it here first.
var orgSharers sync.Map // username + "\x00" + org -> username of the sharer

func sharerKey(username, org string) string {
	return username + "\x00" + strings.ToLower(org)
}

// RecordOrgSharer notes who is about to give username access to org. Call the
// returned function once the change has been applied, or has failed, so the
// note is not left to be attributed to a later change.
func RecordOrgSharer(username, org, sharedBy string) (forget func()) {
	key := sharerKey(username, org)
	orgSharers.Store(key, sharedBy)
	return func() { orgSharers.Delete(key) }
}

func init() {
	rbac.OnOrgAccessGranted = func(_ context.Context, user model.User, org, role string) {
		n := ShareNotice{Kind: SharedOrganization, Name: org, Role: role}
		if by, ok := orgSharers.LoadAndDelete(sharerKey(user.Username, org)); ok {
			n.SharedBy, _ = by.(string)
		}
		NotifyShared(user, n)
	}
}
