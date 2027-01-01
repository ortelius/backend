package notify

import (
	"bytes"
	"fmt"
	"html/template"
	"net/url"
	"slices"
	"strings"
)

// The most findings listed in one email; the rest are counted.
const listed = 50

type line struct {
	CVE, CVELink, Severity, Package, Release, ReleaseLink, Versions, Endpoints string
}

var emailTemplate = template.Must(template.New("cve").Parse(`<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"></head>
<body style="margin: 0; font-family: Arial, sans-serif; line-height: 1.5; color: #222222;">
	<div style="max-width: 720px; margin: 0 auto; padding: 16px;">
		<h2>{{.Heading}}</h2>
		<p>Hello {{.Username}},</p>
		<p>Ortelius found vulnerabilities that are new to software you follow.</p>
		{{range .Sections}}{{if .Lines}}<h3>{{.Title}}</h3>
		<table style="border-collapse: collapse; width: 100%; font-size: 14px;">
			<tr style="background-color: #f2f2f2; text-align: left;"><th style="padding: 6px;">CVE</th><th style="padding: 6px;">Severity</th><th style="padding: 6px;">Package</th><th style="padding: 6px;">Release</th></tr>
			{{range .Lines}}<tr style="border-bottom: 1px solid #dddddd; vertical-align: top;">
				<td style="padding: 6px;"><a href="{{.CVELink}}">{{.CVE}}</a></td>
				<td style="padding: 6px;">{{.Severity}}</td>
				<td style="padding: 6px;">{{.Package}}</td>
				<td style="padding: 6px;"><a href="{{.ReleaseLink}}">{{.Release}}</a> {{.Versions}}{{if .Endpoints}}<br>On: {{.Endpoints}}{{end}}</td>
			</tr>{{end}}
		</table>{{end}}{{end}}
		{{if .More}}<p>And {{.More}} more. Sign in to Ortelius to see them all.</p>{{end}}
		<p style="font-size: 12px; color: #666666;">You receive this because you are a member of an organization, product or collection holding this software, or asked to hear about an organization you monitor. <a href="{{.Settings}}">Change or stop these emails</a>.</p>
	</div>
</body>
</html>
`))

// renderEmail lists deployed findings first, then the most severe.
func renderEmail(baseURL, username string, findings []Finding) (subject, body string, err error) {
	base := strings.TrimRight(baseURL, "/")
	sorted := slices.Clone(findings)
	slices.SortStableFunc(sorted, func(a, b Finding) int {
		switch {
		case a.Deployed != b.Deployed:
			if a.Deployed {
				return -1
			}
			return 1
		case a.Score != b.Score:
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Release+a.CVE, b.Release+b.CVE)
	})

	var deployed, published []line
	for i, f := range sorted {
		if i == listed {
			break
		}
		l := line{
			CVE: f.CVE, CVELink: base + "/vulnerability/" + url.PathEscape(f.CVE),
			Severity: f.Severity, Package: f.Package, Release: f.Release,
			ReleaseLink: base + "/release/" + url.PathEscape(f.Release),
			Versions:    strings.Join(f.Versions, ", "), Endpoints: strings.Join(f.Endpoints, ", "),
		}
		if len(f.Versions) > 0 {
			l.ReleaseLink += "?version=" + url.QueryEscape(slices.Max(f.Versions))
		}
		if f.Deployed {
			deployed = append(deployed, l)
		} else {
			published = append(published, l)
		}
	}

	noun := "vulnerabilities"
	if len(sorted) == 1 {
		noun = "vulnerability"
	}
	heading := fmt.Sprintf("%d new %s in your software", len(sorted), noun)
	if len(deployed) > 0 {
		heading += ", including deployed endpoints"
	}

	var buf bytes.Buffer
	err = emailTemplate.Execute(&buf, map[string]any{
		"Heading": heading, "Username": username, "Settings": base + "/profile#notifications",
		"More": max(len(sorted)-listed, 0),
		"Sections": []map[string]any{
			{"Title": "On deployed endpoints", "Lines": deployed},
			{"Title": "In published releases", "Lines": published},
		},
	})
	return heading, buf.String(), err
}
