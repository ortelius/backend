package auth

import (
	"strings"
	"testing"
)

func TestRenderShareEmail(t *testing.T) {
	subject, body, err := renderShareEmail("https://example.test/", "bo", ShareNotice{
		Kind: SharedCollection, Name: "OpenSSF <x>\r\nBcc: a@b.c", Key: "12", Role: "viewer", SharedBy: "amy",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(subject, "\r\n") {
		t.Errorf("subject spans lines: %q", subject)
	}
	for _, want := range []string{"<strong>amy</strong> shared", "OpenSSF &lt;x&gt;", "Viewer", "https://example.test/collections?id=12"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q", want)
		}
	}
}
