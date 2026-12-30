package auth

import (
	"strings"
	"testing"
)

func TestInvitationEmail(t *testing.T) {
	body, err := renderInvitationEmail(InvitationEmailData{InvitedBy: "ada", Org: "acme", Role: roleTitle("viewer")})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<strong>ada</strong> has invited you", "on <strong>acme</strong>", "Viewer"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	body, _ = renderInvitationEmail(InvitationEmailData{})
	if strings.Contains(body, "Invited by") {
		t.Error("self sign-up should not name an inviter")
	}
}
