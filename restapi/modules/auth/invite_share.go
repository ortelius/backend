// Inviting someone to Ortelius by sharing something with them.
package auth

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/restapi/modules/gitops"
	"github.com/ortelius/ortelius/v12/restapi/modules/rbac"
)

var (
	inviteUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,64}$`)
	inviteEmailRe    = regexp.MustCompile(`^[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+$`)
)

// InviteNewUser creates a pending account for someone who has not signed up.
// Like every account, it is listed in rbac.yaml, or the next sync would
// deactivate it. The email address is only ever stored in the database. The
// caller sends the invitation with SendShareInvitation.
func InviteNewUser(ctx context.Context, db database.DBConnection, username, email, invitedBy string) (*model.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return nil, fmt.Errorf("there is no user named %q. To invite them, add their email address", username)
	}
	if !inviteUsernameRe.MatchString(username) {
		return nil, fmt.Errorf("username must be 3-64 characters: letters, digits, dot, dash, underscore")
	}
	if !inviteEmailRe.MatchString(email) {
		return nil, fmt.Errorf("enter a valid email address")
	}
	if _, err := getUserByEmail(ctx, db, email); err == nil {
		return nil, fmt.Errorf("that email is already in use by another account. Share with their username")
	}

	yaml, err := gitops.AddInvitedUser(username, invitedBy)
	if err != nil {
		return nil, fmt.Errorf("could not create the account: %w", err)
	}
	config, err := rbac.LoadRBACConfig(yaml)
	if err != nil {
		return nil, fmt.Errorf("could not create the account: %w", err)
	}
	if _, err := rbac.ApplyRBAC(db, config, MakeUserCreator(db, LoadEmailConfig())); err != nil {
		return nil, fmt.Errorf("could not create the account: %w", err)
	}

	user, err := getUserByUsername(ctx, db, username)
	if err != nil {
		return nil, fmt.Errorf("could not create the account: %w", err)
	}
	user.Email = email
	if err := updateUser(ctx, db, user); err != nil {
		return nil, fmt.Errorf("could not save the email address: %w", err)
	}
	return user, nil
}

// SendShareInvitation emails a pending user a new invitation that says what was
// shared with them. They need it to set a password before they can open it.
func SendShareInvitation(ctx context.Context, db database.DBConnection, user model.User, n ShareNotice) error {
	if user.Email == "" {
		return fmt.Errorf("%s has no email address to invite", user.Username)
	}
	token, err := GenerateRandomString(32)
	if err != nil {
		return fmt.Errorf("failed to generate token: %w", err)
	}
	invitation := model.NewInvitation(user.Username, user.Email, token, n.Role)
	invitation.InvitedBy = n.SharedBy
	if n.Kind == SharedOrganization {
		invitation.Org = n.Name
	} else {
		invitation.SharedKind, invitation.SharedName = n.Kind, n.Name
	}
	return saveAndSendInvitation(ctx, db, LoadEmailConfig(), invitation)
}
