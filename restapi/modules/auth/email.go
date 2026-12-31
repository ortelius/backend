// Package auth provides email services for user invitations.
package auth

import (
	"bytes"
	"fmt"
	"html"
	"html/template"
	"net/smtp"
	"os"

	"github.com/ortelius/ortelius/v12/model"
)

// EmailConfig holds email service configuration
type EmailConfig struct {
	SMTPHost     string
	SMTPPort     string
	SMTPUsername string
	SMTPPassword string
	FromEmail    string
	FromName     string
	BaseURL      string // Base URL for invitation links
}

// LoadEmailConfig loads email configuration from environment
func LoadEmailConfig() *EmailConfig {
	return &EmailConfig{
		SMTPHost:     getEnv("SMTP_HOST", "smtp.gmail.com"),
		SMTPPort:     getEnv("SMTP_PORT", "587"),
		SMTPUsername: getEnv("SMTP_USERNAME", ""),
		SMTPPassword: getEnv("SMTP_PASSWORD", ""),
		FromEmail:    getEnv("SMTP_FROM_EMAIL", "noreply@ortelius.com"),
		FromName:     getEnv("SMTP_FROM_NAME", "Ortelius System"),
		BaseURL:      getEnv("BASE_URL", "http://localhost:3000"),
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// InvitationEmailData holds data for invitation email template
type InvitationEmailData struct {
	Username       string
	Email          string
	Role           string
	InvitedBy      string // empty when the person signed themselves up
	Org            string
	SharedKind     string // "product" or "collection", when one was shared
	SharedName     string
	InvitationLink string
	ExpiresIn      string
}

// roleTitle is the name the app shows for a stored role
func roleTitle(role string) string {
	switch role {
	case "owner", "admin":
		return "Administrator"
	case "editor":
		return "Contributor"
	default:
		return "Viewer"
	}
}

// SendInvitationEmail sends an invitation email to a new user
func SendInvitationEmail(config *EmailConfig, invitation *model.Invitation) error {
	data := InvitationEmailData{
		Username:       invitation.Username,
		Email:          invitation.Email,
		Role:           roleTitle(invitation.Role),
		InvitedBy:      invitation.InvitedBy,
		Org:            invitation.Org,
		SharedKind:     invitation.SharedKind,
		SharedName:     invitation.SharedName,
		InvitationLink: fmt.Sprintf("%s/invitation/%s", config.BaseURL, invitation.Token),
		ExpiresIn:      "48 hours",
	}

	if config.SMTPUsername == "" || config.SMTPPassword == "" {
		// Email not configured - log the invitation link instead
		fmt.Printf(`
════════════════════════════════════════════════════════════════
📧 EMAIL NOT CONFIGURED - INVITATION LINK
════════════════════════════════════════════════════════════════

SMTP is not configured. Send this invitation link to the user:

User:     %s
Email:    %s
Role:     %s
Link:     %s

Valid for: %s

════════════════════════════════════════════════════════════════
`, data.Username, data.Email, data.Role, data.InvitationLink, data.ExpiresIn)
		return nil
	}

	subject := "You're invited to Ortelius"
	body, err := renderInvitationEmail(data)
	if err != nil {
		return fmt.Errorf("failed to render email template: %w", err)
	}

	return sendEmail(config, data.Email, subject, body)
}

// SendPasswordResetEmail sends a password reset email
func SendPasswordResetEmail(config *EmailConfig, email, username, token string) error {
	if config.SMTPUsername == "" || config.SMTPPassword == "" {
		resetLink := fmt.Sprintf("%s/reset-password/%s", config.BaseURL, token)
		fmt.Printf(`
════════════════════════════════════════════════════════════════
📧 PASSWORD RESET LINK
════════════════════════════════════════════════════════════════

Email:    %s
Link:     %s

Valid for: 1 hour

════════════════════════════════════════════════════════════════
`, email, resetLink)
		return nil
	}

	resetLink := fmt.Sprintf("%s/reset-password/%s", config.BaseURL, token)

	subject := "Reset your Ortelius password"
	body := fmt.Sprintf(`
<html>
<body style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
	<h2>Password Reset Request</h2>
	<p>You requested to reset your Ortelius password. Your username is <strong>%s</strong>.</p>
	<p>Click the link below to reset your password:</p>
	<p><a href="%s" style="background-color: #4CAF50; color: white; padding: 10px 20px; text-decoration: none; border-radius: 4px; display: inline-block;">Reset Password</a></p>
	<p>This link will expire in 1 hour.</p>
	<p>If you didn't request this, please ignore this email.</p>
	<hr>
	<p style="color: #666; font-size: 12px;">Ortelius System</p>
</body>
</html>
`, html.EscapeString(username), resetLink)

	return sendEmail(config, email, subject, body)
}

// renderInvitationEmail renders the invitation email template
func renderInvitationEmail(data InvitationEmailData) (string, error) {
	tmpl := `
<!DOCTYPE html>
<html>
<head>
	<meta charset="UTF-8">
</head>
<body style="margin: 0; font-family: Arial, sans-serif; line-height: 1.6; color: #222222;">
	<div style="max-width: 640px; margin: 0 auto; padding: 16px;">
		<div style="background-color: #4CAF50; color: #ffffff; padding: 20px; text-align: center; border-radius: 8px;">
			<h1 style="margin: 0; font-size: 24px;">You're Invited to Ortelius!</h1>
		</div>

		<p>Hello,</p>

		<p>{{if .InvitedBy}}<strong>{{.InvitedBy}}</strong> has invited you{{else}}You have been invited{{end}} to collaborate{{if .Org}} on <strong>{{.Org}}</strong>{{end}}{{if .SharedName}} on the {{.SharedKind}} <strong>{{.SharedName}}</strong>{{end}} in Ortelius, a platform for tracking software releases, deployment information, and newly disclosed vulnerabilities.</p>

		<h3>Your Access Details</h3>
		<div style="background-color: #f2f2f2; padding: 8px 20px; border-radius: 8px;">
			{{if .InvitedBy}}<p><strong>Invited by:</strong> {{.InvitedBy}}</p>{{end}}
			{{if .Org}}<p><strong>Organization:</strong> {{.Org}}</p>{{end}}
			{{if .SharedName}}<p><strong>Shared {{.SharedKind}}:</strong> {{.SharedName}}</p>{{end}}
			<p><strong>Access Role:</strong> {{.Role}}</p>
			<p><strong>Username:</strong> {{.Username}}</p>
			<p><strong>Email:</strong> {{.Email}}</p>
		</div>

		<h3>Activate Your Account</h3>
		<p>Your account has been created for you. To get started, accept your invitation and create your password. You will then be able to sign in using the username provided above and your new password.</p>

		<a href="{{.InvitationLink}}" style="display: block; background-color: #4CAF50; color: #ffffff; padding: 18px; text-align: center; text-decoration: none; font-weight: bold; border-radius: 8px;">Accept Invitation &amp; Create Password</a>

		<p>This invitation expires in {{.ExpiresIn}}.</p>
		<p>If you were not expecting this invitation, you can safely ignore this email.</p>
	</div>
</body>
</html>
`

	t, err := template.New("invitation").Parse(tmpl)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return "", err
	}

	return buf.String(), nil
}

// sendEmail sends an email using SMTP
func sendEmail(config *EmailConfig, to, subject, htmlBody string) error {
	auth := smtp.PlainAuth("", config.SMTPUsername, config.SMTPPassword, config.SMTPHost)

	msg := []byte(fmt.Sprintf(
		"From: %s <%s>\r\n"+
			"To: %s\r\n"+
			"Subject: %s\r\n"+
			"MIME-Version: 1.0\r\n"+
			"Content-Type: text/html; charset=UTF-8\r\n"+
			"\r\n"+
			"%s",
		config.FromName, config.FromEmail, to, subject, htmlBody,
	))

	addr := fmt.Sprintf("%s:%s", config.SMTPHost, config.SMTPPort)
	return smtp.SendMail(addr, auth, config.FromEmail, []string{to}, msg)
}
