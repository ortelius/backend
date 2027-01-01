// A person's choices about CVE notification emails.
package auth

import (
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/gofiber/fiber/v3"
	"github.com/ortelius/ortelius/v12/database"
)

// SendEmail sends one HTML email.
func SendEmail(config *EmailConfig, to, subject, htmlBody string) error {
	return sendEmail(config, to, subject, htmlBody)
}

// NotificationSettings are the signed-in person's email choices.
type NotificationSettings struct {
	// Enabled covers what they are a member of. It is on unless turned off.
	Enabled bool `json:"enabled"`
	// Monitored covers the organizations they monitor. It is off unless asked for.
	Monitored bool `json:"monitored"`
}

// GetNotificationSettings handles GET /auth/notifications
func GetNotificationSettings(db database.DBConnection) fiber.Handler {
	return func(c fiber.Ctx) error {
		username, ok := c.Locals("username").(string)
		if !ok {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Not authenticated"})
		}
		user, err := getUserByUsername(c.Context(), db, username)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to fetch user profile"})
		}
		return c.JSON(NotificationSettings{Enabled: !user.NotifyOff, Monitored: user.NotifyMonitored})
	}
}

// SetNotificationSettings handles PUT /auth/notifications
func SetNotificationSettings(db database.DBConnection) fiber.Handler {
	return func(c fiber.Ctx) error {
		username, ok := c.Locals("username").(string)
		if !ok {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "Not authenticated"})
		}
		var want NotificationSettings
		if err := c.Bind().Body(&want); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Invalid request body"})
		}
		cursor, err := db.Database.Query(c.Context(), `
			FOR u IN users
				FILTER u.username == @username
				UPDATE u WITH { notify_off: @off, notify_monitored: @monitored, updated_at: @now } IN users`,
			&arangodb.QueryOptions{BindVars: map[string]interface{}{
				"username": username, "off": !want.Enabled, "monitored": want.Monitored, "now": time.Now(),
			}})
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to save your choice"})
		}
		cursor.Close()
		return c.JSON(want)
	}
}
