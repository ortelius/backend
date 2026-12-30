package org

import (
	"slices"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/restapi/modules/auth"
)

// orgRole is the signed-in user's role in the organization, or "".
func orgRole(c fiber.Ctx, db database.DBConnection, orgName string) string {
	username, _ := c.Locals("username").(string)
	if username == "" {
		return ""
	}
	user, err := auth.LoadUserByUsername(c.Context(), db, username)
	if err != nil {
		return ""
	}
	return user.OrgRole(orgName)
}

// RequireOrgRole lets a request through when the user holds one of the roles in
// the organization named by the :org parameter.
func RequireOrgRole(db database.DBConnection, roles ...string) fiber.Handler {
	return func(c fiber.Ctx) error {
		name := strings.ToLower(strings.TrimSpace(c.Params("org")))
		if !slices.Contains(roles, orgRole(c, db, name)) {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "your role in this organization does not allow this"})
		}
		return c.Next()
	}
}
