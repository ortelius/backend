// Package auth provides password reset by emailed link.
package auth

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/arangodb/go-driver/v2/arangodb"
	"github.com/gofiber/fiber/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
)

const passwordResetAudience = "password-reset"

// resetKey includes the current password hash, so a link stops working as soon
// as the password changes and nothing has to be stored. It also differs from
// the session key, so a reset link can never be used to sign in.
func resetKey(passwordHash string) []byte {
	return []byte(string(jwtSecret) + passwordHash)
}

func newResetToken(username, passwordHash string) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   username,
		Audience:  jwt.ClaimStrings{passwordResetAudience},
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).SignedString(resetKey(passwordHash))
}

// verifyResetToken returns the user a reset link was issued for. lookup finds
// the account named in the token, whose password hash the signature depends on.
func verifyResetToken(token string, lookup func(username string) (*model.User, error)) (*model.User, error) {
	var user *model.User
	_, err := jwt.ParseWithClaims(token, &jwt.RegisteredClaims{}, func(t *jwt.Token) (interface{}, error) {
		username, err := t.Claims.GetSubject()
		if err != nil {
			return nil, err
		}
		if user, err = lookup(username); err != nil {
			return nil, err
		}
		return resetKey(user.PasswordHash), nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithAudience(passwordResetAudience), jwt.WithExpirationRequired())
	if err != nil {
		return nil, err
	}
	if !user.IsActive {
		return nil, fmt.Errorf("account is not active")
	}
	return user, nil
}

// findResetUser accepts an email address or a username, in any letter case.
func findResetUser(ctx context.Context, db database.DBConnection, login string) (*model.User, error) {
	cursor, err := db.Database.Query(ctx, `
		FOR u IN users
		FILTER LOWER(u.email) == LOWER(@login) OR LOWER(u.username) == LOWER(@login)
		SORT u.username == @login DESC, u.is_active DESC
		LIMIT 1
		RETURN u
	`, &arangodb.QueryOptions{BindVars: map[string]interface{}{"login": login}})
	if err != nil {
		return nil, err
	}
	defer cursor.Close()

	var user model.User
	if !cursor.HasMore() {
		return nil, fmt.Errorf("user not found")
	}
	if _, err := cursor.ReadDocument(ctx, &user); err != nil {
		return nil, err
	}
	return &user, nil
}

// ForgotPassword emails a reset link. The reply is the same whether or not the
// account exists, so it cannot be used to find out who has one.
func ForgotPassword(db database.DBConnection, emailConfig *EmailConfig) fiber.Handler {
	return func(c fiber.Ctx) error {
		var req ForgotPasswordRequest
		if err := c.Bind().Body(&req); err != nil || strings.TrimSpace(req.Email) == "" {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Enter your email address or username"})
		}

		user, err := findResetUser(c.Context(), db, strings.TrimSpace(req.Email))
		if err == nil && user.IsActive && user.Email != "" {
			token, err := newResetToken(user.Username, user.PasswordHash)
			if err != nil {
				return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to create reset link"})
			}
			// Sent in the background so the response time gives nothing away.
			go func(email, username string) {
				if err := SendPasswordResetEmail(emailConfig, email, username, token); err != nil {
					fmt.Printf("Failed to send password reset email: %v\n", err)
				}
			}(user.Email, user.Username)
		}

		return c.JSON(fiber.Map{"message": "If that account exists, a reset link has been sent"})
	}
}

// ResetPassword sets a new password using the link from ForgotPassword
func ResetPassword(db database.DBConnection) fiber.Handler {
	return func(c fiber.Ctx) error {
		var req struct {
			Token    string `json:"token"`
			Password string `json:"password"`
		}
		if err := c.Bind().Body(&req); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "Invalid request body"})
		}
		if err := ValidatePasswordStrength(req.Password); err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}

		ctx := c.Context()
		user, err := verifyResetToken(req.Token, func(username string) (*model.User, error) {
			return getUserByUsername(ctx, db, username)
		})
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "This reset link is invalid or has expired"})
		}

		hash, err := HashPassword(req.Password)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to hash password"})
		}
		cursor, err := db.Database.Query(ctx, `
			FOR u IN users
			FILTER u.username == @username
			UPDATE u WITH { password_hash: @hash, updated_at: @now } IN users
		`, &arangodb.QueryOptions{BindVars: map[string]interface{}{"username": user.Username, "hash": hash, "now": time.Now()}})
		if err != nil {
			fmt.Printf("Password reset failed for %s: %v\n", user.Username, err)
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to update password"})
		}
		defer cursor.Close()

		return c.JSON(fiber.Map{"username": user.Username})
	}
}
