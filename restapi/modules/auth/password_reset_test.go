package auth

import (
	"testing"

	"github.com/ortelius/ortelius/v12/model"
)

func TestResetToken(t *testing.T) {
	user := &model.User{Username: "ada", PasswordHash: "old", IsActive: true}
	lookup := func(string) (*model.User, error) { return user, nil }

	token, err := newResetToken(user.Username, user.PasswordHash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyResetToken(token, lookup); err != nil {
		t.Fatalf("fresh link rejected: %v", err)
	}
	if _, err := ValidateJWT(token); err == nil {
		t.Error("a reset link must not work as a session")
	}
	session, _ := GenerateJWT(user.Username)
	if _, err := verifyResetToken(session, lookup); err == nil {
		t.Error("a session must not work as a reset link")
	}
	user.PasswordHash = "new"
	if _, err := verifyResetToken(token, lookup); err == nil {
		t.Error("a used link must stop working")
	}
}
