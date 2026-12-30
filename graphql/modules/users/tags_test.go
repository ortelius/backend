package users

import (
	"slices"
	"strings"
	"testing"
)

func TestCleanTags(t *testing.T) {
	got, err := cleanTags([]string{" Prod ", "prod", "", "vendor"})
	if err != nil || !slices.Equal(got, []string{"Prod", "vendor"}) {
		t.Errorf("got %v, %v", got, err)
	}
	if _, err := cleanTags([]string{strings.Repeat("a", maxTagLength+1)}); err == nil {
		t.Error("a long tag should be refused")
	}
}
