package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUserHasInstallation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"installations":[{"id":42}]}`))
	}))
	defer server.Close()

	for id, want := range map[string]bool{"42": true, "43": false, "42/../1": false} {
		got, err := userHasInstallation(context.Background(), server.URL, "t", id)
		if err != nil || got != want {
			t.Errorf("%s = %v, %v; want %v", id, got, err, want)
		}
	}
}
