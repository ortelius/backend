package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestControlsAccount(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/user":
			_, _ = w.Write([]byte(`{"login":"Ada"}`))
		case "/user/memberships/orgs/acme":
			_, _ = w.Write([]byte(`{"state":"active","role":"admin"}`))
		case "/user/memberships/orgs/other":
			_, _ = w.Write([]byte(`{"state":"active","role":"member"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	for owner, want := range map[string]bool{"ada": true, "acme": true, "other": false, "curl": false} {
		if got := controlsAccount(context.Background(), server.URL, "t", owner); got != want {
			t.Errorf("%s = %v, want %v", owner, got, want)
		}
	}
}
