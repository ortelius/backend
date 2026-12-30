// Package auth provides the check on GitHub App installations.
package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// userHasInstallation reports whether GitHub lists the installation among the
// ones the signed-in GitHub user can access. The id arrives in the callback
// address, where anyone can type another account's.
func userHasInstallation(ctx context.Context, api, token, installationID string) (bool, error) {
	id, err := strconv.ParseInt(installationID, 10, 64)
	if err != nil {
		return false, nil
	}
	client := &http.Client{Timeout: 10 * time.Second}
	for page := 1; ; page++ {
		req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/user/installations?per_page=100&page=%d", api, page), nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := client.Do(req)
		if err != nil {
			return false, err
		}
		var list struct {
			Installations []struct {
				ID int64 `json:"id"`
			} `json:"installations"`
		}
		if resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("GitHub replied %s", resp.Status)
		} else {
			err = json.NewDecoder(resp.Body).Decode(&list)
		}
		_ = resp.Body.Close()
		if err != nil {
			return false, err
		}
		for _, i := range list.Installations {
			if i.ID == id {
				return true, nil
			}
		}
		if len(list.Installations) < 100 {
			return false, nil
		}
	}
}
