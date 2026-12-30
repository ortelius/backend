package products

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/model"
	"github.com/ortelius/ortelius/v12/restapi/modules/auth"
)

// The product's creator is always an owner; others have the role listed for them.
const accessQuery = `
FOR p IN product
	FILTER p._key == @key
	LET role = p.userid == @userid ? "owner" : FIRST(
		FOR m IN (p.members || []) FILTER m.username == @username RETURN m.role
	)
	FILTER role != null
	RETURN { userid: p.userid, role, members: p.members || [] }
`

const membersQuery = `
FOR p IN product
	FILTER p._key == @key
	UPDATE p WITH { members: @members, updated_at: @now } IN product
	RETURN NEW._key
`

const ownerQuery = `
FOR u IN users
	FILTER u._key == @userid
	RETURN u.username
`

type productAccess struct {
	UserID  string                `json:"userid"` // the creator's _key
	Role    string                `json:"role"`   // the signed-in user's role
	Members []model.ProductMember `json:"members"`
}

// access checks the user's role in the product. The other product queries are
// keyed on the creator, so they take the returned UserID. Without allowed, any
// role will do.
func access(ctx context.Context, db database.DBConnection, user *model.User, key string, allowed func(string) bool) (productAccess, error) {
	found, err := query[productAccess](ctx, db, accessQuery, map[string]interface{}{
		"key": key, "userid": user.Key, "username": user.Username,
	})
	if err != nil {
		return productAccess{}, err
	}
	if len(found) == 0 {
		return productAccess{}, fmt.Errorf("product not found")
	}
	if allowed != nil && !allowed(found[0].Role) {
		return productAccess{}, fmt.Errorf("your role in this product does not allow this change")
	}
	return found[0], nil
}

// productMembers lists everyone with access, the creator first.
func productMembers(ctx context.Context, db database.DBConnection, key string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	a, err := access(ctx, db, user, key, nil)
	if err != nil {
		return nil, err
	}
	return memberList(ctx, db, a)
}

func memberList(ctx context.Context, db database.DBConnection, a productAccess) (interface{}, error) {
	owner, err := query[string](ctx, db, ownerQuery, map[string]interface{}{"userid": a.UserID})
	if err != nil {
		return nil, err
	}
	out := []map[string]interface{}{}
	for _, name := range owner {
		out = append(out, map[string]interface{}{"username": name, "role": model.RoleOwner, "creator": true})
	}
	for _, m := range a.Members {
		out = append(out, map[string]interface{}{"username": m.Username, "role": m.Role, "creator": false})
	}
	return out, nil
}

// withMember returns members with username's entry replaced by the new role, or
// removed when role is "".
func withMember(members []model.ProductMember, username, role string) []model.ProductMember {
	out := slices.DeleteFunc(slices.Clone(members), func(m model.ProductMember) bool { return m.Username == username })
	if role != "" {
		out = append(out, model.ProductMember{Username: username, Role: role})
	}
	if out == nil {
		out = []model.ProductMember{}
	}
	return out
}

// setProductMember shares the product with an existing user, changes their
// role, or with an empty role removes them. Only an owner may do this, except
// that anyone may remove themselves.
func setProductMember(ctx context.Context, db database.DBConnection, key, username, role string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	username = strings.TrimSpace(username)
	allowed := model.CanAdminister
	if role == "" && username == user.Username {
		allowed = nil
	}
	a, err := access(ctx, db, user, key, allowed)
	if err != nil {
		return nil, err
	}

	if role != "" {
		if role != model.RoleOwner && role != model.RoleEditor && role != model.RoleViewer {
			return nil, fmt.Errorf("role must be owner, editor or viewer")
		}
		invited, err := auth.LoadUserByUsername(ctx, db, username)
		if err != nil || invited == nil || !invited.IsActive {
			return nil, fmt.Errorf("there is no active user named %q", username)
		}
		// Without an organization a user only sees Discover Software.
		if len(invited.Orgs) == 0 {
			return nil, fmt.Errorf("%s does not belong to an organization yet; invite them to one first", username)
		}
		if invited.Key == a.UserID {
			return nil, fmt.Errorf("%s created this product and is always an Administrator", username)
		}
		username = invited.Username
	}

	a.Members = withMember(a.Members, username, role)
	if _, err := query[string](ctx, db, membersQuery, map[string]interface{}{
		"key": key, "members": a.Members, "now": time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		return nil, err
	}
	return memberList(ctx, db, a)
}
