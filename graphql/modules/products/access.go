package products

import (
	"context"
	"fmt"
	"log"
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

// notifyShared emails the user. The share has already been stored, so a
// failure here is only logged.
func notifyShared(ctx context.Context, db database.DBConnection, s sharing, key string, to model.User, role, by string) {
	names, err := query[string](ctx, db, "RETURN DOCUMENT(@store, @key).name", map[string]interface{}{"store": s.store, "key": key})
	if err != nil || len(names) == 0 {
		log.Printf("could not tell %s about a shared %s: %v", to.Username, s.noun, err)
		return
	}
	n := auth.ShareNotice{Kind: s.noun, Name: names[0], Key: key, Role: role, SharedBy: by}
	if to.Status != "pending" {
		auth.NotifyShared(to, n)
	} else if err := auth.SendShareInvitation(ctx, db, to, n); err != nil {
		log.Printf("could not invite %s to a shared %s: %v", to.Username, s.noun, err)
	}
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

// sharing is what differs between the things that can be shared.
type sharing struct {
	noun   string
	store  string // collection holding the shared documents
	access func(context.Context, database.DBConnection, *model.User, string, func(string) bool) (productAccess, error)
	update string // AQL that stores the members
}

func setProductMember(ctx context.Context, db database.DBConnection, key, username, role, email string) (interface{}, error) {
	return setMember(ctx, db, sharing{auth.SharedProduct, "product", access, membersQuery}, key, username, role, email)
}

// setMember shares with a user, changes their role, or with an empty role
// removes them. Someone who has not signed up is invited if email is given. Only an owner may do this, except that anyone may remove
// themselves.
func setMember(ctx context.Context, db database.DBConnection, s sharing, key, username, role, email string) (interface{}, error) {
	user, err := currentUser(ctx, db)
	if err != nil {
		return nil, err
	}
	username = strings.TrimSpace(username)
	allowed := model.CanAdminister
	if role == "" && username == user.Username {
		allowed = nil
	}
	a, err := s.access(ctx, db, user, key, allowed)
	if err != nil {
		return nil, err
	}

	var shared *model.User // set when the person is to be emailed
	if role != "" {
		if role != model.RoleOwner && role != model.RoleEditor && role != model.RoleViewer {
			return nil, fmt.Errorf("role must be owner, editor or viewer")
		}
		invited, err := auth.LoadUserByUsername(ctx, db, username)
		email = strings.TrimSpace(email)
		if err != nil || invited == nil {
			if invited, err = auth.InviteNewUser(ctx, db, username, email, user.Username); err != nil {
				return nil, err
			}
		} else if email != "" && !strings.EqualFold(email, invited.Email) {
			return nil, fmt.Errorf("the username %q is taken. To share with that user, leave the email blank", username)
		}
		pending := invited.Status == "pending"
		if !pending && !invited.IsActive {
			return nil, fmt.Errorf("there is no active user named %q", username)
		}
		if invited.Key == a.UserID {
			return nil, fmt.Errorf("%s created this %s and is always an Administrator", username, s.noun)
		}
		username = invited.Username
		i := slices.IndexFunc(a.Members, func(m model.ProductMember) bool { return m.Username == username })
		// Inviting a pending user again, with the same role, resends the email.
		if i < 0 || (pending && a.Members[i].Role == role) {
			shared = invited
		}
	}

	a.Members = withMember(a.Members, username, role)
	if _, err := query[string](ctx, db, s.update, map[string]interface{}{
		"key": key, "members": a.Members, "now": time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		return nil, err
	}
	if shared != nil {
		notifyShared(ctx, db, s, key, *shared, role, user.Username)
	}
	return memberList(ctx, db, a)
}
