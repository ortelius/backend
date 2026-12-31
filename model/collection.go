package model

// SoftwareCollection is a user-owned list of whole organizations and individual
// projects that can be shared. It is stored in the "software_collection"
// collection.
type SoftwareCollection struct {
	Key         string `json:"_key,omitempty"`
	UserID      string `json:"userid"` // _key of the owning user
	Name        string `json:"name"`
	Description string `json:"description"`
	// Orgs are included whole, so their new projects join automatically.
	Orgs []string `json:"orgs"`
	// Projects are single "owner/name" releases, followed at their latest version.
	Projects []string `json:"projects"`
	// Members are the people the owner has shared the collection with.
	Members   []ProductMember `json:"members,omitempty"`
	CreatedAt string          `json:"created_at"`
	UpdatedAt string          `json:"updated_at"`
}
