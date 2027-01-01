package products

import (
	"github.com/graphql-go/graphql"
	"github.com/ortelius/ortelius/v12/database"
	"github.com/ortelius/ortelius/v12/graphql/modules/releases"
)

var releaseType = graphql.NewObject(graphql.ObjectConfig{
	Name: "ProductRelease",
	Fields: graphql.Fields{
		"name":    &graphql.Field{Type: graphql.String},
		"version": &graphql.Field{Type: graphql.String},
		// The version in use: differs from version when that is "@latest".
		"resolved_version": &graphql.Field{Type: graphql.String},
		"org":              &graphql.Field{Type: graphql.String},
		"available":        &graphql.Field{Type: graphql.Boolean},
		// Registered for scanning, with no release imported yet.
		"pending":  &graphql.Field{Type: graphql.Boolean},
		"critical": &graphql.Field{Type: graphql.Int},
		"high":     &graphql.Field{Type: graphql.Int},
		"medium":   &graphql.Field{Type: graphql.Int},
		"low":      &graphql.Field{Type: graphql.Int},
		// Summary card figures, the same shapes as the organization cards.
		"dependency_count":      &graphql.Field{Type: graphql.Int},
		"synced_endpoint_count": &graphql.Field{Type: graphql.Int},
		"endpoint_names":        &graphql.Field{Type: graphql.NewList(graphql.String)},
		"post_deployment":       &graphql.Field{Type: releases.OrgPostDeploymentType},
		"since_publish":         &graphql.Field{Type: releases.OrgSincePublishType},
	},
})

var candidateType = graphql.NewObject(graphql.ObjectConfig{
	Name: "ReleaseCandidate",
	Fields: graphql.Fields{
		"name":     &graphql.Field{Type: graphql.String},
		"org":      &graphql.Field{Type: graphql.String},
		"versions": &graphql.Field{Type: graphql.NewList(graphql.String)},
	},
})

var productType = graphql.NewObject(graphql.ObjectConfig{
	Name: "Product",
	Fields: graphql.Fields{
		"key":           &graphql.Field{Type: graphql.String},
		"name":          &graphql.Field{Type: graphql.String},
		"description":   &graphql.Field{Type: graphql.String},
		"release_count": &graphql.Field{Type: graphql.Int},
		"updated_at":    &graphql.Field{Type: graphql.String},
		"releases":      &graphql.Field{Type: graphql.NewList(releaseType)},
		// The signed-in user's role: owner, editor or viewer.
		"role": &graphql.Field{Type: graphql.String},
	},
})

var suggestedType = graphql.NewObject(graphql.ObjectConfig{
	Name: "SuggestedRelease",
	Fields: graphql.Fields{
		"name":                &graphql.Field{Type: graphql.String},
		"provider":            &graphql.Field{Type: graphql.String},
		"versions":            &graphql.Field{Type: graphql.NewList(graphql.String)},
		"sbom_version":        &graphql.Field{Type: graphql.String},
		"org":                 &graphql.Field{Type: graphql.String},
		"used_by":             &graphql.Field{Type: graphql.NewList(graphql.String)},
		"packages":            &graphql.Field{Type: graphql.NewList(graphql.String)},
		"package_count":       &graphql.Field{Type: graphql.Int},
		"vulnerability_count": &graphql.Field{Type: graphql.Int},
		"critical":            &graphql.Field{Type: graphql.Int},
		"high":                &graphql.Field{Type: graphql.Int},
		"medium":              &graphql.Field{Type: graphql.Int},
		"low":                 &graphql.Field{Type: graphql.Int},
	},
})

var suggestionReportType = graphql.NewObject(graphql.ObjectConfig{
	Name: "ProductSuggestions",
	Fields: graphql.Fields{
		"releases_analyzed":     &graphql.Field{Type: graphql.Int},
		"releases_without_sbom": &graphql.Field{Type: graphql.Int},
		"packages_total":        &graphql.Field{Type: graphql.Int},
		"packages_mapped":       &graphql.Field{Type: graphql.Int},
		"available":             &graphql.Field{Type: graphql.NewList(suggestedType)},
		"not_tracked":           &graphql.Field{Type: graphql.NewList(suggestedType)},
		"not_tracked_total":     &graphql.Field{Type: graphql.Int},
	},
})

var memberType = graphql.NewObject(graphql.ObjectConfig{
	Name: "ProductMember",
	Fields: graphql.Fields{
		"username": &graphql.Field{Type: graphql.String},
		"role":     &graphql.Field{Type: graphql.String},
		"creator":  &graphql.Field{Type: graphql.Boolean},
	},
})

func required() *graphql.ArgumentConfig {
	return &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.String)}
}

func arg(p graphql.ResolveParams, name string) string {
	s, _ := p.Args[name].(string)
	return s
}

var packageUseType = graphql.NewObject(graphql.ObjectConfig{
	Name: "PackageUse",
	Fields: graphql.Fields{
		"component":       &graphql.Field{Type: graphql.String},
		"version":         &graphql.Field{Type: graphql.String},
		"package":         &graphql.Field{Type: graphql.String},
		"package_version": &graphql.Field{Type: graphql.String},
		"endpoints":       &graphql.Field{Type: graphql.NewList(graphql.String)},
		"products": &graphql.Field{Type: graphql.NewList(graphql.NewObject(graphql.ObjectConfig{
			Name: "PackageUseProduct",
			Fields: graphql.Fields{
				"key":  &graphql.Field{Type: graphql.String},
				"name": &graphql.Field{Type: graphql.String},
			},
		}))},
	},
})

var collectionType = graphql.NewObject(graphql.ObjectConfig{
	Name: "SoftwareCollection",
	Fields: graphql.Fields{
		"key":           &graphql.Field{Type: graphql.String},
		"name":          &graphql.Field{Type: graphql.String},
		"description":   &graphql.Field{Type: graphql.String},
		"role":          &graphql.Field{Type: graphql.String},
		"updated_at":    &graphql.Field{Type: graphql.String},
		"org_count":     &graphql.Field{Type: graphql.Int},
		"project_count": &graphql.Field{Type: graphql.Int},
		// Entries the viewer may not see.
		"hidden_count": &graphql.Field{Type: graphql.Int},
		"orgs":         &graphql.Field{Type: graphql.NewList(graphql.String)},
		"projects":     &graphql.Field{Type: graphql.NewList(releaseType)},
	},
})

// GetQueryFields returns the product queries to be mounted in the root schema.
func GetQueryFields(db database.DBConnection) graphql.Fields {
	return graphql.Fields{
		"myCollections": &graphql.Field{
			Type: graphql.NewList(collectionType),
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return listCollections(p.Context, db)
			},
		},
		"softwareCollection": &graphql.Field{
			Type: collectionType,
			Args: graphql.FieldConfigArgument{"key": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return getCollection(p.Context, db, arg(p, "key"))
			},
		},
		"collectionMembers": &graphql.Field{
			Type: graphql.NewList(memberType),
			Args: graphql.FieldConfigArgument{"key": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return collectionMembers(p.Context, db, arg(p, "key"))
			},
		},
		"myProducts": &graphql.Field{
			Type: graphql.NewList(productType),
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return listProducts(p.Context, db)
			},
		},
		"product": &graphql.Field{
			Type: productType,
			Args: graphql.FieldConfigArgument{"key": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return getProduct(p.Context, db, arg(p, "key"))
			},
		},
		"productMembers": &graphql.Field{
			Type: graphql.NewList(memberType),
			Args: graphql.FieldConfigArgument{"key": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return productMembers(p.Context, db, arg(p, "key"))
			},
		},
		"productSuggestions": &graphql.Field{
			Type: suggestionReportType,
			Args: graphql.FieldConfigArgument{"key": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return productSuggestions(p.Context, db, arg(p, "key"))
			},
		},
		"productDeployments": &graphql.Field{
			Type: graphql.NewList(graphql.NewObject(graphql.ObjectConfig{
				Name: "ComponentDeployment",
				Fields: graphql.Fields{
					"name":      &graphql.Field{Type: graphql.String},
					"endpoint":  &graphql.Field{Type: graphql.String},
					"version":   &graphql.Field{Type: graphql.String},
					"since":     &graphql.Field{Type: graphql.String},
					"ended_at":  &graphql.Field{Type: graphql.String},
					"ended_by":  &graphql.Field{Type: graphql.String},
					"removable": &graphql.Field{Type: graphql.Boolean},
				},
			})),
			Args: graphql.FieldConfigArgument{"key": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return productDeployments(p.Context, db, arg(p, "key"))
			},
		},
		"orgComponents": &graphql.Field{
			Type: graphql.NewList(releaseType),
			Args: graphql.FieldConfigArgument{"org": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return orgComponents(p.Context, db, arg(p, "org"))
			},
		},
		"publishedPackageSearch": &graphql.Field{
			Type: graphql.NewList(packageUseType),
			Args: graphql.FieldConfigArgument{
				"search":     required(),
				"version":    &graphql.ArgumentConfig{Type: graphql.String},
				"collection": &graphql.ArgumentConfig{Type: graphql.String}, // empty searches My Software
			},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return publishedPackageSearch(p.Context, db, arg(p, "search"), arg(p, "version"), arg(p, "collection"))
			},
		},
		"packageSearch": &graphql.Field{
			Type: graphql.NewList(packageUseType),
			Args: graphql.FieldConfigArgument{"search": required(), "version": &graphql.ArgumentConfig{Type: graphql.String}},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return packageSearch(p.Context, db, arg(p, "search"), arg(p, "version"))
			},
		},
		"releaseCandidates": &graphql.Field{
			Type: graphql.NewList(candidateType),
			Args: graphql.FieldConfigArgument{"search": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return releaseCandidates(p.Context, db, arg(p, "search"))
			},
		},
	}
}

// GetMutationFields returns the product mutations to be mounted in the root schema.
func GetMutationFields(db database.DBConnection) graphql.Fields {
	change := func(add bool) *graphql.Field {
		return &graphql.Field{
			Type: productType,
			Args: graphql.FieldConfigArgument{"key": required(), "name": required(), "version": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return changeRelease(p.Context, db, arg(p, "key"), arg(p, "name"), arg(p, "version"), add)
			},
		}
	}

	mapping := graphql.NewInputObject(graphql.InputObjectConfig{
		Name: "ComponentEndpoint",
		Fields: graphql.InputObjectConfigFieldMap{
			"name":     &graphql.InputObjectFieldConfig{Type: graphql.NewNonNull(graphql.String)},
			"endpoint": &graphql.InputObjectFieldConfig{Type: graphql.NewNonNull(graphql.String)},
		},
	})

	item := func(add bool) *graphql.Field {
		return &graphql.Field{
			Type: collectionType,
			// kind is "org" or "project".
			Args: graphql.FieldConfigArgument{"key": required(), "kind": required(), "name": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return changeItem(p.Context, db, arg(p, "key"), arg(p, "kind"), arg(p, "name"), add)
			},
		}
	}

	return graphql.Fields{
		"createCollection": &graphql.Field{
			Type: collectionType,
			Args: graphql.FieldConfigArgument{
				"name":        required(),
				"description": &graphql.ArgumentConfig{Type: graphql.String},
			},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return createCollection(p.Context, db, arg(p, "name"), arg(p, "description"))
			},
		},
		"updateCollection": &graphql.Field{
			Type: collectionType,
			Args: graphql.FieldConfigArgument{"key": required(), "name": required(), "description": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return updateCollection(p.Context, db, arg(p, "key"), arg(p, "name"), arg(p, "description"))
			},
		},
		"deleteCollection": &graphql.Field{
			Type: graphql.Boolean,
			Args: graphql.FieldConfigArgument{"key": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return deleteCollection(p.Context, db, arg(p, "key"))
			},
		},
		"setCollectionMember": &graphql.Field{
			Type: graphql.NewList(memberType),
			// An empty role removes the person.
			Args: graphql.FieldConfigArgument{"key": required(), "username": required(), "role": required(), "email": &graphql.ArgumentConfig{Type: graphql.String}},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return setCollectionMember(p.Context, db, arg(p, "key"), arg(p, "username"), arg(p, "role"), arg(p, "email"))
			},
		},
		"addCollectionItem":    item(true),
		"removeCollectionItem": item(false),
		"removeProductEndpoint": &graphql.Field{
			Type: productType,
			Args: graphql.FieldConfigArgument{"key": required(), "name": required(), "endpoint": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return removeEndpoint(p.Context, db, arg(p, "key"), arg(p, "name"), arg(p, "endpoint"))
			},
		},
		"addProductEndpoints": &graphql.Field{
			Type: productType,
			Args: graphql.FieldConfigArgument{
				"key":       required(),
				"replace":   &graphql.ArgumentConfig{Type: graphql.Boolean},
				"endpoints": &graphql.ArgumentConfig{Type: graphql.NewNonNull(graphql.NewList(graphql.NewNonNull(mapping)))},
			},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				raw, _ := p.Args["endpoints"].([]interface{})
				replace, _ := p.Args["replace"].(bool)
				return addEndpoints(p.Context, db, arg(p, "key"), raw, replace)
			},
		},
		"createProduct": &graphql.Field{
			Type: productType,
			Args: graphql.FieldConfigArgument{
				"name":        required(),
				"description": &graphql.ArgumentConfig{Type: graphql.String},
			},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return createProduct(p.Context, db, arg(p, "name"), arg(p, "description"))
			},
		},
		"updateProduct": &graphql.Field{
			Type: productType,
			Args: graphql.FieldConfigArgument{"key": required(), "name": required(), "description": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return updateProduct(p.Context, db, arg(p, "key"), arg(p, "name"), arg(p, "description"))
			},
		},
		"deleteProduct": &graphql.Field{
			Type: graphql.Boolean,
			Args: graphql.FieldConfigArgument{"key": required()},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return deleteProduct(p.Context, db, arg(p, "key"))
			},
		},
		"setProductMember": &graphql.Field{
			Type: graphql.NewList(memberType),
			// An empty role removes the person.
			Args: graphql.FieldConfigArgument{"key": required(), "username": required(), "role": required(), "email": &graphql.ArgumentConfig{Type: graphql.String}},
			Resolve: func(p graphql.ResolveParams) (interface{}, error) {
				return setProductMember(p.Context, db, arg(p, "key"), arg(p, "username"), arg(p, "role"), arg(p, "email"))
			},
		},
		"addProductRelease":    change(true),
		"removeProductRelease": change(false),
	}
}
