package auth

import "context"

type IdentityProvider interface {
	Authenticate(context.Context, string, string) (Principal, error)
	Resolve(context.Context, string) (Principal, error)
}
