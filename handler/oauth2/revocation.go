// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"errors"
	"slices"

	"github.com/ory/x/errorsx"

	"github.com/pocket-id/fosite/v2"
)

var _ fosite.RevocationHandler = (*TokenRevocationHandler)(nil)

type TokenRevocationHandler struct {
	Storage interface {
		fosite.Transactional
		TokenRevocationStorageProvider
		AccessTokenStorageProvider
		RefreshTokenStorageProvider
	}
	Strategy interface {
		AccessTokenStrategyProvider
		RefreshTokenStrategyProvider
	}
}

// RevokeToken implements https://tools.ietf.org/html/rfc7009#section-2.1
// The token type hint indicates which token type check should be performed first.
func (r *TokenRevocationHandler) RevokeToken(ctx context.Context, token string, tokenType fosite.TokenType, client fosite.Client) (fosite.Requester, error) {
	discoveryFuncs := []func() (request fosite.Requester, err error){
		func() (request fosite.Requester, err error) {
			// Refresh token
			signature := r.Strategy.RefreshTokenStrategy().RefreshTokenSignature(ctx, token)
			return r.Storage.RefreshTokenStorage().GetRefreshTokenSession(ctx, signature, nil)
		},
		func() (request fosite.Requester, err error) {
			// Access token
			signature := r.Strategy.AccessTokenStrategy().AccessTokenSignature(ctx, token)
			return r.Storage.AccessTokenStorage().GetAccessTokenSession(ctx, signature, nil)
		},
	}

	// Token type hinting
	if tokenType == fosite.AccessToken {
		discoveryFuncs[0], discoveryFuncs[1] = discoveryFuncs[1], discoveryFuncs[0]
	}

	var ar fosite.Requester
	var err1, err2 error
	if ar, err1 = discoveryFuncs[0](); err1 != nil {
		ar, err2 = discoveryFuncs[1]()
	}
	// err2 can only be not nil if first err1 was not nil
	if err2 != nil {
		err := unexpectedStoreErrors(err1, err2)
		if err != nil {
			return nil, errorsx.WithStack(fosite.ErrTemporarilyUnavailable.WithWrap(err))
		}
		// The client wants the token to be invalid, which it already is
		return nil, nil
	}

	if ar.GetClient().GetID() != client.GetID() {
		return nil, errorsx.WithStack(fosite.ErrInvalidGrant.WithHint("The token was issued to another OAuth 2.0 Client."))
	}

	// Revoking only the refresh token would leave access tokens behind that a retry can't find anymore, because the refresh token it sends is already revoked
	requestID := ar.GetID()
	err := r.Storage.Transaction(ctx, func(ctx context.Context) error {
		err := unexpectedStoreErrors(r.Storage.TokenRevocationStorage().RevokeRefreshToken(ctx, requestID))
		if err != nil {
			return err
		}
		return unexpectedStoreErrors(r.Storage.TokenRevocationStorage().RevokeAccessToken(ctx, requestID))
	})
	if err != nil {
		return nil, errorsx.WithStack(fosite.ErrTemporarilyUnavailable.WithWrap(err))
	}
	return ar, nil
}

// unexpectedStoreErrors joins the errors after which a token may still be valid, which leaves out those of tokens that don't exist or are already revoked
func unexpectedStoreErrors(errs ...error) error {
	return errors.Join(slices.DeleteFunc(errs, func(err error) bool {
		return errors.Is(err, fosite.ErrNotFound) || errors.Is(err, fosite.ErrInactiveToken)
	})...)
}
