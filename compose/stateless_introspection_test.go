// Copyright © 2026 Pocket ID
// SPDX-License-Identifier: Apache-2.0

package compose_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/pocket-id/fosite/v2"
	"github.com/pocket-id/fosite/v2/compose"
	"github.com/pocket-id/fosite/v2/handler/oauth2"
	"github.com/pocket-id/fosite/v2/internal/gen"
	"github.com/pocket-id/fosite/v2/token/jwt"
)

// wrappedStrategy stands for an application that customizes the strategy
type wrappedStrategy struct {
	*oauth2.RFC9068JWTStrategy
}

func TestStatelessIntrospectionTellsIDTokensApart(t *testing.T) {
	key := gen.MustRSAKey()
	keyGetter := func(context.Context) (any, error) { return key, nil }
	config := &fosite.Config{AccessTokenIssuer: "https://issuer.example.com"}
	signer := &jwt.DefaultSigner{GetPrivateKey: keyGetter}
	defaultStrategy := compose.NewOAuth2JWTStrategy(keyGetter, config)
	rfc9068Strategy := wrappedStrategy{compose.NewOAuth2RFC9068JWTStrategy(keyGetter, config)}

	idToken, _, err := signer.Generate(t.Context(), jwt.MapClaims{"sub": "peter", "exp": time.Now().Add(time.Hour).Unix()}, jwt.NewHeaders())
	require.NoError(t, err)

	request := fosite.NewRequest()
	request.Client = &fosite.DefaultClient{ID: "client"}
	request.GrantAudience("https://api.example.com")
	request.Session = &oauth2.JWTSession{
		JWTClaims: &jwt.JWTClaims{Subject: "peter"},
		JWTHeader: jwt.NewHeaders(),
		ExpiresAt: map[fosite.TokenType]time.Time{fosite.AccessToken: time.Now().Add(time.Hour)},
	}
	accessToken, _, err := rfc9068Strategy.GenerateAccessToken(t.Context(), request)
	require.NoError(t, err)

	introspect := func(strategy any, token string) error {
		provider := compose.Compose(new(fosite.Config), nil, strategy, compose.OAuth2StatelessJWTIntrospectionFactory)
		_, _, err := provider.IntrospectToken(t.Context(), token, fosite.AccessToken, &oauth2.JWTSession{})
		return err
	}

	rfc9068Provider := &compose.CommonStrategyProvider{AccessTokenStrat: rfc9068Strategy, Signer: signer}
	require.NoError(t, introspect(rfc9068Provider, accessToken))
	require.ErrorIs(t, introspect(rfc9068Provider, idToken), fosite.ErrRequestUnauthorized)

	// The access tokens of the default strategy have the same type as ID tokens, so both are accepted
	require.NoError(t, introspect(&compose.CommonStrategyProvider{AccessTokenStrat: defaultStrategy, Signer: signer}, idToken))

	// A resource server may only have the signer, which has no strategy to ask
	require.NoError(t, introspect(signer, idToken))
}
