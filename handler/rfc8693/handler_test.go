// Copyright © 2026 Pocket ID
// SPDX-License-Identifier: Apache-2.0

package rfc8693_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"

	"github.com/pocket-id/fosite/v2"
	"github.com/pocket-id/fosite/v2/compose"
	"github.com/pocket-id/fosite/v2/handler/oauth2"
	"github.com/pocket-id/fosite/v2/handler/rfc8693"
	"github.com/pocket-id/fosite/v2/storage"
)

const (
	grantType       = "urn:ietf:params:oauth:grant-type:token-exchange"
	accessTokenType = "urn:ietf:params:oauth:token-type:access_token"
)

// store fails to load access tokens when lookupErr is set
type store struct {
	*storage.MemoryStore
	lookupErr error
}

func (s *store) AccessTokenStorage() oauth2.AccessTokenStorage { return s }

func (s *store) GetAccessTokenSession(ctx context.Context, signature string, session fosite.Session) (fosite.Requester, error) {
	if s.lookupErr != nil {
		return nil, s.lookupErr
	}
	return s.MemoryStore.GetAccessTokenSession(ctx, signature, session)
}

// strategy accepts every subject token and grants the requested scopes for the target
type strategy struct {
	*compose.CommonStrategyProvider
}

func (strategy) GrantTokenExchange(_ context.Context, request fosite.AccessRequester, subject fosite.Requester) error {
	request.GetSession().(*fosite.DefaultSession).Subject = subject.GetSession().GetSubject()
	for _, scope := range request.GetRequestedScopes() {
		request.GrantScope(scope)
	}
	request.GrantAudience(request.GetRequestForm().Get("resource"))
	return nil
}

type fixture struct {
	provider fosite.OAuth2Provider
	store    *store
	strategy strategy
}

func newFixture(t *testing.T) *fixture {
	secret, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	require.NoError(t, err)

	memory := storage.NewMemoryStore()
	for _, client := range []*fosite.DefaultClient{
		{ID: "app", Secret: secret},
		{ID: "requester", Secret: secret, GrantTypes: fosite.Arguments{grantType}},
		{ID: "public", Public: true, GrantTypes: fosite.Arguments{grantType}},
	} {
		memory.Clients[client.ID] = client
	}

	config := &fosite.Config{GlobalSecret: []byte("a-global-secret-with-32-bytes-ok"), AccessTokenLifespan: time.Hour}
	f := &fixture{
		store:    &store{MemoryStore: memory},
		strategy: strategy{&compose.CommonStrategyProvider{CoreStrategy: compose.NewOAuth2HMACStrategy(config)}},
	}
	f.provider = compose.Compose(config, f.store, f.strategy, compose.RFC8693TokenExchangeFactory)
	return f
}

// subjectToken stores an access token of the app for the user
func (f *fixture) subjectToken(t *testing.T, expiresIn time.Duration) string {
	request := fosite.NewAccessRequest(&fosite.DefaultSession{Subject: "user"})
	request.Client = f.store.Clients["app"]
	request.GetSession().SetExpiresAt(fosite.AccessToken, time.Now().UTC().Add(expiresIn))

	token, signature, err := f.strategy.AccessTokenStrategy().GenerateAccessToken(t.Context(), request)
	require.NoError(t, err)
	require.NoError(t, f.store.CreateAccessTokenSession(t.Context(), signature, request))
	return token
}

func (f *fixture) exchange(t *testing.T, clientID string, form url.Values) (fosite.AccessRequester, map[string]any, error) {
	form.Set("grant_type", grantType)
	if clientID == "public" {
		form.Set("client_id", clientID)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if clientID != "public" {
		r.SetBasicAuth(clientID, "secret")
	}

	request, err := f.provider.NewAccessRequest(t.Context(), r, &fosite.DefaultSession{})
	if err != nil {
		return nil, nil, err
	}
	response, err := f.provider.NewAccessResponse(t.Context(), request)
	if err != nil {
		return nil, nil, err
	}
	return request, response.ToMap(), nil
}

func TestTokenExchange(t *testing.T) {
	f := newFixture(t)
	subjectToken := f.subjectToken(t, 10*time.Minute)

	request, response, err := f.exchange(t, "requester", url.Values{
		"subject_token":      {subjectToken},
		"subject_token_type": {accessTokenType},
		"actor_token":        {""},
		"resource":           {"https://api.example.com"},
		"scope":              {"read"},
	})
	require.NoError(t, err)

	require.Equal(t, accessTokenType, response["issued_token_type"])
	require.Equal(t, "bearer", response["token_type"])
	require.Equal(t, "read", response["scope"])
	require.InDelta(t, (10 * time.Minute).Seconds(), response["expires_in"], 5, "the new token must not outlive the subject token")
	require.NotContains(t, response, "refresh_token")

	signature := f.strategy.AccessTokenStrategy().AccessTokenSignature(t.Context(), response["access_token"].(string))
	stored, err := f.store.GetAccessTokenSession(t.Context(), signature, nil)
	require.NoError(t, err)
	require.Equal(t, "requester", stored.GetClient().GetID())
	require.Equal(t, "user", stored.GetSession().GetSubject())
	require.Equal(t, fosite.Arguments{"https://api.example.com"}, stored.GetGrantedAudience())
	require.NotContains(t, stored.GetRequestForm(), "subject_token")

	// Revoking the new token goes by its request ID, so it must not share the one of the subject token
	subject, err := f.store.GetAccessTokenSession(t.Context(), f.strategy.AccessTokenStrategy().AccessTokenSignature(t.Context(), subjectToken), nil)
	require.NoError(t, err)
	require.NotEqual(t, subject.GetID(), request.GetID())
}

func TestTokenExchangeRefusals(t *testing.T) {
	for name, test := range map[string]struct {
		client    string
		change    func(f *fixture, form url.Values)
		wantError error
	}{
		"public client":                 {client: "public", wantError: fosite.ErrUnauthorizedClient},
		"client without the grant type": {client: "app", wantError: fosite.ErrUnauthorizedClient},
		"missing subject token": {
			change:    func(_ *fixture, form url.Values) { form.Del("subject_token") },
			wantError: fosite.ErrInvalidRequest,
		},
		"unknown subject token": {
			change:    func(_ *fixture, form url.Values) { form.Set("subject_token", "unknown.token") },
			wantError: rfc8693.ErrInvalidSubjectToken,
		},
		"expired subject token": {
			change:    func(f *fixture, form url.Values) { form.Set("subject_token", f.subjectToken(t, -time.Minute)) },
			wantError: rfc8693.ErrInvalidSubjectToken,
		},
		"unsupported subject token type": {
			change: func(_ *fixture, form url.Values) {
				form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:id_token")
			},
			wantError: fosite.ErrInvalidRequest,
		},
		"unsupported requested token type": {
			change: func(_ *fixture, form url.Values) {
				form.Set("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token")
			},
			wantError: fosite.ErrInvalidRequest,
		},
		"repeated subject token": {
			change:    func(_ *fixture, form url.Values) { form.Add("subject_token", "other") },
			wantError: fosite.ErrInvalidRequest,
		},
		"actor token": {
			change:    func(_ *fixture, form url.Values) { form.Set("actor_token", "actor") },
			wantError: fosite.ErrInvalidRequest,
		},
		"actor token type without an actor token": {
			change:    func(_ *fixture, form url.Values) { form.Set("actor_token_type", accessTokenType) },
			wantError: fosite.ErrInvalidRequest,
		},
		"unreachable storage": {
			change:    func(f *fixture, _ url.Values) { f.store.lookupErr = errors.New("connection refused") },
			wantError: fosite.ErrTemporarilyUnavailable,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			client := test.client
			if client == "" {
				client = "requester"
			}
			form := url.Values{"subject_token": {f.subjectToken(t, time.Hour)}, "subject_token_type": {accessTokenType}}
			if test.change != nil {
				test.change(f, form)
			}

			_, _, err := f.exchange(t, client, form)
			require.ErrorIs(t, err, test.wantError)
		})
	}
}
