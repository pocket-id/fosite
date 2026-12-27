// Copyright © 2026 Pocket ID
// SPDX-License-Identifier: Apache-2.0

package fosite_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/pocket-id/fosite/v2"
	"github.com/pocket-id/fosite/v2/internal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestClientResolverIsUsedForClientAuthentication(t *testing.T) {
	ctrl := gomock.NewController(t)
	store := internal.NewMockStorage(ctrl)
	resolved := &fosite.DefaultClient{ID: "resolved-client", Public: true}
	config := &fosite.Config{
		ClientResolver: fosite.ClientResolverFunc(func(_ context.Context, clientID string, _ fosite.ClientLookupFunc) (fosite.Client, error) {
			assert.Equal(t, "requested-client", clientID)
			return resolved, nil
		}),
	}
	provider := &fosite.Fosite{Store: store, Config: config}
	request := httptest.NewRequest("POST", "https://server.example.com/oauth/token", nil)

	client, err := provider.DefaultClientAuthenticationStrategy(t.Context(), request, url.Values{"client_id": {"requested-client"}})
	require.NoError(t, err)
	assert.Same(t, resolved, client)
}

func TestUnreachableClientStoreIsNotAnInvalidClient(t *testing.T) {
	ctrl := gomock.NewController(t)
	clients := internal.NewMockClientManager(ctrl)
	clients.EXPECT().GetClient(gomock.Any(), "client").AnyTimes().Return(nil, errors.New("connection refused"))
	store := internal.NewMockStorage(ctrl)
	store.EXPECT().FositeClientManager().AnyTimes().Return(clients)
	provider := &fosite.Fosite{Store: store, Config: &fosite.Config{}}

	for name, request := range map[string]func(*http.Request) error{
		"authorization": func(r *http.Request) error {
			_, err := provider.NewAuthorizeRequest(r.Context(), r)
			return err
		},
		"pushed authorization": func(r *http.Request) error {
			_, err := provider.NewPushedAuthorizeRequest(r.Context(), r)
			return err
		},
		"revocation": func(r *http.Request) error {
			_, err := provider.NewRevocationRequest(r.Context(), r)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader("client_id=client"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			err := request(r)
			require.ErrorIs(t, err, fosite.ErrTemporarilyUnavailable)
			assert.Equal(t, "connection refused", fosite.ErrorToRFC6749Error(err).Debug())
		})
	}
}
