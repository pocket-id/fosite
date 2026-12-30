// Copyright © 2026 Pocket ID
// SPDX-License-Identifier: Apache-2.0

// Package rfc8693 implements the OAuth 2.0 Token Exchange grant for access tokens
package rfc8693

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/ory/x/errorsx"

	"github.com/pocket-id/fosite/v2"
	"github.com/pocket-id/fosite/v2/handler/oauth2"
)

// tokenTypeAccessToken marks a token as an access token of this authorization server, whatever its format (RFC 8693 section 3)
const tokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token" // #nosec G101 -- not a credential

// ErrInvalidSubjectToken refuses a subject token that is invalid or that the client may not exchange
// A Policy returns it as well, so a client can't tell a token it may not exchange from one that doesn't exist
var ErrInvalidSubjectToken = fosite.ErrInvalidRequest.WithHint("The 'subject_token' is invalid, or the OAuth 2.0 Client is not allowed to exchange it.")

// Policy decides which tokens a client may exchange and what it gets for them, which RFC 8693 leaves to the authorization server
type Policy interface {
	// GrantTokenExchange checks whether the client of the request may exchange the subject token, and grants the request its session, scopes and audience
	// The target is still unchecked in the 'resource' and 'audience' parameters of the request form
	// The expiry of the session is set afterwards
	GrantTokenExchange(ctx context.Context, request fosite.AccessRequester, subject fosite.Requester) error
}

var _ fosite.TokenEndpointHandler = (*Handler)(nil)

// Handler exchanges an access token for another one that acts for the same subject
// It issues no refresh token and doesn't support delegation with an actor token
type Handler struct {
	Storage  oauth2.AccessTokenStorageProvider
	Strategy oauth2.AccessTokenStrategyProvider
	Policy   Policy
	Config   fosite.AccessTokenLifespanProvider
}

// HandleTokenEndpointRequest implements https://www.rfc-editor.org/rfc/rfc8693#section-2.1
func (h *Handler) HandleTokenEndpointRequest(ctx context.Context, request fosite.AccessRequester) error {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(fosite.ErrUnknownRequest)
	}

	// Anyone could present a stolen token as a public client, because such a client doesn't authenticate
	client := request.GetClient()
	if client.IsPublic() || !client.GetGrantTypes().Has(string(fosite.GrantTypeTokenExchange)) {
		return errorsx.WithStack(fosite.ErrUnauthorizedClient.WithHintf("The OAuth 2.0 Client is not allowed to use authorization grant '%s'.", fosite.GrantTypeTokenExchange))
	}

	if err := validateParameters(request.GetRequestForm()); err != nil {
		return err
	}

	subject, err := h.loadSubjectToken(ctx, request.GetRequestForm().Get("subject_token"), request.GetSession())
	if err != nil {
		return err
	}

	if err := h.Policy.GrantTokenExchange(ctx, request, subject); err != nil {
		return err
	}

	// The new token never outlives the one it was exchanged for, so exchanging it again can't extend its lifetime
	lifespan := fosite.GetEffectiveLifespan(client, fosite.GrantTypeTokenExchange, fosite.AccessToken, h.Config.GetAccessTokenLifespan(ctx))
	expiresAt := oauth2.AccessTokenExpiresAt(lifespan)
	subjectExpiresAt := subject.GetSession().GetExpiresAt(fosite.AccessToken)
	if !subjectExpiresAt.IsZero() && subjectExpiresAt.Before(expiresAt) {
		expiresAt = subjectExpiresAt
	}
	request.GetSession().SetExpiresAt(fosite.AccessToken, expiresAt)
	return nil
}

func validateParameters(form url.Values) error {
	for _, name := range []string{"subject_token", "subject_token_type", "requested_token_type", "actor_token", "actor_token_type"} {
		if len(form[name]) > 1 {
			return errorsx.WithStack(fosite.ErrInvalidRequest.WithHintf("The '%s' parameter must not be repeated.", name))
		}
	}

	if form.Get("subject_token") == "" {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHint("Request parameter 'subject_token' is missing."))
	}
	if form.Get("subject_token_type") != tokenTypeAccessToken {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHintf("The 'subject_token_type' must be '%s'.", tokenTypeAccessToken))
	}
	if requested := form.Get("requested_token_type"); requested != "" && requested != tokenTypeAccessToken {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHintf("The 'requested_token_type' must be '%s'.", tokenTypeAccessToken))
	}

	// Ignoring the actor would issue a token that doesn't name it, although the client asked for that
	if form.Get("actor_token") != "" || form.Get("actor_token_type") != "" {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHint("Actor tokens are not supported."))
	}
	return nil
}

// loadSubjectToken returns the request the subject token was issued for
// Unlike the token introspection it answers with the errors of RFC 8693 section 2.2.2, because a 401 would tell the client that its own credentials are wrong
func (h *Handler) loadSubjectToken(ctx context.Context, token string, session fosite.Session) (fosite.Requester, error) {
	strategy := h.Strategy.AccessTokenStrategy()
	subject, err := h.Storage.AccessTokenStorage().GetAccessTokenSession(ctx, strategy.AccessTokenSignature(ctx, token), session)
	if err != nil {
		// A storage that can't be reached says nothing about the token, so the client is asked to try again
		var rfcErr *fosite.RFC6749Error
		if !errors.As(err, &rfcErr) || rfcErr.StatusCode() >= http.StatusInternalServerError {
			return nil, errorsx.WithStack(fosite.ErrTemporarilyUnavailable.WithWrap(err).WithDebug(err.Error()))
		}
		return nil, errorsx.WithStack(ErrInvalidSubjectToken.WithWrap(err).WithDebug(err.Error()))
	}

	if err := strategy.ValidateAccessToken(ctx, subject, token); err != nil {
		return nil, errorsx.WithStack(ErrInvalidSubjectToken.WithWrap(err).WithDebug(err.Error()))
	}
	return subject, nil
}

// PopulateTokenEndpointResponse implements https://www.rfc-editor.org/rfc/rfc8693#section-2.2.1
func (h *Handler) PopulateTokenEndpointResponse(ctx context.Context, request fosite.AccessRequester, response fosite.AccessResponder) error {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(fosite.ErrUnknownRequest)
	}

	token, signature, err := h.Strategy.AccessTokenStrategy().GenerateAccessToken(ctx, request)
	if err != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	// Sanitizing the request keeps the subject token out of the storage
	if err := h.Storage.AccessTokenStorage().CreateAccessTokenSession(ctx, signature, request.Sanitize([]string{})); err != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	response.SetAccessToken(token)
	response.SetTokenType(fosite.BearerAccessToken)
	response.SetExpiresIn(time.Until(request.GetSession().GetExpiresAt(fosite.AccessToken)))
	response.SetScopes(request.GetGrantedScopes())
	response.SetExtra("issued_token_type", tokenTypeAccessToken)
	return nil
}

func (h *Handler) CanSkipClientAuth(context.Context, fosite.AccessRequester) bool {
	return false
}

func (h *Handler) CanHandleTokenEndpointRequest(_ context.Context, request fosite.AccessRequester) bool {
	return request.GetGrantTypes().ExactOne(string(fosite.GrantTypeTokenExchange))
}
