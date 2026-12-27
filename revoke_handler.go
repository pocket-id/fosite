// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"net/http"

	"go.opentelemetry.io/otel/trace"

	"github.com/ory/x/errorsx"
	"github.com/pocket-id/fosite/v2/internal/otelx"

	"github.com/pkg/errors"
)

// NewRevocationRequest handles incoming token revocation requests and
// validates various parameters as specified in:
// https://tools.ietf.org/html/rfc7009#section-2.1
//
// The authorization server first validates the client credentials (in
// case of a confidential client) and then verifies whether the token
// was issued to the client making the revocation request.  If this
// validation fails, the request is refused and the client is informed
// of the error by the authorization server as described below.
//
// In the next step, the authorization server invalidates the token.
// The invalidation takes place immediately, and the token cannot be
// used again after the revocation.
//
// * https://tools.ietf.org/html/rfc7009#section-2.2
// An invalid token type hint value is ignored by the authorization
// server and does not influence the revocation response.
//
// It returns the request the revoked tokens were granted for, or nil if the token is unknown or was already revoked.
func (f *Fosite) NewRevocationRequest(ctx context.Context, r *http.Request) (_ Requester, err error) {
	ctx, span := trace.SpanFromContext(ctx).TracerProvider().Tracer("github.com/pocket-id/fosite").Start(ctx, "Fosite.NewRevocationRequest")
	defer otelx.End(span, &err)

	ctx = context.WithValue(ctx, RequestContextKey, r)

	if r.Method != "POST" {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("HTTP method is '%s' but expected 'POST'.", r.Method))
	}

	// Malformed parameters are skipped, and multipart bodies are not read because their file parts would fill the disk with temporary files
	_ = r.ParseForm()
	if len(r.PostForm) == 0 {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The POST body can not be empty."))
	}

	// Only the first value would be used, so a client that sends two tokens would take both for revoked
	for _, name := range []string{"token", "token_type_hint", "client_id", "client_secret", "client_assertion", "client_assertion_type"} {
		if len(r.PostForm[name]) > 1 {
			return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("The '%s' parameter must not be included more than once.", name))
		}
	}

	client, err := f.AuthenticateClient(ctx, r, r.PostForm)
	if err != nil {
		return nil, err
	}

	token := r.PostForm.Get("token")
	if token == "" {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("Request parameter 'token' is missing"))
	}
	tokenTypeHint := TokenType(r.PostForm.Get("token_type_hint"))

	var found = false
	var revoked Requester
	for _, loader := range f.Config.GetRevocationHandlers(ctx) {
		request, err := loader.RevokeToken(ctx, token, tokenTypeHint, client)
		if errors.Is(err, ErrUnknownRequest) {
			continue
		} else if err != nil {
			return nil, err
		}
		found = true
		if request != nil {
			revoked = request
		}
	}

	if !found {
		return nil, errorsx.WithStack(ErrInvalidRequest)
	}

	return revoked, nil
}

// WriteRevocationResponse writes a token revocation response as specified in:
// https://tools.ietf.org/html/rfc7009#section-2.2
//
// The authorization server responds with HTTP status code 200 if the
// token has been revoked successfully or if the client submitted an
// invalid token.
//
// Note: invalid tokens do not cause an error response since the client
// cannot handle such an error in a reasonable way.  Moreover, the
// purpose of the revocation request, invalidating the particular token,
// is already achieved.
func (f *Fosite) WriteRevocationResponse(ctx context.Context, rw http.ResponseWriter, err error) {
	if err == nil {
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("Pragma", "no-cache")
		rw.WriteHeader(http.StatusOK)
		return
	}

	// The token may still exist after any error, so the client must not take it for revoked
	f.writeJsonError(ctx, rw, nil, err)
}
