// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"

	"go.opentelemetry.io/otel/trace"

	"github.com/ory/x/errorsx"
	"github.com/pocket-id/fosite/v2/internal/otelx"
)

func (f *Fosite) NewAuthorizeResponse(ctx context.Context, ar AuthorizeRequester, session Session) (_ AuthorizeResponder, err error) {
	ctx, span := trace.SpanFromContext(ctx).TracerProvider().Tracer("github.com/pocket-id/fosite").Start(ctx, "Fosite.NewAuthorizeResponse")
	defer otelx.End(span, &err)

	ar.SetSession(session)

	store, ok := f.Store.(Transactional)
	if !ok {
		return f.handleAuthorizeRequest(ctx, ar)
	}

	// Several handlers store a session for the same code, so all of them are kept or none
	var resp AuthorizeResponder
	var handlerErr error
	err = store.Transaction(ctx, func(ctx context.Context) error {
		resp, handlerErr = f.handleAuthorizeRequest(ctx, ar)
		return handlerErr
	})
	if handlerErr != nil {
		return nil, handlerErr
	}
	// The transaction itself failed to begin or commit, which the storage reports without an OAuth 2.0 error code
	if err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	return resp, nil
}

// handleAuthorizeRequest creates a new response on every call, because the storage may retry the transaction
func (f *Fosite) handleAuthorizeRequest(ctx context.Context, ar AuthorizeRequester) (AuthorizeResponder, error) {
	resp := NewAuthorizeResponse()

	ctx = context.WithValue(ctx, AuthorizeRequestContextKey, ar)
	ctx = context.WithValue(ctx, AuthorizeResponseContextKey, resp)

	for _, h := range f.Config.GetAuthorizeEndpointHandlers(ctx) {
		if err := h.HandleAuthorizeEndpointRequest(ctx, ar, resp); err != nil {
			return nil, err
		}
	}

	if !ar.DidHandleAllResponseTypes() {
		return nil, errorsx.WithStack(ErrUnsupportedResponseType)
	}

	if ar.GetDefaultResponseMode() == ResponseModeFragment && ar.GetResponseMode() == ResponseModeQuery {
		return nil, ErrUnsupportedResponseMode.WithHintf("Insecure response_mode '%s' for the response_type '%s'.", ar.GetResponseMode(), ar.GetResponseTypes())
	}

	return resp, nil
}
