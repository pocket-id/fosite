// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package fosite_test

import (
	"context"
	"testing"

	"github.com/pkg/errors"
	"github.com/stretchr/testify/assert"
	gomock "go.uber.org/mock/gomock"

	"github.com/pocket-id/fosite/v2"
	. "github.com/pocket-id/fosite/v2"
	. "github.com/pocket-id/fosite/v2/internal"
)

func TestNewAuthorizeResponse(t *testing.T) {
	ctrl := gomock.NewController(t)
	handlers := []*MockAuthorizeEndpointHandler{NewMockAuthorizeEndpointHandler(ctrl)}
	ar := NewMockAuthorizeRequester(ctrl)
	t.Cleanup(ctrl.Finish)

	ctx := context.Background()
	oauth2 := &Fosite{Config: &Config{AuthorizeEndpointHandlers: AuthorizeEndpointHandlers{handlers[0]}}}
	duo := &Fosite{Config: &Config{AuthorizeEndpointHandlers: AuthorizeEndpointHandlers{handlers[0], handlers[0]}}}
	ar.EXPECT().SetSession(gomock.Eq(new(DefaultSession))).AnyTimes()
	fooErr := errors.New("foo")
	for k, c := range []struct {
		isErr     bool
		mock      func()
		expectErr error
	}{
		{
			mock: func() {
				handlers[0].EXPECT().HandleAuthorizeEndpointRequest(gomock.Any(), gomock.Any(), gomock.Any()).Return(fooErr)
			},
			isErr:     true,
			expectErr: fooErr,
		},
		{
			mock: func() {
				handlers[0].EXPECT().HandleAuthorizeEndpointRequest(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
				ar.EXPECT().DidHandleAllResponseTypes().Return(true)
				ar.EXPECT().GetDefaultResponseMode().Return(ResponseModeFragment)
				ar.EXPECT().GetResponseMode().Return(ResponseModeDefault)
			},
			isErr: false,
		},
		{
			mock: func() {
				oauth2 = duo
				handlers[0].EXPECT().HandleAuthorizeEndpointRequest(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
				handlers[0].EXPECT().HandleAuthorizeEndpointRequest(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
				ar.EXPECT().DidHandleAllResponseTypes().Return(true)
				ar.EXPECT().GetDefaultResponseMode().Return(ResponseModeFragment)
				ar.EXPECT().GetResponseMode().Return(ResponseModeDefault)
			},
			isErr: false,
		},
		{
			mock: func() {
				oauth2 = duo
				handlers[0].EXPECT().HandleAuthorizeEndpointRequest(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
				handlers[0].EXPECT().HandleAuthorizeEndpointRequest(gomock.Any(), gomock.Any(), gomock.Any()).Return(fooErr)
			},
			isErr:     true,
			expectErr: fooErr,
		},
		{
			mock: func() {
				oauth2 = duo
				handlers[0].EXPECT().HandleAuthorizeEndpointRequest(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
				handlers[0].EXPECT().HandleAuthorizeEndpointRequest(gomock.Any(), gomock.Any(), gomock.Any()).Return(nil)
				ar.EXPECT().DidHandleAllResponseTypes().Return(true)
				ar.EXPECT().GetDefaultResponseMode().Return(ResponseModeFragment)
				ar.EXPECT().GetResponseMode().Return(ResponseModeQuery).Times(2)
				ar.EXPECT().GetResponseTypes().Return([]string{"token", "code"})
			},
			isErr:     true,
			expectErr: ErrUnsupportedResponseMode.WithHintf("Insecure response_mode '%s' for the response_type '%s'.", ResponseModeQuery, fosite.Arguments{"token", "code"}),
		},
	} {
		c.mock()
		responder, err := oauth2.NewAuthorizeResponse(ctx, ar, new(DefaultSession))
		assert.Equal(t, c.isErr, err != nil, "%d: %s", k, err)
		if err != nil {
			assert.Equal(t, c.expectErr, err, "%d: %s", k, err)
			assert.Nil(t, responder, "%d", k)
		} else {
			assert.NotNil(t, responder, "%d", k)
		}
		t.Logf("Passed test case %d", k)
	}
}

func TestNewAuthorizeResponseTransaction(t *testing.T) {
	type inTransaction struct{}
	commitErr := errors.New("commit failed")
	handlerErr := ErrInvalidRequest.WithHint("rejected by a handler")

	for _, tc := range []struct {
		name        string
		attempts    int
		handlerErr  error
		commitErr   error
		expectErr   error
		expectCause error
	}{
		{name: "commits once for all handlers", attempts: 1},
		{name: "returns only the code of the last attempt when the storage retries", attempts: 2},
		{name: "keeps the error of a handler", attempts: 1, handlerErr: handlerErr, expectErr: handlerErr},
		{name: "reports a failed commit as a server error", attempts: 1, commitErr: commitErr, expectErr: ErrServerError, expectCause: commitErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			codeHandler, sessionHandler := NewMockAuthorizeEndpointHandler(ctrl), NewMockAuthorizeEndpointHandler(ctrl)
			transactional := NewMockTransactional(ctrl)
			provider := &Fosite{
				Store: struct {
					*MockStorage
					*MockTransactional
				}{NewMockStorage(ctrl), transactional},
				Config: &Config{AuthorizeEndpointHandlers: AuthorizeEndpointHandlers{codeHandler, sessionHandler}},
			}

			transactional.EXPECT().Transaction(gomock.Any(), gomock.Any()).DoAndReturn(func(ctx context.Context, fn func(context.Context) error) error {
				for range tc.attempts {
					if err := fn(context.WithValue(ctx, inTransaction{}, true)); err != nil {
						return err
					}
				}
				return tc.commitErr
			})
			codeHandler.EXPECT().HandleAuthorizeEndpointRequest(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(ctx context.Context, ar AuthorizeRequester, resp AuthorizeResponder) error {
				assert.NotNil(t, ctx.Value(inTransaction{}))
				resp.AddParameter("code", "code")
				ar.SetResponseTypeHandled("code")
				return nil
			}).Times(tc.attempts)
			sessionHandler.EXPECT().HandleAuthorizeEndpointRequest(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(ctx context.Context, _ AuthorizeRequester, _ AuthorizeResponder) error {
				assert.NotNil(t, ctx.Value(inTransaction{}))
				return tc.handlerErr
			}).Times(tc.attempts)

			ar := NewAuthorizeRequest()
			ar.ResponseTypes = Arguments{"code"}
			resp, err := provider.NewAuthorizeResponse(t.Context(), ar, new(DefaultSession))
			if tc.expectErr != nil {
				assert.ErrorIs(t, err, tc.expectErr)
				assert.Nil(t, resp)
				if tc.expectCause != nil {
					assert.ErrorIs(t, err, tc.expectCause)
				}
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, []string{"code"}, resp.GetParameters()["code"])
		})
	}
}
