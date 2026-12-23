// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/pocket-id/fosite/v2"
	"github.com/pocket-id/fosite/v2/handler/oauth2"
	"github.com/pocket-id/fosite/v2/token/hmac"
)

var hmacshaStrategy = oauth2.NewHMACSHAStrategy(
	&hmac.HMACStrategy{Config: &fosite.Config{GlobalSecret: []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar")}},
	&fosite.Config{
		AccessTokenLifespan:   time.Hour * 24,
		AuthorizeCodeLifespan: time.Hour * 24,
	},
)

var hmacshaStrategyUnprefixed = oauth2.NewHMACSHAStrategyUnPrefixed(
	&hmac.HMACStrategy{Config: &fosite.Config{GlobalSecret: []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar")}},
	&fosite.Config{
		AccessTokenLifespan:   time.Hour * 24,
		AuthorizeCodeLifespan: time.Hour * 24,
	},
)

var hmacExpiredCase = fosite.Request{
	Client: &fosite.DefaultClient{
		Secret: []byte("foobarfoobarfoobarfoobar"),
	},
	Session: &fosite.DefaultSession{
		ExpiresAt: map[fosite.TokenType]time.Time{
			fosite.AccessToken:   time.Now().UTC().Add(-time.Hour),
			fosite.AuthorizeCode: time.Now().UTC().Add(-time.Hour),
			fosite.RefreshToken:  time.Now().UTC().Add(-time.Hour),
		},
	},
}

var hmacValidCase = fosite.Request{
	Client: &fosite.DefaultClient{
		Secret: []byte("foobarfoobarfoobarfoobar"),
	},
	Session: &fosite.DefaultSession{
		ExpiresAt: map[fosite.TokenType]time.Time{
			fosite.AccessToken:   time.Now().UTC().Add(time.Hour),
			fosite.AuthorizeCode: time.Now().UTC().Add(time.Hour),
			fosite.RefreshToken:  time.Now().UTC().Add(time.Hour),
		},
	},
}

func TestHMACAccessToken(t *testing.T) {
	for k, c := range []struct {
		r      fosite.Request
		pass   bool
		strat  any
		prefix string
	}{
		{
			r:      hmacValidCase,
			pass:   true,
			strat:  hmacshaStrategy,
			prefix: "pid_at_",
		},
		{
			r:      hmacExpiredCase,
			pass:   false,
			strat:  hmacshaStrategy,
			prefix: "pid_at_",
		},
		{
			r:     hmacValidCase,
			pass:  true,
			strat: hmacshaStrategyUnprefixed,
		},
	} {
		t.Run(fmt.Sprintf("case=%d", k), func(t *testing.T) {
			token, signature, err := hmacshaStrategy.GenerateAccessToken(context.Background(), &c.r)
			assert.NoError(t, err)
			assert.Equal(t, strings.Split(token, ".")[1], signature)
			assert.Contains(t, token, c.prefix)

			cases := []string{
				token,
			}
			if c.prefix != "" {
				cases = append(cases, strings.TrimPrefix(token, c.prefix))
			}

			for k, token := range cases {
				t.Run(fmt.Sprintf("prefix=%v", k == 0), func(t *testing.T) {
					err = hmacshaStrategy.ValidateAccessToken(context.Background(), &c.r, token)
					if c.pass {
						assert.NoError(t, err)
						validate := hmacshaStrategy.Enigma.Signature(token)
						assert.Equal(t, signature, validate)
					} else {
						assert.Error(t, err)
					}
				})
			}
		})
	}
}

func TestHMACRefreshToken(t *testing.T) {
	for k, c := range []struct {
		r    fosite.Request
		pass bool
	}{
		{
			r:    hmacValidCase,
			pass: true,
		},
		{
			r:    hmacExpiredCase,
			pass: false,
		},
	} {
		t.Run(fmt.Sprintf("case=%d", k), func(t *testing.T) {
			token, signature, err := hmacshaStrategy.GenerateRefreshToken(context.Background(), &c.r)
			assert.NoError(t, err)
			assert.Equal(t, strings.Split(token, ".")[1], signature)
			assert.Contains(t, token, "pid_rt_")

			for k, token := range []string{
				token,
				strings.TrimPrefix(token, "pid_rt_"),
			} {
				t.Run(fmt.Sprintf("prefix=%v", k == 0), func(t *testing.T) {
					err = hmacshaStrategy.ValidateRefreshToken(context.Background(), &c.r, token)
					if c.pass {
						assert.NoError(t, err)
						validate := hmacshaStrategy.Enigma.Signature(token)
						assert.Equal(t, signature, validate)
					} else {
						assert.Error(t, err)
					}
				})
			}
		})
	}
}

func TestHMACAuthorizeCode(t *testing.T) {
	for k, c := range []struct {
		r    fosite.Request
		pass bool
	}{
		{
			r:    hmacValidCase,
			pass: true,
		},
		{
			r:    hmacExpiredCase,
			pass: false,
		},
	} {
		t.Run(fmt.Sprintf("case=%d", k), func(t *testing.T) {
			token, signature, err := hmacshaStrategy.GenerateAuthorizeCode(context.Background(), &c.r)
			assert.NoError(t, err)
			assert.Equal(t, strings.Split(token, ".")[1], signature)
			assert.Contains(t, token, "pid_ac_")

			for k, token := range []string{
				token,
				strings.TrimPrefix(token, "pid_ac_"),
			} {
				t.Run(fmt.Sprintf("prefix=%v", k == 0), func(t *testing.T) {
					err = hmacshaStrategy.ValidateAuthorizeCode(context.Background(), &c.r, token)
					if c.pass {
						assert.NoError(t, err)
						validate := hmacshaStrategy.Enigma.Signature(token)
						assert.Equal(t, signature, validate)
					} else {
						assert.Error(t, err)
					}
				})
			}
		})
	}
}

func TestHMACCustomTokenPrefix(t *testing.T) {
	config := &fosite.Config{
		GlobalSecret:         []byte("foobarfoobarfoobarfoobarfoobarfoobarfoobarfoobar"),
		RefreshTokenLifespan: time.Hour,
		TokenPrefix:          "custom",
	}
	strategy := oauth2.NewHMACSHAStrategy(&hmac.HMACStrategy{Config: config}, config)

	token, _, err := strategy.GenerateRefreshToken(context.Background(), &hmacValidCase)
	assert.NoError(t, err)
	assert.True(t, strings.HasPrefix(token, "custom_rt_"))
	assert.NoError(t, strategy.ValidateRefreshToken(context.Background(), &hmacValidCase, token))

	// A token with the default prefix no longer validates once the prefix changed
	assert.Error(t, strategy.ValidateRefreshToken(context.Background(), &hmacValidCase, "pid_rt_"+strings.TrimPrefix(token, "custom_rt_")))
}
