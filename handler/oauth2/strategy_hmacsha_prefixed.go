// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"fmt"
	"strings"

	enigma "github.com/pocket-id/fosite/v2/token/hmac"

	"github.com/pocket-id/fosite/v2"
)

var (
	_ AuthorizeCodeStrategy = (*HMACSHAStrategy)(nil)
	_ AccessTokenStrategy   = (*HMACSHAStrategy)(nil)
	_ RefreshTokenStrategy  = (*HMACSHAStrategy)(nil)
)

type HMACSHAStrategy struct {
	*HMACSHAStrategyUnPrefixed
	Config HMACSHAStrategyConfigProvider
}

func NewHMACSHAStrategy(
	enigma *enigma.HMACStrategy,
	config HMACSHAStrategyConfigProvider,
) *HMACSHAStrategy {
	return &HMACSHAStrategy{
		HMACSHAStrategyUnPrefixed: NewHMACSHAStrategyUnPrefixed(enigma, config),
		Config:                    config,
	}
}

func (h *HMACSHAStrategy) getPrefix(ctx context.Context, part string) string {
	return fmt.Sprintf("%s_%s_", h.Config.GetTokenPrefix(ctx), part)
}

func (h *HMACSHAStrategy) trimPrefix(ctx context.Context, token, part string) string {
	return strings.TrimPrefix(token, h.getPrefix(ctx, part))
}

func (h *HMACSHAStrategy) setPrefix(ctx context.Context, token, part string) string {
	if token == "" {
		return ""
	}
	return h.getPrefix(ctx, part) + token
}

func (h *HMACSHAStrategy) GenerateAccessToken(ctx context.Context, r fosite.Requester) (token string, signature string, err error) {
	token, sig, err := h.HMACSHAStrategyUnPrefixed.GenerateAccessToken(ctx, r)
	return h.setPrefix(ctx, token, "at"), sig, err
}

func (h *HMACSHAStrategy) ValidateAccessToken(ctx context.Context, r fosite.Requester, token string) (err error) {
	return h.HMACSHAStrategyUnPrefixed.ValidateAccessToken(ctx, r, h.trimPrefix(ctx, token, "at"))
}

func (h *HMACSHAStrategy) GenerateRefreshToken(ctx context.Context, r fosite.Requester) (token string, signature string, err error) {
	token, sig, err := h.HMACSHAStrategyUnPrefixed.GenerateRefreshToken(ctx, r)
	return h.setPrefix(ctx, token, "rt"), sig, err
}

func (h *HMACSHAStrategy) ValidateRefreshToken(ctx context.Context, r fosite.Requester, token string) (err error) {
	return h.HMACSHAStrategyUnPrefixed.ValidateRefreshToken(ctx, r, h.trimPrefix(ctx, token, "rt"))
}

func (h *HMACSHAStrategy) GenerateAuthorizeCode(ctx context.Context, r fosite.Requester) (token string, signature string, err error) {
	token, sig, err := h.HMACSHAStrategyUnPrefixed.GenerateAuthorizeCode(ctx, r)
	return h.setPrefix(ctx, token, "ac"), sig, err
}

func (h *HMACSHAStrategy) ValidateAuthorizeCode(ctx context.Context, r fosite.Requester, token string) (err error) {
	return h.HMACSHAStrategyUnPrefixed.ValidateAuthorizeCode(ctx, r, h.trimPrefix(ctx, token, "ac"))
}
