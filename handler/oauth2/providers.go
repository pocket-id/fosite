// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package oauth2

import "github.com/pocket-id/fosite/v2"

type LifespanConfigProvider interface {
	fosite.AccessTokenLifespanProvider
	fosite.RefreshTokenLifespanProvider
	fosite.AuthorizeCodeLifespanProvider
}

// HMACSHAStrategyConfigProvider configures the lifespans and the prefix of the prefixed HMAC strategy
type HMACSHAStrategyConfigProvider interface {
	LifespanConfigProvider
	fosite.TokenPrefixProvider
}
