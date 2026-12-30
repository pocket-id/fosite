// Copyright © 2026 Pocket ID
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"github.com/pocket-id/fosite/v2"
	"github.com/pocket-id/fosite/v2/handler/oauth2"
	"github.com/pocket-id/fosite/v2/handler/rfc8693"
)

// RFC8693TokenExchangeFactory creates an OAuth2 token exchange grant handler
// The strategy must also implement rfc8693.Policy, which decides who may exchange which token
func RFC8693TokenExchangeFactory(config fosite.Configurator, storage fosite.Storage, strategy interface{}) interface{} {
	return &rfc8693.Handler{
		Strategy: strategy.(oauth2.AccessTokenStrategyProvider),
		Storage:  storage.(oauth2.AccessTokenStorageProvider),
		Policy:   strategy.(rfc8693.Policy),
		Config:   config,
	}
}
