// Copyright © 2026 Pocket ID
// SPDX-License-Identifier: Apache-2.0

package oauth2_test

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/pocket-id/fosite/v2/handler/oauth2"
)

func TestAccessTokenExpiresAtStaysWithinLifespan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Late in a second, rounding the expiry up would encode a lifetime one second longer than the lifespan
		time.Sleep(999 * time.Millisecond)
		iat := time.Now().Unix()
		assert.Equal(t, iat+900, oauth2.AccessTokenExpiresAt(15*time.Minute).Unix())
	})
}
