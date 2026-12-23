// Copyright © 2026 Pocket ID
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"crypto/rsa"
	"math/big"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeySupportsAlgorithmRefusesOversizedRSAKeys(t *testing.T) {
	supported := func(bits uint) bool {
		modulus := new(big.Int).Lsh(big.NewInt(1), bits-1)
		key, err := jwk.Import[jwk.Key](&rsa.PublicKey{N: modulus.SetBit(modulus, 0, 1), E: 65537})
		require.NoError(t, err)
		return KeySupportsAlgorithm(key, jwa.RS256())
	}

	assert.True(t, supported(8192))
	assert.False(t, supported(8193))
}
