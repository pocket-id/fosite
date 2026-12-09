// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/pocket-id/fosite/internal/gen"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mustJWK imports a raw key as a JSON Web Key with a key ID and an algorithm, either of which may be empty
func mustJWK(t testing.TB, raw any, kid, alg string) jwk.Key {
	t.Helper()
	k, err := jwk.Import[jwk.Key](raw)
	require.NoError(t, err)

	if kid != "" {
		err = k.Set(jwk.KeyIDKey, kid)
		require.NoError(t, err)
	}

	if alg != "" {
		err = k.Set(jwk.AlgorithmKey, alg)
		require.NoError(t, err)
	}

	return k
}

// mustJWKSet builds a key set from JSON Web Keys
func mustJWKSet(t testing.TB, keys ...jwk.Key) jwk.Set {
	t.Helper()
	set := jwk.NewSet()
	for _, k := range keys {
		err := set.AddKey(k)
		require.NoError(t, err)
	}

	return set
}

var header = &Headers{
	Extra: map[string]any{
		"foo": "bar",
	},
}

func TestHash(t *testing.T) {
	for k, tc := range []struct {
		d        string
		strategy Signer
	}{
		{
			d: "RS256",
			strategy: &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) {
				return gen.MustRSAKey(), nil
			}},
		},
		{
			d: "ES256",
			strategy: &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) {
				return gen.MustES256Key(), nil
			}},
		},
	} {
		t.Run(fmt.Sprintf("case=%d/strategy=%s", k, tc.d), func(t *testing.T) {
			in := []byte("foo")
			out, err := tc.strategy.Hash(t.Context(), in)
			assert.NoError(t, err)
			assert.NotEqual(t, in, out)
		})
	}
}

func TestAssign(t *testing.T) {
	for k, c := range [][]map[string]any{
		{
			{"foo": "bar"},
			{"baz": "bar"},
			{"foo": "bar", "baz": "bar"},
		},
		{
			{"foo": "bar"},
			{"foo": "baz"},
			{"foo": "bar"},
		},
		{
			{},
			{"foo": "baz"},
			{"foo": "baz"},
		},
		{
			{"foo": "bar"},
			{"foo": "baz", "bar": "baz"},
			{"foo": "bar", "bar": "baz"},
		},
	} {
		assert.EqualValues(t, c[2], assign(c[0], c[1]), "Case %d", k)
	}
}

func TestGenerateJWT(t *testing.T) {
	var key any = gen.MustRSAKey()
	for k, tc := range []struct {
		d        string
		strategy Signer
		resetKey func(strategy Signer)
	}{
		{
			d: "DefaultSigner",
			strategy: &DefaultSigner{
				GetPrivateKey: func(_ context.Context) (any, error) {
					return key, nil
				},
			},
			resetKey: func(strategy Signer) {
				key = gen.MustRSAKey()
			},
		},
		{
			d: "ES256JWTStrategy",
			strategy: &DefaultSigner{
				GetPrivateKey: func(_ context.Context) (any, error) {
					return key, nil
				},
			},
			resetKey: func(strategy Signer) {
				key = mustJWK(t, gen.MustES521Key(), "test-id", "ES512")
			},
		},
		{
			d: "ES256JWTStrategy",
			strategy: &DefaultSigner{
				GetPrivateKey: func(_ context.Context) (any, error) {
					return key, nil
				},
			},
			resetKey: func(strategy Signer) {
				key = gen.MustES256Key()
			},
		},
	} {
		t.Run(fmt.Sprintf("case=%d/strategy=%s", k, tc.d), func(t *testing.T) {
			claims := &JWTClaims{
				ExpiresAt: time.Now().UTC().Add(time.Hour),
			}

			token, sig, err := tc.strategy.Generate(t.Context(), claims.ToMapClaims(), header)
			require.NoError(t, err)
			require.NotEmpty(t, token)
			require.NotEmpty(t, sig)

			decoded, err := tc.strategy.Decode(t.Context(), token)
			require.NoError(t, err)
			require.NotNil(t, decoded)

			if k, ok := key.(jwk.Key); ok {
				kid, _ := k.KeyID()
				require.Equal(t, kid, decoded.Header["kid"])
			}

			_, err = tc.strategy.Validate(t.Context(), token)
			require.NoError(t, err)

			_, err = tc.strategy.Validate(t.Context(), token+"."+"0123456789")
			require.Error(t, err)

			partToken := strings.Split(token, ".")[2]

			_, err = tc.strategy.Validate(t.Context(), partToken)
			require.Error(t, err)

			// Reset private key
			tc.resetKey(tc.strategy)

			// Lets validate the exp claim
			claims = &JWTClaims{
				ExpiresAt: time.Now().UTC().Add(-time.Hour),
			}
			token, _, err = tc.strategy.Generate(t.Context(), claims.ToMapClaims(), header)
			require.NoError(t, err)
			require.NotNil(t, token)

			_, err = tc.strategy.Validate(t.Context(), token)
			require.Error(t, err)

			// Lets validate the nbf claim
			claims = &JWTClaims{
				NotBefore: time.Now().UTC().Add(time.Hour),
			}
			token, _, err = tc.strategy.Generate(t.Context(), claims.ToMapClaims(), header)
			require.NoError(t, err)
			require.NotNil(t, token)
			// t.Logf("%s.%s", token, sig)
			sig, err = tc.strategy.Validate(t.Context(), token)
			require.Error(t, err)
			require.Empty(t, sig, "%s", err)
		})
	}
}

func TestValidateSignatureRejectsJWT(t *testing.T) {
	for k, tc := range []struct {
		d        string
		strategy Signer
	}{
		{
			d: "RS256",
			strategy: &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) {
				return gen.MustRSAKey(), nil
			},
			},
		},
		{
			d: "ES256",
			strategy: &DefaultSigner{
				GetPrivateKey: func(_ context.Context) (any, error) {
					return gen.MustES256Key(), nil
				},
			},
		},
	} {
		t.Run(fmt.Sprintf("case=%d/strategy=%s", k, tc.d), func(t *testing.T) {
			for k, c := range []string{
				"",
				" ",
				"foo.bar",
				"foo.",
				".foo",
			} {
				_, err := tc.strategy.Validate(t.Context(), c)
				assert.Error(t, err)
				t.Logf("Passed test case %d", k)
			}
		})
	}
}

func TestDecodeVerifiesSignatureBeforeClaims(t *testing.T) {
	key := gen.MustRSAKey()
	strategy := &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) { return key, nil }}

	token, _, err := strategy.Generate(t.Context(), MapClaims{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, header)
	require.NoError(t, err)
	parts := strings.Split(token, ".")

	t.Run("genuine signature with replaced claims", func(t *testing.T) {
		replaced := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"mallory","padding":"`+strings.Repeat("a", 1<<16)+`"}`)) + "." + parts[2]
		decoded, err := strategy.Decode(t.Context(), replaced)

		var ve *ValidationError
		require.ErrorAs(t, err, &ve)
		assert.True(t, ve.Has(ValidationErrorSignatureInvalid))
		// No token means the claims were never decoded
		assert.Nil(t, decoded)
	})

	t.Run("malformed claims with an invalid signature fail the signature check", func(t *testing.T) {
		// Decoding the claims first would report them as invalid instead
		malformed := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte("not json")) + "." + parts[2]
		_, err := strategy.Decode(t.Context(), malformed)

		var ve *ValidationError
		require.ErrorAs(t, err, &ve)
		assert.True(t, ve.Has(ValidationErrorSignatureInvalid))
		assert.False(t, ve.Has(ValidationErrorClaimsInvalid))
	})

	t.Run("large header within the limit", func(t *testing.T) {
		large, _, err := strategy.Generate(t.Context(), MapClaims{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, &Headers{Extra: map[string]any{"x-chain": strings.Repeat("A", 8<<10)}})
		require.NoError(t, err)
		decoded, err := strategy.Decode(t.Context(), large)
		require.NoError(t, err)
		assert.Equal(t, "alice", decoded.Claims["sub"])
	})

	t.Run("oversized header", func(t *testing.T) {
		oversized := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","x":"`+strings.Repeat("a", maxVerifiedHeaderLength)+`"}`)) + "." + parts[1] + "." + parts[2]
		_, err := strategy.Decode(t.Context(), oversized)

		var ve *ValidationError
		require.ErrorAs(t, err, &ve)
		assert.True(t, ve.Has(ValidationErrorMalformed))
	})

	t.Run("expired token still returns its claims", func(t *testing.T) {
		expired, _, err := strategy.Generate(t.Context(), MapClaims{"sub": "alice", "exp": time.Now().Add(-time.Hour).Unix()}, header)
		require.NoError(t, err)
		decoded, err := strategy.Decode(t.Context(), expired)

		var ve *ValidationError
		require.ErrorAs(t, err, &ve)
		assert.True(t, ve.Has(ValidationErrorExpired))
		assert.Equal(t, "alice", decoded.Claims["sub"])
	})
}

func TestEd25519JSONWebKey(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	tc := map[string]any{
		"JSON Web Key": mustJWK(t, privateKey, "", "EdDSA"),
		"raw key":      privateKey,
	}
	for name, key := range tc {
		t.Run(name, func(t *testing.T) {
			strategy := &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) { return key, nil }}

			token, sig, err := strategy.Generate(t.Context(), MapClaims{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, header)
			require.NoError(t, err)

			decoded, err := strategy.Decode(t.Context(), token)
			require.NoError(t, err)
			assert.Equal(t, "alice", decoded.Claims["sub"])
			assert.Equal(t, "EdDSA", decoded.Header["alg"])

			validatedSig, err := strategy.Validate(t.Context(), token)
			require.NoError(t, err)
			assert.Equal(t, sig, validatedSig)
		})
	}
}

func TestMLDSAKeys(t *testing.T) {
	claims := MapClaims{
		"sub": "alice",
		"exp": time.Now().Add(time.Hour).Unix(),
	}

	tc := []mldsa.Parameters{
		mldsa.MLDSA44(),
		mldsa.MLDSA65(),
		mldsa.MLDSA87(),
	}
	for _, params := range tc {
		privateKey, err := mldsa.GenerateKey(params)
		require.NoError(t, err)

		nk := map[string]any{
			"raw key":                     privateKey,
			"JSON Web Key":                mustJWK(t, privateKey, "pq", params.String()),
			"JSON Web Key with no key ID": mustJWK(t, privateKey, "", ""),
		}
		for name, key := range nk {
			t.Run(params.String()+"/"+name, func(t *testing.T) {
				strategy := &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) { return key, nil }}

				token, sig, err := strategy.Generate(t.Context(), claims, header)
				require.NoError(t, err)

				decoded, err := strategy.Decode(t.Context(), token)
				require.NoError(t, err)
				assert.Equal(t, params.String(), decoded.Header["alg"])
				assert.Equal(t, params.String(), decoded.Method.String())
				assert.Equal(t, "alice", decoded.Claims["sub"])

				validatedSig, err := strategy.Validate(t.Context(), token)
				require.NoError(t, err)
				assert.Equal(t, sig, validatedSig)

				// The public key verifies the token through ParseWithClaims too
				parsed, err := ParseWithClaims(token, MapClaims{}, func(*Token) (any, error) { return privateKey.PublicKey(), nil })
				require.NoError(t, err)
				assert.True(t, parsed.Valid())
			})
		}
	}

	t.Run("a key of another parameter set does not verify", func(t *testing.T) {
		signingKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		otherKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
		require.NoError(t, err)

		token, _, err := generateToken(claims, header, jwa.MLDSA65(), signingKey)
		require.NoError(t, err)

		_, err = ParseWithClaims(token, MapClaims{}, func(*Token) (any, error) { return otherKey.PublicKey(), nil })
		var ve *ValidationError
		require.ErrorAs(t, err, &ve)
		assert.True(t, ve.Has(ValidationErrorSignatureInvalid))
	})

	t.Run("a token can't name another parameter set for the key", func(t *testing.T) {
		signingKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)

		_, _, err = generateToken(claims, header, jwa.MLDSA87(), signingKey)
		assert.Error(t, err)
	})
}

// opaqueSigner hides the type of a private key, like a key in a hardware module
type opaqueSigner struct{ crypto.Signer }

func TestOpaqueSigner(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	for alg, key := range map[string]crypto.Signer{"RS256": gen.MustRSAKey(), "ES384": ecKey} {
		t.Run(alg, func(t *testing.T) {
			strategy := &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) { return opaqueSigner{key}, nil }}

			token, _, err := strategy.Generate(t.Context(), MapClaims{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}, header)
			require.NoError(t, err)

			decoded, err := strategy.Decode(t.Context(), token)
			require.NoError(t, err)
			assert.Equal(t, alg, decoded.Header["alg"])
		})
	}
}

func TestSingleKeyPinsTheAlgorithm(t *testing.T) {
	rsaKey := gen.MustRSAKey()
	claims := MapClaims{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}

	for name, key := range map[string]any{"raw key": rsaKey, "JSON Web Key": mustJWK(t, rsaKey, "rsa", "RS256")} {
		t.Run(name, func(t *testing.T) {
			strategy := &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) { return key, nil }}

			// The RSA key makes a valid PS256 signature, which the signer must not accept for its RS256 key
			token, _, err := generateToken(claims, &Headers{Extra: map[string]any{"kid": "rsa"}}, jwa.PS256(), rsaKey)
			require.NoError(t, err)

			_, err = strategy.Decode(t.Context(), token)
			var ve *ValidationError
			require.ErrorAs(t, err, &ve)
			assert.True(t, ve.Has(ValidationErrorSignatureInvalid))
		})
	}
}

func TestECDSACurveMustMatchAlgorithm(t *testing.T) {
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	t.Run("the default algorithm follows the curve", func(t *testing.T) {
		strategy := &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) { return p384Key, nil }}
		token, _, err := strategy.Generate(t.Context(), MapClaims{"sub": "alice"}, header)
		require.NoError(t, err)

		decoded, err := strategy.Decode(t.Context(), token)
		require.NoError(t, err)
		assert.Equal(t, "ES384", decoded.Header["alg"])
	})

	t.Run("a key on another curve can't sign", func(t *testing.T) {
		_, _, err := generateToken(MapClaims{"sub": "alice"}, header, jwa.ES256(), p384Key)
		assert.Error(t, err)
	})

	t.Run("a key on another curve can't verify", func(t *testing.T) {
		token, _, err := generateToken(MapClaims{"sub": "alice"}, header, jwa.ES384(), p384Key)
		require.NoError(t, err)

		// Relabelling the token as ES256 is caught before the curve is checked by the signature
		parts := strings.Split(token, ".")
		relabelled := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + parts[1] + "." + parts[2]
		_, err = ParseWithClaims(relabelled, MapClaims{}, func(*Token) (any, error) { return &p384Key.PublicKey, nil })
		var ve *ValidationError
		require.ErrorAs(t, err, &ve)
		assert.True(t, ve.Has(ValidationErrorSignatureInvalid))
	})
}

func TestParseWithJSONWebKeyAlgorithm(t *testing.T) {
	rsaKey := gen.MustRSAKey()
	claims := MapClaims{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}
	token, _, err := generateToken(claims, header, jwa.PS256(), rsaKey)
	require.NoError(t, err)

	t.Run("a key that names another algorithm does not verify", func(t *testing.T) {
		public := mustJWK(t, &rsaKey.PublicKey, "", "RS256")
		_, err := ParseWithClaims(token, MapClaims{}, func(*Token) (any, error) { return public, nil })
		var ve *ValidationError
		require.ErrorAs(t, err, &ve)
		assert.True(t, ve.Has(ValidationErrorSignatureInvalid))
	})

	t.Run("a key that names the token's algorithm verifies", func(t *testing.T) {
		public := mustJWK(t, &rsaKey.PublicKey, "", "PS256")
		parsed, err := ParseWithClaims(token, MapClaims{}, func(*Token) (any, error) { return public, nil })
		require.NoError(t, err)
		assert.True(t, parsed.Valid())
	})

	t.Run("a key that names no algorithm verifies any its type allows", func(t *testing.T) {
		public := mustJWK(t, &rsaKey.PublicKey, "", "")
		parsed, err := ParseWithClaims(token, MapClaims{}, func(*Token) (any, error) { return public, nil })
		require.NoError(t, err)
		assert.True(t, parsed.Valid())
	})
}

func TestKeySet(t *testing.T) {
	rsaKey := gen.MustRSAKey()
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	set := mustJWKSet(t,
		mustJWK(t, rsaKey, "rsa", "RS256"),
		mustJWK(t, ecKey, "ec", "ES384"),
		// Keys of different algorithms may share a key ID
		mustJWK(t, mldsaKey, "shared", "ML-DSA-65"),
		mustJWK(t, gen.MustRSAKey(), "shared", "PS256"),
		// A rotated key stays in the set after the current key of its algorithm
		mustJWK(t, gen.MustRSAKey(), "rsa-previous", "RS256"),
	)
	strategy := &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) { return set, nil }}
	claims := MapClaims{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}

	t.Run("signs with the key for the requested algorithm", func(t *testing.T) {
		for alg, kid := range map[string]string{"ES384": "ec", "ML-DSA-65": "shared", "PS256": "shared"} {
			token, _, err := strategy.Generate(t.Context(), claims, &Headers{Extra: map[string]any{"alg": alg}})
			require.NoError(t, err)

			decoded, err := strategy.Decode(t.Context(), token)
			require.NoError(t, err)
			assert.Equal(t, alg, decoded.Header["alg"])
			assert.Equal(t, kid, decoded.Header["kid"])
			assert.Equal(t, "alice", decoded.Claims["sub"])
		}
	})

	t.Run("signs with the first key when no algorithm is requested", func(t *testing.T) {
		token, _, err := strategy.Generate(t.Context(), claims, header)
		require.NoError(t, err)

		decoded, err := strategy.Decode(t.Context(), token)
		require.NoError(t, err)
		assert.Equal(t, "RS256", decoded.Header["alg"])
		assert.Equal(t, "rsa", decoded.Header["kid"])
	})

	t.Run("signs with the requested key ID", func(t *testing.T) {
		token, _, err := strategy.Generate(t.Context(), claims, &Headers{Extra: map[string]any{"alg": "RS256", "kid": "rsa-previous"}})
		require.NoError(t, err)

		decoded, err := strategy.Decode(t.Context(), token)
		require.NoError(t, err)
		assert.Equal(t, "rsa-previous", decoded.Header["kid"])
	})

	t.Run("rejects a key ID whose key has another algorithm", func(t *testing.T) {
		_, _, err := strategy.Generate(t.Context(), claims, &Headers{Extra: map[string]any{"alg": "ES384", "kid": "rsa"}})
		assert.Error(t, err)
	})

	t.Run("rejects a token that uses a key with another algorithm", func(t *testing.T) {
		// The RS256 key signs a valid PS256 signature, which must not verify under the key's ID
		token, _, err := generateToken(claims, &Headers{Extra: map[string]any{"kid": "rsa"}}, jwa.PS256(), rsaKey)
		require.NoError(t, err)

		_, err = strategy.Decode(t.Context(), token)
		var ve *ValidationError
		require.ErrorAs(t, err, &ve)
		assert.True(t, ve.Has(ValidationErrorUnverifiable))
	})

	t.Run("a key set from a Keyfunc verifies with the key the token names", func(t *testing.T) {
		token, _, err := strategy.Generate(t.Context(), claims, &Headers{Extra: map[string]any{"alg": "ML-DSA-65"}})
		require.NoError(t, err)

		public, err := jwk.PublicSetOf(set)
		require.NoError(t, err)
		parsed, err := ParseWithClaims(token, MapClaims{}, func(*Token) (any, error) { return public, nil })
		require.NoError(t, err)
		assert.True(t, parsed.Valid())
	})
}

// TestKeySetRotation follows an issuer that moves from a classical key to ML-DSA while verifiers still hold tokens of both
func TestKeySetRotation(t *testing.T) {
	classical := mustJWK(t, gen.MustRSAKey(), "classical", "RS256")
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	pq := mustJWK(t, mldsaKey, "pq", "ML-DSA-87")
	claims := MapClaims{"sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}

	signerOf := func(keys ...jwk.Key) *DefaultSigner {
		set := mustJWKSet(t, keys...)
		return &DefaultSigner{GetPrivateKey: func(_ context.Context) (any, error) { return set, nil }}
	}

	// Before the rotation the issuer signs with the classical key only
	before := signerOf(classical)
	classicalToken, _, err := before.Generate(t.Context(), claims, header)
	require.NoError(t, err)

	// During the rotation the ML-DSA key signs, and the classical key stays in the set to verify the tokens it signed
	during := signerOf(pq, classical)
	pqToken, _, err := during.Generate(t.Context(), claims, header)
	require.NoError(t, err)

	decoded, err := during.Decode(t.Context(), pqToken)
	require.NoError(t, err)
	assert.Equal(t, "ML-DSA-87", decoded.Header["alg"])
	assert.Equal(t, "pq", decoded.Header["kid"])

	decoded, err = during.Decode(t.Context(), classicalToken)
	require.NoError(t, err)
	assert.Equal(t, "RS256", decoded.Header["alg"])
	assert.Equal(t, "classical", decoded.Header["kid"])

	// The classical key still signs when a client asks for its algorithm
	requested, _, err := during.Generate(t.Context(), claims, &Headers{Extra: map[string]any{"alg": "RS256"}})
	require.NoError(t, err)
	_, err = during.Validate(t.Context(), requested)
	require.NoError(t, err)

	// After the rotation the classical key is retired and its tokens no longer verify
	after := signerOf(pq)
	_, err = after.Decode(t.Context(), pqToken)
	require.NoError(t, err)

	_, err = after.Decode(t.Context(), classicalToken)
	var ve *ValidationError
	require.ErrorAs(t, err, &ve)
	assert.True(t, ve.Has(ValidationErrorUnverifiable))

	// A verifier that knows only the classical key can't verify the ML-DSA tokens
	_, err = before.Decode(t.Context(), pqToken)
	require.ErrorAs(t, err, &ve)
	assert.True(t, ve.Has(ValidationErrorUnverifiable))
}

func TestGetTokenSignature(t *testing.T) {
	for _, tc := range []struct {
		name    string
		token   string
		want    string
		wantErr bool
	}{
		{
			name:  "valid compact token",
			token: "header.payload.signature",
			want:  "signature",
		},
		{
			name:  "empty signature segment",
			token: "header.payload.",
			want:  "",
		},
		{
			name:    "empty string",
			token:   "",
			wantErr: true,
		},
		{
			name:    "no dots",
			token:   "header",
			wantErr: true,
		},
		{
			name:    "one dot",
			token:   "header.payload",
			wantErr: true,
		},
		{
			name:    "three dots",
			token:   "a.b.c.d",
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sig, err := getTokenSignature(tc.token)
			if tc.wantErr {
				assert.Error(t, err)
				assert.Empty(t, sig)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.want, sig)
		})
	}
}
