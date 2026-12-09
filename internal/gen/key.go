// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package gen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"

	"github.com/lestrrat-go/jwx/v4/jwk"
)

// MustRSAKey generates a 2048-bit RSA key, the smallest size jwx accepts in a JSON Web Key
func MustRSAKey() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}

	return key
}

func MustES256Key() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	return key
}

func MustES521Key() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		panic(err)
	}

	return key
}

// MustJWK imports a raw key as a JSON Web Key, with each of the key ID, algorithm and use that isn't empty
func MustJWK(raw any, kid, alg, use string) jwk.Key {
	key, err := jwk.Import[jwk.Key](raw)
	if err != nil {
		panic(err)
	}

	vals := map[string]string{
		jwk.KeyIDKey:     kid,
		jwk.AlgorithmKey: alg,
		jwk.KeyUsageKey:  use,
	}
	for name, value := range vals {
		if value == "" {
			continue
		}

		err = key.Set(name, value)
		if err != nil {
			panic(err)
		}
	}

	return key
}

// MustJWKSet builds a key set of JSON Web Keys
func MustJWKSet(keys ...jwk.Key) jwk.Set {
	set := jwk.NewSet()
	for _, key := range keys {
		err := set.AddKey(key)
		if err != nil {
			panic(err)
		}
	}

	return set
}
