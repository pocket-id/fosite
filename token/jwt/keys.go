// Copyright © 2026 Pocket ID
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"slices"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/pkg/errors"
)

// KeySupportsAlgorithm reports whether a key may sign or verify with a signature algorithm
// The key may be a JSON Web Key or a raw key, private or public. A JSON Web Key that names an algorithm supports only that algorithm
// Each key type supports the algorithms RFC 7518, RFC 8037, RFC 9864 and FIPS 204 assign to it: RSA keys the RS and PS algorithms,
// ECDSA keys the one ES algorithm of their curve, Ed25519 keys EdDSA and Ed25519, ML-DSA keys the algorithm of their parameter set,
// and symmetric keys the HS algorithms
func KeySupportsAlgorithm(key any, alg jwa.SignatureAlgorithm) bool {
	k, ok := key.(jwk.Key)
	if ok {
		keyAlg, ok := k.Algorithm()
		if ok && keyAlg.String() != alg.String() {
			return false
		}

		raw, err := jwk.Export[any](k)
		if err != nil {
			return false
		}

		key = raw
	}

	return slices.Contains(algorithmsForRawKey(key), alg)
}

// DefaultAlgorithmForKey returns the signature algorithm a key signs with when nothing else names one
// A JSON Web Key that names an algorithm signs with it. Otherwise RSA keys sign with RS256, ECDSA keys with the algorithm of their curve,
// Ed25519 keys with EdDSA, ML-DSA keys with the algorithm of their parameter set, and symmetric keys with HS256
func DefaultAlgorithmForKey(key any) (jwa.SignatureAlgorithm, error) {
	k, ok := key.(jwk.Key)
	if ok {
		keyAlg, ok := k.Algorithm()
		if ok {
			alg, ok := jwa.LookupSignatureAlgorithm(keyAlg.String())
			if !ok {
				return jwa.EmptySignatureAlgorithm(), errors.Errorf("key algorithm %q is not a signature algorithm", keyAlg)
			}

			return alg, nil
		}

		raw, err := jwk.Export[any](k)
		if err != nil {
			return jwa.EmptySignatureAlgorithm(), errors.WithStack(err)
		}

		key = raw
	}

	algs := algorithmsForRawKey(key)
	if len(algs) == 0 {
		return jwa.EmptySignatureAlgorithm(), errors.Errorf("unsupported key type: %T", key)
	}

	return algs[0], nil
}

// algorithmsForRawKey lists the signature algorithms a raw key supports, its default first
func algorithmsForRawKey(key any) []jwa.SignatureAlgorithm {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return rsaAlgorithms(&k.PublicKey)
	case *rsa.PublicKey:
		return rsaAlgorithms(k)
	case rsa.PublicKey:
		return rsaAlgorithms(&k)
	case *ecdsa.PrivateKey:
		return ecdsaAlgorithms(k.Curve)
	case *ecdsa.PublicKey:
		return ecdsaAlgorithms(k.Curve)
	case ecdsa.PublicKey:
		return ecdsaAlgorithms(k.Curve)
	case ed25519.PrivateKey, ed25519.PublicKey, *ed25519.PublicKey:
		return []jwa.SignatureAlgorithm{jwa.EdDSA(), jwa.EdDSAEd25519()}
	case *mldsa.PrivateKey:
		return mldsaAlgorithms(k.PublicKey().Parameters())
	case *mldsa.PublicKey:
		return mldsaAlgorithms(k.Parameters())
	case []byte:
		return []jwa.SignatureAlgorithm{jwa.HS256(), jwa.HS384(), jwa.HS512()}
	case crypto.Signer:
		// An opaque signer, such as a key in a hardware module, signs with the algorithms of its public key
		// A signer whose public key is a signer again is not followed, as it would never end
		public := k.Public()
		if _, ok := public.(crypto.Signer); ok {
			return nil
		}
		return algorithmsForRawKey(public)
	default:
		return nil
	}
}

// maxRSAKeyBits is the largest modulus a key may have, which is also what crypto/tls accepts
const maxRSAKeyBits = 8192

// rsaAlgorithms returns the algorithms of an RSA key
// An oversized key has none, because a client chooses its own key and verifying one signature with a key of a million bits takes minutes
func rsaAlgorithms(key *rsa.PublicKey) []jwa.SignatureAlgorithm {
	if key.N.BitLen() > maxRSAKeyBits {
		return nil
	}
	return []jwa.SignatureAlgorithm{jwa.RS256(), jwa.RS384(), jwa.RS512(), jwa.PS256(), jwa.PS384(), jwa.PS512()}
}

// ecdsaAlgorithms returns the algorithm RFC 7518 section 3.4 binds to a curve
func ecdsaAlgorithms(curve elliptic.Curve) []jwa.SignatureAlgorithm {
	switch curve {
	case elliptic.P256():
		return []jwa.SignatureAlgorithm{jwa.ES256()}
	case elliptic.P384():
		return []jwa.SignatureAlgorithm{jwa.ES384()}
	case elliptic.P521():
		return []jwa.SignatureAlgorithm{jwa.ES512()}
	default:
		return nil
	}
}

// mldsaAlgorithms returns the algorithm of an ML-DSA parameter set
func mldsaAlgorithms(params mldsa.Parameters) []jwa.SignatureAlgorithm {
	switch params {
	case mldsa.MLDSA44():
		return []jwa.SignatureAlgorithm{jwa.MLDSA44()}
	case mldsa.MLDSA65():
		return []jwa.SignatureAlgorithm{jwa.MLDSA65()}
	case mldsa.MLDSA87():
		return []jwa.SignatureAlgorithm{jwa.MLDSA87()}
	default:
		return nil
	}
}

// publicKeyOf returns the key that verifies the signatures of a private key
func publicKeyOf(key any) (any, error) {
	switch k := key.(type) {
	case jwk.Key:
		public, err := k.PublicKey()
		if err != nil {
			return nil, errors.WithStack(err)
		}
		return public, nil
	case []byte:
		// A symmetric key verifies its own signatures
		return k, nil
	case crypto.Signer:
		return k.Public(), nil
	default:
		return nil, errors.Errorf("unsupported private key type: %T", key)
	}
}

// keyAlgorithm returns the algorithm a JSON Web Key names, or an empty string
func keyAlgorithm(k jwk.Key) string {
	alg, ok := k.Algorithm()
	if ok {
		return alg.String()
	}
	return ""
}

// keyID returns the ID of a JSON Web Key, or an empty string
func keyID(k jwk.Key) string {
	kid, _ := k.KeyID()
	return kid
}

// keyFromSet returns the key of a set that has both a key ID and an algorithm, so a token can't choose another algorithm for a key
func keyFromSet(set jwk.Set, kid string, alg jwa.SignatureAlgorithm) (jwk.Key, bool) {
	for _, k := range set.All() {
		if keyID(k) == kid && keyAlgorithm(k) == alg.String() {
			return k, true
		}
	}
	return nil, false
}
