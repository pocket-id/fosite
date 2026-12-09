// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

// Package jwt is able to generate and validate json web tokens.
// Follows https://tools.ietf.org/html/draft-ietf-oauth-json-web-token-32

package jwt

import (
	"context"
	"crypto"
	"crypto/sha256"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"

	"github.com/ory/x/errorsx"

	"github.com/pkg/errors"
)

type Signer interface {
	Generate(ctx context.Context, claims MapClaims, header Mapper) (string, string, error)
	Validate(ctx context.Context, token string) (string, error)
	Hash(ctx context.Context, in []byte) ([]byte, error)
	Decode(ctx context.Context, token string) (*Token, error)
	GetSignature(ctx context.Context, token string) (string, error)
	GetSigningMethodLength(ctx context.Context) int
}

var SHA256HashSize = crypto.SHA256.Size()

type GetPrivateKeyFunc func(ctx context.Context) (any, error)

// DefaultSigner is responsible for generating and validating JWT challenges
// GetPrivateKey returns the key that signs the tokens, which is one of:
//   - a jwk.Key, which signs with the algorithm it names, or the default algorithm of its key type when it names none
//   - a raw private key: *rsa.PrivateKey signs with RS256, *ecdsa.PrivateKey with the algorithm of its curve, ed25519.PrivateKey with EdDSA,
//     and *mldsa.PrivateKey with the algorithm of its parameter set
//   - a crypto.Signer, such as a key in a hardware module, which signs with the default algorithm of its public key
//   - a jwk.Set, to sign each token with the algorithm its "alg" header asks for and to verify tokens from several keys.
//     Every key in a set needs an algorithm, and a key ID that no other key with the same algorithm uses
//
// The signer verifies only tokens with the algorithm the key signs with, or, for a set, with the algorithm of the key the token's key ID names
type DefaultSigner struct {
	GetPrivateKey GetPrivateKeyFunc
}

// Generate generates a new authorize code or returns an error. set secret
func (j *DefaultSigner) Generate(ctx context.Context, claims MapClaims, header Mapper) (string, string, error) {
	key, err := j.GetPrivateKey(ctx)
	if err != nil {
		return "", "", err
	}

	// A key set signs with its first key for the requested algorithm and key ID, either of which the header may leave out
	// Matching the key ID too keeps a "kid" header from labelling the token with another key's ID
	set, ok := key.(jwk.Set)
	if ok {
		var alg, kid string
		if header != nil {
			alg, _ = header.Get("alg").(string)
			kid, _ = header.Get("kid").(string)
		}

		var found jwk.Key
		for _, k := range set.All() {
			if (alg == "" || keyAlgorithm(k) == alg) && (kid == "" || keyID(k) == kid) {
				found = k
				break
			}
		}

		if found == nil {
			return "", "", errors.Errorf("no signing key for algorithm %q and key ID %q", alg, kid)
		}

		// A key set verifies a token only with a key that names the token's algorithm
		if keyAlgorithm(found) == "" {
			return "", "", errors.Errorf("signing key %q in the key set has no algorithm", keyID(found))
		}
		key = found
	}

	alg, err := DefaultAlgorithmForKey(key)
	if err != nil {
		return "", "", err
	}
	return generateToken(claims, header, alg, key)
}

// Validate validates a token and returns its signature or an error if the token is not valid.
func (j *DefaultSigner) Validate(ctx context.Context, token string) (string, error) {
	verificationKey, err := j.verificationKey(ctx)
	if err != nil {
		return "", err
	}
	return validateToken(token, verificationKey)
}

// Decode will decode a JWT token
func (j *DefaultSigner) Decode(ctx context.Context, token string) (*Token, error) {
	verificationKey, err := j.verificationKey(ctx)
	if err != nil {
		return nil, err
	}
	return decodeToken(token, verificationKey)
}

// tokenVerifier holds the keys that verify the tokens a signer generates
type tokenVerifier struct {
	// set holds the public keys of a key set, each of which verifies only the algorithm it names
	set jwk.Set
	// key and alg verify the tokens of a single key
	key any
	alg jwa.SignatureAlgorithm
}

// verificationKey returns the public keys that verify the tokens this signer generates
func (j *DefaultSigner) verificationKey(ctx context.Context) (*tokenVerifier, error) {
	key, err := j.GetPrivateKey(ctx)
	if err != nil {
		return nil, err
	}

	// A key set verifies with its public keys, and decodeToken picks the one the token names
	set, ok := key.(jwk.Set)
	if ok {
		public := jwk.NewSet()
		for _, k := range set.All() {
			p, err := k.PublicKey()
			if err != nil {
				return nil, errors.Wrapf(err, "Unable to verify token. Invalid key %q in key set", keyID(k))
			}

			err = public.AddKey(p)
			if err != nil {
				return nil, errors.Wrapf(err, "Unable to verify token. Invalid key %q in key set", keyID(k))
			}
		}

		return &tokenVerifier{set: public}, nil
	}

	// A single key verifies only the algorithm it signs with
	alg, err := DefaultAlgorithmForKey(key)
	if err != nil {
		return nil, errors.Wrap(err, "Unable to verify token. Invalid PrivateKey type")
	}

	public, err := publicKeyOf(key)
	if err != nil {
		return nil, errors.Wrap(err, "Unable to verify token. Invalid PrivateKey type")
	}

	return &tokenVerifier{key: public, alg: alg}, nil
}

// GetSignature will return the signature of a token
func (j *DefaultSigner) GetSignature(ctx context.Context, token string) (string, error) {
	return getTokenSignature(token)
}

// Hash will return a given hash based on the byte input or an error upon fail
func (j *DefaultSigner) Hash(ctx context.Context, in []byte) ([]byte, error) {
	return hashSHA256(in)
}

// GetSigningMethodLength will return the length of the signing method
func (j *DefaultSigner) GetSigningMethodLength(ctx context.Context) int {
	return SHA256HashSize
}

func generateToken(claims MapClaims, header Mapper, signingMethod jwa.SignatureAlgorithm, privateKey any) (rawToken string, sig string, err error) {
	if header == nil || claims == nil {
		err = errors.New("either claims or header is nil")
		return
	}

	token := NewWithClaims(signingMethod, claims)
	token.Header = assign(token.Header, header.ToMap())

	rawToken, err = token.SignedString(privateKey)
	if err != nil {
		return
	}

	sig, err = getTokenSignature(rawToken)
	return
}

// maxVerifiedHeaderLength bounds the encoded header of a token the signer verifies, with room for a certificate chain in x5c
const maxVerifiedHeaderLength = 64 << 10

func decodeToken(token string, verifier *tokenVerifier) (*Token, error) {
	// ParseWithClaims decodes the claims before it verifies the signature, so a token with a genuine signature and replaced claims of any size would be decoded
	// The key here does not depend on the claims, so the signature is verified first, which only decodes the header
	header, _, _ := strings.Cut(token, ".")
	if len(header) > maxVerifiedHeaderLength {
		return nil, &ValidationError{Errors: ValidationErrorMalformed, text: "token header is too long"}
	}

	msg, tokenAlg, err := parseCompact(token)
	if err != nil {
		return nil, &ValidationError{Errors: ValidationErrorMalformed, text: err.Error()}
	}

	key, alg := verifier.key, verifier.alg
	if verifier.set != nil {
		// A key set verifies with the key that has both the token's key ID and its algorithm, so a token can't choose another algorithm for a key
		kid, _ := msg.Signatures()[0].ProtectedHeaders().KeyID()
		k, ok := keyFromSet(verifier.set, kid, tokenAlg)
		if !ok {
			return nil, &ValidationError{Errors: ValidationErrorUnverifiable, text: "no key for the token's key ID and algorithm"}
		}
		key, alg = k, tokenAlg
	}

	// The algorithm is pinned to the one the key signs with, and jws.Verify rejects a token whose "alg" header names another
	_, err = jws.Verify([]byte(token),
		jws.WithKey(alg, key),
		jws.WithStrictECDSA(true),
	)
	if err != nil {
		return nil, &ValidationError{Errors: ValidationErrorSignatureInvalid, text: err.Error()}
	}

	keyFunc := func(*Token) (any, error) {
		return key, nil
	}

	return ParseWithClaims(token, MapClaims{}, keyFunc)
}

func validateToken(tokenStr string, verifier *tokenVerifier) (string, error) {
	_, err := decodeToken(tokenStr, verifier)
	if err != nil {
		return "", err
	}

	return getTokenSignature(tokenStr)
}

func getTokenSignature(token string) (string, error) {
	if strings.Count(token, ".") != 2 {
		return "", errors.New("header, body and signature must all be set")
	}

	idx := strings.LastIndexByte(token, '.')
	return token[idx+1:], nil
}

func hashSHA256(in []byte) ([]byte, error) {
	hash := sha256.New()
	_, err := hash.Write(in)
	if err != nil {
		return []byte{}, errorsx.WithStack(err)
	}
	return hash.Sum([]byte{}), nil
}

func assign(a, b map[string]any) map[string]any {
	for k, w := range b {
		if _, ok := a[k]; ok {
			continue
		}
		a[k] = w
	}
	return a
}
