// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

// Package jwt is able to generate and validate json web tokens.
// Follows https://tools.ietf.org/html/draft-ietf-oauth-json-web-token-32

package jwt

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"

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

type GetPrivateKeyFunc func(ctx context.Context) (interface{}, error)

// DefaultSigner is responsible for generating and validating JWT challenges
// GetPrivateKey may return a *jose.JSONWebKeySet to sign each token with the algorithm its "alg" header asks for and to verify tokens from several keys
// Every key in a set needs an algorithm, and a key ID that no other key with the same algorithm uses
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
	if set, ok := key.(*jose.JSONWebKeySet); ok {
		var alg, kid string
		if header != nil {
			alg, _ = header.Get("alg").(string)
			kid, _ = header.Get("kid").(string)
		}
		i := slices.IndexFunc(set.Keys, func(k jose.JSONWebKey) bool {
			return (alg == "" || k.Algorithm == alg) && (kid == "" || k.KeyID == kid)
		})
		if i < 0 {
			return "", "", errors.Errorf("no signing key for algorithm %q and key ID %q", alg, kid)
		}
		key = &set.Keys[i]
	}

	switch t := key.(type) {
	case *jose.JSONWebKey:
		return generateToken(claims, header, jose.SignatureAlgorithm(t.Algorithm), t)
	case jose.JSONWebKey:
		return generateToken(claims, header, jose.SignatureAlgorithm(t.Algorithm), t)
	case *rsa.PrivateKey:
		return generateToken(claims, header, jose.RS256, t)
	case *ecdsa.PrivateKey:
		return generateToken(claims, header, jose.ES256, t)
	case jose.OpaqueSigner:
		switch tt := t.Public().Key.(type) {
		case *rsa.PrivateKey:
			alg := jose.RS256
			if len(t.Algs()) > 0 {
				alg = t.Algs()[0]
			}

			return generateToken(claims, header, alg, t)
		case *ecdsa.PrivateKey:
			alg := jose.ES256
			if len(t.Algs()) > 0 {
				alg = t.Algs()[0]
			}

			return generateToken(claims, header, alg, t)
		default:
			return "", "", errors.Errorf("unsupported private / public key pairs: %T, %T", t, tt)
		}
	default:
		return "", "", errors.Errorf("unsupported private key type: %T", t)
	}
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

// verificationKey returns the public key that verifies the tokens this signer generates
func (j *DefaultSigner) verificationKey(ctx context.Context) (interface{}, error) {
	key, err := j.GetPrivateKey(ctx)
	if err != nil {
		return nil, err
	}

	// A key set verifies with its public keys, and decodeToken picks the one the token names
	if set, ok := key.(*jose.JSONWebKeySet); ok {
		public := &jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, len(set.Keys))}
		for i, k := range set.Keys {
			public.Keys[i] = k.Public()
			if !public.Keys[i].Valid() {
				return nil, errors.Errorf("Unable to verify token. Invalid key %q in key set", k.KeyID)
			}
		}
		return public, nil
	}

	// Generate accepts a JSON Web Key by value too
	if t, ok := key.(jose.JSONWebKey); ok {
		key = &t
	}
	if t, ok := key.(*jose.JSONWebKey); ok {
		// The public JSON Web Key covers every key type Generate signs with, including Ed25519
		if public := t.Public(); public.Valid() {
			return &public, nil
		}
		key = t.Key
	}

	switch t := key.(type) {
	case *rsa.PrivateKey:
		return t.PublicKey, nil
	case *ecdsa.PrivateKey:
		return t.PublicKey, nil
	case jose.OpaqueSigner:
		return t.Public().Key, nil
	default:
		return nil, errors.New("Unable to verify token. Invalid PrivateKey type")
	}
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

func generateToken(claims MapClaims, header Mapper, signingMethod jose.SignatureAlgorithm, privateKey interface{}) (rawToken string, sig string, err error) {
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

func decodeToken(token string, verificationKey interface{}) (*Token, error) {
	// ParseWithClaims decodes the claims before it verifies the signature, so a token with a genuine signature and replaced claims of any size would be decoded
	// The key here does not depend on the claims, so the signature is verified first, which only decodes the header
	header, _, _ := strings.Cut(token, ".")
	if len(header) > maxVerifiedHeaderLength {
		return nil, &ValidationError{Errors: ValidationErrorMalformed, text: "token header is too long"}
	}
	signed, err := jose.ParseSignedCompact(token, SupportedSignatureAlgorithms)
	if err != nil {
		return nil, &ValidationError{Errors: ValidationErrorMalformed, text: err.Error()}
	}

	// A key set verifies with the key that has both the token's key ID and its algorithm, so a token can't choose another algorithm for a key
	if set, ok := verificationKey.(*jose.JSONWebKeySet); ok {
		protected := signed.Signatures[0].Header
		i := slices.IndexFunc(set.Keys, func(k jose.JSONWebKey) bool {
			return k.KeyID == protected.KeyID && k.Algorithm == protected.Algorithm
		})
		if i < 0 {
			return nil, &ValidationError{Errors: ValidationErrorUnverifiable, text: "no key for the token's key ID and algorithm"}
		}
		verificationKey = &set.Keys[i]
	}

	if _, err := signed.Verify(pointer(verificationKey)); err != nil {
		return nil, &ValidationError{Errors: ValidationErrorSignatureInvalid, text: err.Error()}
	}

	keyFunc := func(*Token) (interface{}, error) { return verificationKey, nil }
	return ParseWithClaims(token, MapClaims{}, keyFunc)
}

func validateToken(tokenStr string, verificationKey interface{}) (string, error) {
	_, err := decodeToken(tokenStr, verificationKey)
	if err != nil {
		return "", err
	}
	return getTokenSignature(tokenStr)
}

func getTokenSignature(token string) (string, error) {
	split := strings.Split(token, ".")
	if len(split) != 3 {
		return "", errors.New("header, body and signature must all be set")
	}
	return split[2], nil
}

func hashSHA256(in []byte) ([]byte, error) {
	hash := sha256.New()
	_, err := hash.Write(in)
	if err != nil {
		return []byte{}, errorsx.WithStack(err)
	}
	return hash.Sum([]byte{}), nil
}

func assign(a, b map[string]interface{}) map[string]interface{} {
	for k, w := range b {
		if _, ok := a[k]; ok {
			continue
		}
		a[k] = w
	}
	return a
}
