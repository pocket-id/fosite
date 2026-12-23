// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package jwt

import (
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/pkg/errors"

	"github.com/ory/x/errorsx"
)

// Token represets a JWT Token
// It provides method signatures compatible with jwt-go, implemented with jwx
type Token struct {
	Header map[string]any // The first segment of the token
	Claims MapClaims      // The second segment of the token
	Method jwa.SignatureAlgorithm
	valid  bool
}

// SigningMethodNone is the "none" algorithm of unsigned tokens
var SigningMethodNone = jwa.NoSignature()

const (
	// This key should be use to correctly sign and verify alg:none JWT tokens
	UnsafeAllowNoneSignatureType unsafeNoneMagicConstant = "none signing method allowed"

	JWTHeaderType      = "typ"
	JWTHeaderTypeValue = "JWT"
)

type unsafeNoneMagicConstant string

// IsSupportedSignatureAlgorithm reports whether alg is accepted when parsing a JWT
// Listing SigningMethodNone here is NOT the classic alg-none vulnerability: this check only controls
// which tokens can be decoded, not which are trusted. Signature verification happens
// afterwards in ParseWithClaims, which accepts "none" only for the UnsafeAllowNoneSignatureType key
func IsSupportedSignatureAlgorithm(alg jwa.SignatureAlgorithm) bool {
	switch alg {
	case jwa.RS256(), jwa.RS384(), jwa.RS512(),
		jwa.ES256(), jwa.ES384(), jwa.ES512(),
		jwa.PS256(), jwa.PS384(), jwa.PS512(),
		jwa.HS256(), jwa.HS384(), jwa.HS512(),
		jwa.EdDSA(), jwa.EdDSAEd25519(),
		jwa.MLDSA44(), jwa.MLDSA65(), jwa.MLDSA87(),
		SigningMethodNone:
		return true
	default:
		return false
	}
}

// Valid informs if the token was verified against a given verification key
// and claims are valid
func (t *Token) Valid() bool {
	return t.valid
}

// Claims is a port from https://github.com/dgrijalva/jwt-go/blob/master/claims.go
// including its validation methods
//
// > For a type to be a Claims object, it must just have a Valid method that determines
// if the token is invalid for any supported reason
type Claims interface {
	Valid() error
}

// NewWithClaims creates an unverified Token with the given claims and signing method
func NewWithClaims(method jwa.SignatureAlgorithm, claims MapClaims) *Token {
	return &Token{
		Claims: claims,
		Method: method,
		Header: map[string]any{},
	}
}

// protectedHeaders returns the token's headers for signing, with "typ" defaulting to JWT
// The signing algorithm, and the key ID of a JSON Web Key, are set by the signer
func (t *Token) protectedHeaders() (jws.Headers, error) {
	h := make(map[string]any, len(t.Header)+1)
	h[JWTHeaderType] = JWTHeaderTypeValue
	for k, v := range t.Header {
		if k == "alg" {
			continue
		}
		h[k] = v
	}

	// Decoding the headers from JSON gives registered headers, such as "jwk" or "x5c", the types jwx expects
	encoded, err := json.Marshal(h)
	if err != nil {
		return nil, errorsx.WithStack(err)
	}

	headers := jws.NewHeaders()
	err = json.Unmarshal(encoded, headers)
	if err != nil {
		return nil, errorsx.WithStack(err)
	}

	return headers, nil
}

// SignedString provides a compatible `jwt-go` Token.SignedString method
//
// > Get the complete, signed token
func (t *Token) SignedString(k any) (rawToken string, err error) {
	if isUnsafeNoneKey(k) {
		return unsignedToken(t)
	}

	if t.Method == SigningMethodNone {
		return "", errors.New("the none signing method needs the UnsafeAllowNoneSignatureType key")
	}

	if !KeySupportsAlgorithm(k, t.Method) {
		return "", errors.Errorf("signing algorithm %q is not allowed for key type %T", t.Method, k)
	}

	headers, err := t.protectedHeaders()
	if err != nil {
		return "", err
	}

	// An explicit conversion from type alias MapClaims to map[string]any
	// keeps the claims from being encoded through MapClaims' own methods
	payload, err := json.Marshal(map[string]any(t.Claims))
	if err != nil {
		return "", &ValidationError{Errors: ValidationErrorClaimsInvalid, Inner: err}
	}

	signed, err := jws.Sign(payload, jws.WithKey(t.Method, k, jws.WithProtectedHeaders(headers)), jws.WithStrictECDSA(true))
	if err != nil {
		return "", errorsx.WithStack(err)
	}

	return string(signed), nil
}

func unsignedToken(t *Token) (string, error) {
	t.Header["alg"] = "none"
	_, ok := t.Header[JWTHeaderType]
	if !ok {
		t.Header[JWTHeaderType] = JWTHeaderTypeValue
	}

	hbytes, err := json.Marshal(&t.Header)
	if err != nil {
		return "", errorsx.WithStack(err)
	}

	bbytes, err := json.Marshal(&t.Claims)
	if err != nil {
		return "", errorsx.WithStack(err)
	}

	h := base64.RawURLEncoding.EncodeToString(hbytes)
	b := base64.RawURLEncoding.EncodeToString(bbytes)
	return h + "." + b + ".", nil
}

// isUnsafeNoneKey reports whether a key allows the none signing method
func isUnsafeNoneKey(k any) bool {
	switch k.(type) {
	case unsafeNoneMagicConstant, *unsafeNoneMagicConstant:
		return true
	default:
		return false
	}
}

// parseCompact parses a compact JWS with one of the supported algorithms, without verifying it
func parseCompact(rawToken string) (*jws.Message, jwa.SignatureAlgorithm, error) {
	msg, err := jws.Parse([]byte(rawToken), jws.WithCompact())
	if err != nil {
		return nil, jwa.EmptySignatureAlgorithm(), err
	}

	signatures := msg.Signatures()
	if len(signatures) != 1 {
		return nil, jwa.EmptySignatureAlgorithm(), errors.Errorf("only one signature supported, got %d", len(signatures))
	}

	alg, ok := signatures[0].ProtectedHeaders().Algorithm()
	if !ok {
		return nil, jwa.EmptySignatureAlgorithm(), errors.New(`the token has no "alg" header`)
	}

	if !IsSupportedSignatureAlgorithm(alg) {
		return nil, jwa.EmptySignatureAlgorithm(), errors.Errorf("unexpected signature algorithm %q", alg)
	}

	return msg, alg, nil
}

// headerMap returns the protected headers of a parsed token as a map
func headerMap(msg *jws.Message) (map[string]any, error) {
	encoded, err := json.Marshal(msg.Signatures()[0].ProtectedHeaders())
	if err != nil {
		return nil, err
	}

	header := map[string]any{}
	err = MapClaims(header).UnmarshalJSON(encoded)
	if err != nil {
		return nil, err
	}

	return header, nil
}

// Parse methods use this callback function to supply
// the key for verification.  The function receives the parsed,
// but unverified Token.  This allows you to use properties in the
// Header of the token (such as `kid`) to identify which key to use.
// The key may be a raw public or symmetric key, a jwk.Key, or a jwk.Set from which the key with the token's key ID and algorithm verifies it
type Keyfunc func(*Token) (any, error)

func Parse(tokenString string, keyFunc Keyfunc) (*Token, error) {
	return ParseWithClaims(tokenString, MapClaims{}, keyFunc)
}

// MaxTokenLength bounds a token from a client, with room for a certificate chain in its header and as much again for its claims
// The header and the claims are decoded before the signature is verified, which takes up to 90 times their size in memory
const MaxTokenLength = 128 << 10

// Parse, validate, and return a token.
// keyFunc will receive the parsed token and should return the key for validating.
// If everything is kosher, err will be nil
func ParseWithClaims(rawToken string, claims MapClaims, keyFunc Keyfunc) (*Token, error) {
	if len(rawToken) > MaxTokenLength {
		return &Token{}, &ValidationError{Errors: ValidationErrorMalformed, text: "token is too long"}
	}

	// Parse the token.
	msg, alg, err := parseCompact(rawToken)
	if err != nil {
		return &Token{}, &ValidationError{Errors: ValidationErrorMalformed, text: err.Error()}
	}

	header, err := headerMap(msg)
	if err != nil {
		return &Token{}, &ValidationError{Errors: ValidationErrorMalformed, text: err.Error()}
	}

	// fill unverified claims
	// The KeyFunc(*Token) function requires the claims to be set into the
	// Token, that is an unverified token, therefore the claims are decoded first
	// then with the returned key, the signature gets verified.
	if claims == nil {
		claims = MapClaims{}
	}

	err = json.Unmarshal(msg.Payload(), &claims)
	if err != nil {
		return nil, &ValidationError{Errors: ValidationErrorClaimsInvalid, text: err.Error()}
	}

	// creates an unsafe token
	token := &Token{
		Header: header,
		Claims: claims,
		Method: alg,
	}

	if keyFunc == nil {
		// keyFunc was not provided.  short circuiting validation
		return token, &ValidationError{Errors: ValidationErrorUnverifiable, text: "no Keyfunc was provided."}
	}

	// Call keyFunc callback to get verification key
	verificationKey, err := keyFunc(token)
	if err != nil {
		// keyFunc returned an error
		if ve, ok := err.(*ValidationError); ok {
			return token, ve
		}
		return token, &ValidationError{Errors: ValidationErrorUnverifiable, Inner: err}
	}

	if verificationKey == nil {
		return token, &ValidationError{Errors: ValidationErrorSignatureInvalid, text: "keyfunc returned a nil verification key"}
	}

	// verify signature with returned key
	isSignedToken := !(token.Method == SigningMethodNone && isUnsafeNoneKey(verificationKey))
	if isSignedToken {
		err = verifySignature(rawToken, token, verificationKey)
		if err != nil {
			return token, err
		}
	}

	// Validate claims
	// This validation is performed to be backwards compatible
	// with jwt-go library behavior
	if err := claims.Valid(); err != nil {
		if e, ok := err.(*ValidationError); !ok {
			err = &ValidationError{Inner: e, Errors: ValidationErrorClaimsInvalid}
		}
		return token, err
	}

	// set token as verified and validated
	token.valid = true
	return token, nil
}

// verifySignature checks the token's signature with a key its algorithm may use
func verifySignature(rawToken string, token *Token, key any) error {
	if token.Method == SigningMethodNone || isUnsafeNoneKey(key) {
		return &ValidationError{Errors: ValidationErrorSignatureInvalid, text: "the none signing method needs the UnsafeAllowNoneSignatureType key"}
	}

	set, ok := key.(jwk.Set)
	if ok {
		kid, _ := token.Header["kid"].(string)
		k, ok := keyFromSet(set, kid, token.Method)
		if !ok {
			return &ValidationError{Errors: ValidationErrorUnverifiable, text: "no key for the token's key ID and algorithm"}
		}
		key = k
	}

	if !KeySupportsAlgorithm(key, token.Method) {
		return &ValidationError{Errors: ValidationErrorSignatureInvalid, text: fmt.Sprintf("signature algorithm %q is not allowed for the verification key", token.Method)}
	}

	_, err := jws.Verify([]byte(rawToken),
		jws.WithKey(token.Method, key),
		jws.WithStrictECDSA(true),
	)
	if err != nil {
		return &ValidationError{Errors: ValidationErrorSignatureInvalid, text: err.Error()}
	}

	return nil
}
