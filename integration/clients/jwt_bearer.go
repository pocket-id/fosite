// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package clients

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

// #nosec:gosec G101 - False Positive
const jwtBearerGrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"

type JWTBearer struct {
	tokenURL string
	client   *http.Client

	// SigningKey signs the assertions with the algorithm it names
	SigningKey jwk.Key
}

type Token struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
}

type Header struct {
	Algorithm string `json:"alg"`
	Typ       string `json:"typ"`
	KeyID     string `json:"kid,omitempty"`
}

// Claims holds the registered claims of a JWT bearer assertion
type Claims struct {
	Issuer    string       `json:"iss,omitempty"`
	Subject   string       `json:"sub,omitempty"`
	Audience  []string     `json:"aud,omitempty"`
	Expiry    *NumericDate `json:"exp,omitempty"`
	NotBefore *NumericDate `json:"nbf,omitempty"`
	IssuedAt  *NumericDate `json:"iat,omitempty"`
	ID        string       `json:"jti,omitempty"`
}

// NumericDate is a time in seconds since the Unix epoch
type NumericDate int64

// NewNumericDate returns the NumericDate of a time
func NewNumericDate(t time.Time) *NumericDate {
	d := NumericDate(t.Unix())
	return &d
}

type JWTBearerPayload struct {
	*Claims

	PrivateClaims map[string]interface{}
}

func (c *JWTBearer) SetPrivateKey(keyID string, privateKey *rsa.PrivateKey) error {
	return c.SetSigningKey(keyID, jwa.RS256(), privateKey)
}

// SetSigningKey makes the assertions signed with a private key and algorithm, under a key ID
func (c *JWTBearer) SetSigningKey(keyID string, alg jwa.SignatureAlgorithm, privateKey any) error {
	key, err := jwk.Import[jwk.Key](privateKey)
	if err != nil {
		return err
	}

	err = key.Set(jwk.KeyIDKey, keyID)
	if err != nil {
		return err
	}

	err = key.Set(jwk.AlgorithmKey, alg)
	if err != nil {
		return err
	}

	c.SigningKey = key

	return nil
}

// sign makes a compact JWT of the payload's claims, its private claims replacing registered claims of the same name
func (c *JWTBearer) sign(payloadData *JWTBearerPayload) (string, error) {
	claims := map[string]interface{}{}
	if payloadData.Claims != nil {
		encoded, err := json.Marshal(payloadData.Claims)
		if err != nil {
			return "", err
		}

		err = json.Unmarshal(encoded, &claims)
		if err != nil {
			return "", err
		}
	}

	maps.Copy(claims, payloadData.PrivateClaims)

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	alg, _ := c.SigningKey.Algorithm()
	headers := jws.NewHeaders()
	err = headers.Set(jws.TypeKey, "JWT")
	if err != nil {
		return "", err
	}

	signed, err := jws.Sign(payload, jws.WithKey(alg, c.SigningKey, jws.WithProtectedHeaders(headers)))
	if err != nil {
		return "", err
	}

	return string(signed), nil
}

func (c *JWTBearer) GetToken(ctx context.Context, payloadData *JWTBearerPayload, scope []string) (*Token, error) {
	assertion, err := c.sign(payloadData)
	if err != nil {
		return nil, err
	}

	requestBodyReader, err := c.getRequestBodyReader(assertion, scope)
	if err != nil {
		return nil, err
	}

	request, err := http.NewRequestWithContext(ctx, "POST", c.tokenURL, requestBodyReader)
	if err != nil {
		return nil, err
	}

	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	response, err := c.client.Do(request)
	if err != nil {
		return nil, err
	}

	defer func(Body io.ReadCloser) { _ = Body.Close() }(response.Body)

	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}

	if c := response.StatusCode; c < 200 || c > 299 {
		return nil, &RequestError{
			Response: response,
			Body:     body,
		}
	}

	token := &Token{}

	if err := json.Unmarshal(body, token); err != nil {
		return nil, err
	}

	return token, err
}

func (c *JWTBearer) getRequestBodyReader(assertion string, scope []string) (io.Reader, error) {
	data := url.Values{}
	data.Set("grant_type", jwtBearerGrantType)
	data.Set("assertion", string(assertion))

	if len(scope) != 0 {
		data.Set("scope", strings.Join(scope, " "))
	}

	return strings.NewReader(data.Encode()), nil
}

func NewJWTBearer(tokenURL string) *JWTBearer {
	return &JWTBearer{
		client:   &http.Client{},
		tokenURL: tokenURL,
	}
}
