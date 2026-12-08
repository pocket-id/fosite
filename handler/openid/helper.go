// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package openid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base64"
	"time"

	"github.com/pocket-id/fosite"
)

type IDTokenHandleHelper struct {
	IDTokenStrategy OpenIDConnectTokenStrategyProvider
}

func (i *IDTokenHandleHelper) GetAccessTokenHash(ctx context.Context, requester fosite.AccessRequester, responder fosite.AccessResponder) string {
	token := responder.GetAccessToken()
	// The session should always be a openid.Session but best to safely cast
	if session, ok := requester.GetSession().(Session); ok {
		val, err := i.ComputeHash(ctx, session, token)
		if err != nil {
			// this should never happen
			panic(err)
		}

		return val
	}

	buffer := bytes.NewBufferString(token)
	hash := sha256.New()
	// sha256.digest.Write() always returns nil for err, the panic should never happen
	_, err := hash.Write(buffer.Bytes())
	if err != nil {
		panic(err)
	}
	hashBuf := bytes.NewBuffer(hash.Sum([]byte{}))

	return base64.RawURLEncoding.EncodeToString(hashBuf.Bytes()[:hashBuf.Len()/2])
}

func (i *IDTokenHandleHelper) generateIDToken(ctx context.Context, lifespan time.Duration, fosr fosite.Requester) (token string, err error) {
	token, err = i.IDTokenStrategy.OpenIDConnectTokenStrategy().GenerateIDToken(ctx, lifespan, fosr)
	if err != nil {
		return "", err
	}

	return token, nil
}

func (i *IDTokenHandleHelper) IssueImplicitIDToken(ctx context.Context, lifespan time.Duration, ar fosite.Requester, resp fosite.AuthorizeResponder) error {
	token, err := i.generateIDToken(ctx, lifespan, ar)
	if err != nil {
		return err
	}
	resp.AddParameter("id_token", token)
	return nil
}

func (i *IDTokenHandleHelper) IssueExplicitIDToken(ctx context.Context, lifespan time.Duration, ar fosite.Requester, resp fosite.AccessResponder) error {
	token, err := i.generateIDToken(ctx, lifespan, ar)
	if err != nil {
		return err
	}

	resp.SetExtra("id_token", token)
	return nil
}

// ComputeHash computes the at_hash or c_hash of a token with the digest the OpenID Connect Token Hash Algorithms guide assigns to the ID token's alg
// See https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html
func (i *IDTokenHandleHelper) ComputeHash(ctx context.Context, sess Session, token string) (string, error) {
	var digest []byte
	alg, _ := sess.IDTokenHeaders().Get("alg").(string)
	switch alg {
	case "RS384", "PS384", "ES384", "HS384":
		sum := sha512.Sum384([]byte(token))
		digest = sum[:]
	case "RS512", "PS512", "ES512", "HS512", "EdDSA":
		// The signer only signs EdDSA with Ed25519 keys, which the guide hashes with SHA-512
		sum := sha512.Sum512([]byte(token))
		digest = sum[:]
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		digest = sha3.SumSHAKE256([]byte(token), 64)
	default:
		sum := sha256.Sum256([]byte(token))
		digest = sum[:]
	}

	// The claim is the left-most half of the digest
	return base64.RawURLEncoding.EncodeToString(digest[:len(digest)/2]), nil
}
