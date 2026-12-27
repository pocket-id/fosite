// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/ory/x/errorsx"
	"github.com/pocket-id/fosite/v2/internal/otelx"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/pkg/errors"

	"github.com/pocket-id/fosite/v2/token/jwt"
)

// ClientAuthenticationStrategy provides a method signature for authenticating a client request
type ClientAuthenticationStrategy func(context.Context, *http.Request, url.Values) (Client, error)

// #nosec:gosec G101 - False Positive
const clientAssertionJWTBearerType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// maxClientAssertionJTILength bounds the ID of a client assertion, which is stored to detect a replay
const maxClientAssertionJTILength = 256

// isPublicKeySignatureAlgorithm reports whether a signature algorithm verifies with a public key, as every supported one but "none" and the HMAC algorithms does
func isPublicKeySignatureAlgorithm(alg jwa.SignatureAlgorithm) bool {
	return alg != jwt.SigningMethodNone && !alg.IsSymmetric() && jwt.IsSupportedSignatureAlgorithm(alg)
}

// keyTypeName names the type of key a signature algorithm verifies with
func keyTypeName(alg jwa.SignatureAlgorithm) string {
	switch alg {
	case jwa.RS256(), jwa.RS384(), jwa.RS512(), jwa.PS256(), jwa.PS384(), jwa.PS512():
		return "RSA"
	case jwa.ES256(), jwa.ES384(), jwa.ES512():
		return "ECDSA"
	case jwa.EdDSA(), jwa.EdDSAEd25519():
		return "EdDSA"
	case jwa.MLDSA44(), jwa.MLDSA65(), jwa.MLDSA87():
		return "ML-DSA"
	default:
		return alg.String()
	}
}

// isPublicJWK reports whether a JSON Web Key is the public key of an asymmetric key pair
func isPublicJWK(k jwk.Key) bool {
	private, err := jwk.IsPrivateKey(k)
	return err == nil && !private
}

func (f *Fosite) findClientPublicJWK(ctx context.Context, oidcClient OpenIDConnectClient, t *jwt.Token) (key interface{}, err error) {
	ctx, span := trace.SpanFromContext(ctx).TracerProvider().Tracer("github.com/pocket-id/fosite").Start(ctx, "Fosite.findClientPublicJWK",
		trace.WithAttributes(
			attribute.String("jwks_uri", oidcClient.GetJSONWebKeysURI()),
			attribute.String("signing_algorithm", t.Method.String()),
		))
	defer otelx.End(span, &err)

	if set := oidcClient.GetJSONWebKeys(); set != nil {
		return findPublicKey(t, set)
	}

	if location := oidcClient.GetJSONWebKeysURI(); len(location) > 0 {
		fetcher := f.Config.GetJWKSFetcherStrategy(ctx)
		if resolver, ok := oidcClient.(CIMDJWKSResolver); ok {
			fetcher = cimdJWKSFetcherStrategy{resolver: resolver}
		}

		keys, err := fetcher.Resolve(ctx, location, false)
		if err != nil {
			return nil, err
		}

		if key, err := findPublicKey(t, keys); err == nil {
			return key, nil
		}

		keys, err = fetcher.Resolve(ctx, location, true)
		if err != nil {
			return nil, err
		}

		return findPublicKey(t, keys)
	}

	return nil, errorsx.WithStack(ErrInvalidClient.WithHint("The OAuth 2.0 Client has no JSON Web Keys set registered, but they are needed to complete the request."))
}

type cimdJWKSFetcherStrategy struct {
	resolver CIMDJWKSResolver
}

func (s cimdJWKSFetcherStrategy) Resolve(ctx context.Context, _ string, ignoreCache bool) (jwk.Set, error) {
	return s.resolver.ResolveCIMDJSONWebKeys(ctx, ignoreCache)
}

// AuthenticateClient authenticates client requests using the configured strategy
// `Fosite.ClientAuthenticationStrategy`, if nil it uses `Fosite.DefaultClientAuthenticationStrategy`
func (f *Fosite) AuthenticateClient(ctx context.Context, r *http.Request, form url.Values) (Client, error) {
	// RFC 6749 allows one authentication method per request, and a client that sends two would not notice that one of them is wrong
	_, _, basic := r.BasicAuth()
	secret, assertion := form.Get("client_secret") != "", form.Get("client_assertion") != ""
	if basic && secret || basic && assertion || secret && assertion {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The request must not use more than one client authentication method."))
	}

	if s := f.Config.GetClientAuthenticationStrategy(ctx); s != nil {
		return s(ctx, r, form)
	}
	return f.DefaultClientAuthenticationStrategy(ctx, r, form)
}

// DefaultClientAuthenticationStrategy provides the fosite's default client authentication strategy,
// HTTP Basic Authentication and JWT Bearer
func (f *Fosite) DefaultClientAuthenticationStrategy(ctx context.Context, r *http.Request, form url.Values) (_ Client, err error) {
	ctx, span := trace.SpanFromContext(ctx).TracerProvider().Tracer("github.com/pocket-id/fosite").Start(ctx, "Fosite.DefaultClientAuthenticationStrategy")
	defer otelx.End(span, &err)

	if assertionType := form.Get("client_assertion_type"); assertionType == clientAssertionJWTBearerType {
		span.SetAttributes(attribute.String("client.assertion_type", clientAssertionJWTBearerType))

		assertion := form.Get("client_assertion")
		if len(assertion) == 0 {
			return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("The client_assertion request parameter must be set when using client_assertion_type of '%s'.", clientAssertionJWTBearerType))
		}

		var clientID string
		var client Client

		token, err := jwt.ParseWithClaims(assertion, jwt.MapClaims{}, func(t *jwt.Token) (interface{}, error) {
			var err error
			clientID, _, err = clientCredentialsFromRequestBody(form, false)
			if err != nil {
				return nil, err
			}

			if clientID == "" {
				claims := t.Claims
				if sub, ok := claims["sub"].(string); !ok {
					return nil, errorsx.WithStack(ErrInvalidClient.WithHint("The claim 'sub' from the client_assertion JSON Web Token is undefined."))
				} else {
					clientID = sub
				}
			}
			span.SetAttributes(attribute.String("client.id", clientID))

			client, err = f.resolveClient(ctx, clientID)
			if err != nil {
				return nil, errorsx.WithStack(clientLookupError(err))
			}

			oidcClient, ok := client.(OpenIDConnectClient)
			if !ok {
				return nil, errorsx.WithStack(ErrInvalidRequest.WithHint("The server configuration does not support OpenID Connect specific authentication methods."))
			}

			span.SetAttributes(
				attribute.String("client.authentication_method", oidcClient.GetTokenEndpointAuthMethod()),
				attribute.String("client.authentication_signing_algorithm", oidcClient.GetTokenEndpointAuthSigningAlgorithm()),
			)

			switch oidcClient.GetTokenEndpointAuthMethod() {
			case "private_key_jwt":
				break
			case "none":
				return nil, errorsx.WithStack(ErrInvalidClient.WithHint("This requested OAuth 2.0 client does not support client authentication, however 'client_assertion' was provided in the request."))
			case "client_secret_post":
				fallthrough
			case "client_secret_basic":
				return nil, errorsx.WithStack(ErrInvalidClient.WithHintf("This requested OAuth 2.0 client only supports client authentication method '%s', however 'client_assertion' was provided in the request.", oidcClient.GetTokenEndpointAuthMethod()))
			case "client_secret_jwt":
				fallthrough
			default:
				return nil, errorsx.WithStack(ErrInvalidClient.WithHintf("This requested OAuth 2.0 client only supports client authentication method '%s', however that method is not supported by this server.", oidcClient.GetTokenEndpointAuthMethod()))
			}

			if oidcClient.GetTokenEndpointAuthSigningAlgorithm() != fmt.Sprintf("%s", t.Header["alg"]) {
				return nil, errorsx.WithStack(ErrInvalidClient.WithHintf("The 'client_assertion' uses signing algorithm '%s' but the requested OAuth 2.0 Client enforces signing algorithm '%s'.", t.Header["alg"], oidcClient.GetTokenEndpointAuthSigningAlgorithm()))
			}

			span.SetAttributes(attribute.String("token.method", t.Method.String()))

			switch {
			case isPublicKeySignatureAlgorithm(t.Method):
				// RSA, ECDSA, EdDSA and ML-DSA assertions verify with a public key from the client's key set
				return f.findClientPublicJWK(ctx, oidcClient, t)
			case t.Method.IsSymmetric():
				return nil, errorsx.WithStack(ErrInvalidClient.WithHint("This authorization server does not support client authentication method 'client_secret_jwt'."))
			default:
				return nil, errorsx.WithStack(ErrInvalidClient.WithHintf("The 'client_assertion' request parameter uses unsupported signing algorithm '%s'.", t.Header["alg"]))
			}
		})
		if err != nil {
			var e *jwt.ValidationError
			if errors.As(err, &e) {
				// Do not re-process already enhanced errors, which only the key lookup returns
				if e.Has(jwt.ValidationErrorUnverifiable) && e.Inner != nil {
					return nil, e.Inner
				}
				return nil, errorsx.WithStack(ErrInvalidClient.WithHint("Unable to verify the 'client_assertion' value, check its signature and if its expiry time is set correctly.").WithWrap(err).WithDebug(err.Error()))
			}
			return nil, err
		}

		claims := token.Claims
		var jti string
		if !claims.VerifyIssuer(clientID, true) {
			return nil, errorsx.WithStack(ErrInvalidClient.WithHint("Claim 'iss' from 'client_assertion' must match the 'client_id' of the OAuth 2.0 Client."))
		} else if len(f.Config.GetTokenURLs(ctx)) == 0 {
			return nil, errorsx.WithStack(ErrMisconfiguration.WithHint("The authorization server's token endpoint URL has not been set."))
		} else if sub, ok := claims["sub"].(string); !ok || sub != clientID {
			return nil, errorsx.WithStack(ErrInvalidClient.WithHint("Claim 'sub' from 'client_assertion' must match the 'client_id' of the OAuth 2.0 Client."))
		} else if jti, ok = claims["jti"].(string); !ok || len(jti) == 0 {
			return nil, errorsx.WithStack(ErrInvalidClient.WithHint("Claim 'jti' from 'client_assertion' must be set but is not."))
		} else if len(jti) > maxClientAssertionJTILength {
			return nil, errorsx.WithStack(ErrInvalidClient.WithHintf("Claim 'jti' from 'client_assertion' must not be longer than %d bytes.", maxClientAssertionJTILength))
		} else if f.Store.FositeClientManager().ClientAssertionJWTValid(ctx, jti) != nil {
			return nil, errorsx.WithStack(ErrJTIKnown.WithHint("Claim 'jti' from 'client_assertion' MUST only be used once."))
		}

		// type conversion according to jwt.MapClaims.VerifyExpiresAt
		var expiry int64
		err = nil
		switch exp := claims["exp"].(type) {
		case float64:
			expiry = int64(exp)
		case int64:
			expiry = exp
		case json.Number:
			expiry, err = exp.Int64()
		default:
			err = ErrInvalidClient.WithHint("Unable to type assert the expiry time from claims. This should not happen as we validate the expiry time already earlier with token.Claims.Valid()")
		}

		if err != nil {
			return nil, errorsx.WithStack(err)
		}

		// The jti is stored until the assertion expires, so a client that chooses a distant expiry could fill the storage for good
		// An assertion without an expiry, or one that expires this second, could be used again because its jti counts as expired right away
		now := time.Now()
		if expiry <= now.Unix() || expiry > now.Add(f.Config.GetJWTMaxDuration(ctx)).Unix() {
			return nil, errorsx.WithStack(ErrInvalidClient.WithHintf("Claim 'exp' from 'client_assertion' must be in the future, but by no more than %s.", f.Config.GetJWTMaxDuration(ctx)))
		}
		if err := f.Store.FositeClientManager().SetClientAssertionJWT(ctx, jti, time.Unix(expiry, 0)); err != nil {
			return nil, err
		}

		// The storage may forget the jti as soon as the assertion expires, so a second request that started before that could have stored it again
		if expiry <= time.Now().Unix() {
			return nil, errorsx.WithStack(ErrInvalidClient.WithHint("The 'client_assertion' has expired."))
		}

		if !audienceMatchesTokenURLs(claims, f.Config.GetTokenURLs(ctx)) {
			return nil, errorsx.WithStack(ErrInvalidClient.WithHintf(
				"Claim 'audience' from 'client_assertion' must match the authorization server's token endpoint '%s'.",
				strings.Join(f.Config.GetTokenURLs(ctx), "' or '")))
		}

		return client, nil
	} else if len(assertionType) > 0 {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("Unknown client_assertion_type '%s'.", assertionType))
	}

	clientID, clientSecret, err := clientCredentialsFromRequest(r, form)
	if err != nil {
		return nil, err
	}
	span.SetAttributes(attribute.String("client.id", clientID))

	client, err := f.resolveClient(ctx, clientID)
	if err != nil {
		return nil, errorsx.WithStack(clientLookupError(err))
	}

	if oidcClient, ok := client.(OpenIDConnectClient); !ok {
		span.SetAttributes(attribute.Bool("client.isOIDCClient", false))
		// If this isn't an OpenID Connect client then we actually don't care about any of this, just continue!
	} else if ok && form.Get("client_id") != "" && form.Get("client_secret") != "" && oidcClient.GetTokenEndpointAuthMethod() != "client_secret_post" {
		span.SetAttributes(attribute.String("client.token_auth_method", oidcClient.GetTokenEndpointAuthMethod()))
		return nil, errorsx.WithStack(ErrInvalidClient.WithHintf("The OAuth 2.0 Client supports client authentication method '%s', but method 'client_secret_post' was requested. You must configure the OAuth 2.0 client's 'token_endpoint_auth_method' value to accept 'client_secret_post'.", oidcClient.GetTokenEndpointAuthMethod()))
	} else if _, secret, basicOk := r.BasicAuth(); basicOk && ok && secret != "" && oidcClient.GetTokenEndpointAuthMethod() != "client_secret_basic" {
		span.SetAttributes(attribute.String("client.token_auth_method", oidcClient.GetTokenEndpointAuthMethod()))
		return nil, errorsx.WithStack(ErrInvalidClient.WithHintf("The OAuth 2.0 Client supports client authentication method '%s', but method 'client_secret_basic' was requested. You must configure the OAuth 2.0 client's 'token_endpoint_auth_method' value to accept 'client_secret_basic'.", oidcClient.GetTokenEndpointAuthMethod()))
	} else if ok && oidcClient.GetTokenEndpointAuthMethod() != "none" && client.IsPublic() {
		span.SetAttributes(attribute.String("client.token_auth_method", oidcClient.GetTokenEndpointAuthMethod()))
		return nil, errorsx.WithStack(ErrInvalidClient.WithHintf("The OAuth 2.0 Client supports client authentication method '%s', but method 'none' was requested. You must configure the OAuth 2.0 client's 'token_endpoint_auth_method' value to accept 'none'.", oidcClient.GetTokenEndpointAuthMethod()))
	}

	if client.IsPublic() {
		span.SetAttributes(attribute.Bool("client.public", true))
		return client, nil
	}

	// Enforce client authentication
	if err := f.checkClientSecret(ctx, client, []byte(clientSecret)); err != nil {
		return nil, errorsx.WithStack(ErrInvalidClient.WithWrap(err).WithDebug(err.Error()))
	}

	return client, nil
}

func audienceMatchesTokenURLs(claims jwt.MapClaims, tokenURLs []string) bool {
	for _, tokenURL := range tokenURLs {
		if audienceMatchesTokenURL(claims, tokenURL) {
			return true
		}
	}
	return false
}

func audienceMatchesTokenURL(claims jwt.MapClaims, tokenURL string) bool {
	if audiences, ok := claims["aud"].([]interface{}); ok {
		for _, aud := range audiences {
			if a, ok := aud.(string); ok && a == tokenURL {
				return true
			}
		}
		return false
	}
	return claims.VerifyAudience(tokenURL, true)
}

func (f *Fosite) checkClientSecret(ctx context.Context, client Client, clientSecret []byte) error {
	var err error
	err = f.Config.GetSecretsHasher(ctx).Compare(ctx, client.GetHashedSecret(), clientSecret)
	if err == nil {
		return nil
	}
	cc, ok := client.(ClientWithSecretRotation)
	if !ok {
		return err
	}
	for _, hash := range cc.GetRotatedHashes() {
		err = f.Config.GetSecretsHasher(ctx).Compare(ctx, hash, clientSecret)
		if err == nil {
			return nil
		}
	}

	return err
}

// findPublicKey returns the public key of a set that verifies the token: the key must have the token's key ID, if the token has one,
// not be marked for anything but signatures, and support the token's algorithm
func findPublicKey(t *jwt.Token, set jwk.Set) (interface{}, error) {
	if set == nil || set.Len() == 0 {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("The retrieved JSON Web Key Set does not contain any key."))
	}

	kid, hasKID := t.Header["kid"].(string)
	var keys []jwk.Key
	for _, k := range set.All() {
		if id, _ := k.KeyID(); !hasKID || id == kid {
			keys = append(keys, k)
		}
	}

	if len(keys) == 0 {
		return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("The JSON Web Token uses signing key with kid '%s', which could not be found.", kid))
	}

	for _, key := range keys {
		use, _ := key.KeyUsage()
		if use != "" && use != "sig" {
			continue
		}

		if isPublicJWK(key) && jwt.KeySupportsAlgorithm(key, t.Method) {
			return key, nil
		}
	}

	return nil, errorsx.WithStack(ErrInvalidRequest.WithHintf("Unable to find %s public key for signatures with kid '%s' in JSON Web Key Set.", keyTypeName(t.Method), kid))
}

func clientCredentialsFromRequest(r *http.Request, form url.Values) (clientID, clientSecret string, err error) {
	if id, secret, ok := r.BasicAuth(); !ok {
		return clientCredentialsFromRequestBody(form, true)
	} else if clientID, err = url.QueryUnescape(id); err != nil {
		return "", "", errorsx.WithStack(ErrInvalidClient.WithHint("The client id in the HTTP authorization header could not be decoded from 'application/x-www-form-urlencoded'.").WithWrap(err).WithDebug(err.Error()))
	} else if clientSecret, err = url.QueryUnescape(secret); err != nil {
		return "", "", errorsx.WithStack(ErrInvalidClient.WithHint("The client secret in the HTTP authorization header could not be decoded from 'application/x-www-form-urlencoded'.").WithWrap(err).WithDebug(err.Error()))
	}

	return clientID, clientSecret, nil
}

func clientCredentialsFromRequestBody(form url.Values, forceID bool) (clientID, clientSecret string, err error) {
	clientID = form.Get("client_id")
	clientSecret = form.Get("client_secret")

	if clientID == "" && forceID {
		return "", "", errorsx.WithStack(ErrInvalidClient.WithHint("Client credentials missing or malformed in both HTTP Authorization header and HTTP POST body."))
	}

	return clientID, clientSecret, nil
}
