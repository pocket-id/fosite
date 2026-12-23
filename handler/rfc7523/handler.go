// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package rfc7523

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/pkg/errors"

	"github.com/ory/x/errorsx"
	"github.com/pocket-id/fosite"
	"github.com/pocket-id/fosite/handler/oauth2"
	fositejwt "github.com/pocket-id/fosite/token/jwt"
)

// #nosec:gosec G101 - False Positive
const grantTypeJWTBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer"

// assertion is a JWT bearer assertion whose signature has not been verified yet
type assertion struct {
	raw []byte
	alg jwa.SignatureAlgorithm
	kid string
	// claims are not verified until verify succeeds
	claims jwt.Token
}

// parseAssertion parses a compact JWT signed with one of the accepted algorithms, without verifying its signature
func parseAssertion(raw string) (*assertion, error) {
	if len(raw) > fositejwt.MaxTokenLength {
		return nil, errors.New("assertion is too long")
	}

	msg, err := jws.Parse([]byte(raw), jws.WithCompact())
	if err != nil {
		return nil, err
	}

	signatures := msg.Signatures()
	if len(signatures) != 1 {
		return nil, errors.Errorf("only one signature supported, got %d", len(signatures))
	}

	headers := signatures[0].ProtectedHeaders()
	alg, ok := headers.Algorithm()
	// Assertions must be signed, so reject "none" even though IsSupportedSignatureAlgorithm accepts it for JWT decoding
	if !ok || alg == fositejwt.SigningMethodNone || !fositejwt.IsSupportedSignatureAlgorithm(alg) {
		return nil, errors.Errorf("unexpected signature algorithm %q", alg)
	}

	kid, _ := headers.KeyID()
	a := &assertion{
		raw: []byte(raw),
		alg: alg,
		kid: kid,
	}
	return a, nil
}

// verify checks the assertion's signature with a key that supports its algorithm
func (a *assertion) verify(key jwk.Key) error {
	if !fositejwt.KeySupportsAlgorithm(key, a.alg) {
		return errors.Errorf("signature algorithm %q is not allowed for the key", a.alg)
	}

	_, err := jws.Verify(a.raw,
		jws.WithKey(a.alg, key),
		jws.WithStrictECDSA(true),
	)
	return err
}

var _ fosite.TokenEndpointHandler = (*Handler)(nil)

type Handler struct {
	Storage interface {
		oauth2.AccessTokenStorageProvider
		RFC7523KeyStorageProvider
	}
	Strategy oauth2.AccessTokenStrategyProvider
	Config   interface {
		fosite.AccessTokenLifespanProvider
		fosite.RefreshTokenLifespanProvider
		fosite.TokenURLProvider
		fosite.GrantTypeJWTBearerCanSkipClientAuthProvider
		fosite.GrantTypeJWTBearerIDOptionalProvider
		fosite.GrantTypeJWTBearerIssuedDateOptionalProvider
		fosite.GetJWTMaxDurationProvider
		fosite.AudienceStrategyProvider
		fosite.ScopeStrategyProvider
	}
}

// HandleTokenEndpointRequest implements https://tools.ietf.org/html/rfc6749#section-4.1.3 (everything) and
// https://tools.ietf.org/html/rfc7523#section-2.1 (everything)
func (c *Handler) HandleTokenEndpointRequest(ctx context.Context, request fosite.AccessRequester) error {
	err := c.CheckRequest(ctx, request)
	if err != nil {
		return err
	}

	assertion := request.GetRequestForm().Get("assertion")
	if assertion == "" {
		return errorsx.WithStack(fosite.ErrInvalidRequest.WithHintf("The assertion request parameter must be set when using grant_type of '%s'.", grantTypeJWTBearer))
	}

	token, err := parseAssertion(assertion)
	if err != nil {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHint("Unable to parse JSON Web Token passed in \"assertion\" request parameter.").
			WithWrap(err).WithDebug(err.Error()),
		)
	}

	// Check fo required claims in token, so we can later find public key based on them.
	err = c.validateTokenPreRequisites(token)
	if err != nil {
		return err
	}

	key, err := c.findPublicKeyForToken(ctx, token)
	if err != nil {
		return err
	}

	err = token.verify(key)
	if err != nil {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHint("Unable to verify the integrity of the 'assertion' value.").
			WithWrap(err).WithDebug(err.Error()),
		)
	}
	claims := token.claims

	err = c.validateTokenClaims(ctx, claims)
	if err != nil {
		return err
	}

	issuer, _ := claims.Issuer()
	subject, _ := claims.Subject()
	keyID, _ := key.KeyID()
	scopes, err := c.Storage.RFC7523KeyStorage().GetPublicKeyScopes(ctx, issuer, subject, keyID)
	if err != nil {
		return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
	}

	// A key can be trusted for more scopes than the client that presents the assertion
	// Client authentication may be optional, and a request without it has a client without an ID
	hasClient := request.GetClient().GetID() != ""
	for _, scope := range request.GetRequestedScopes() {
		if hasClient && !c.Config.GetScopeStrategy(ctx)(request.GetClient().GetScopes(), scope) {
			return errorsx.WithStack(fosite.ErrInvalidScope.WithHintf("The OAuth 2.0 Client is not allowed to request scope '%s'.", scope))
		}
		if !c.Config.GetScopeStrategy(ctx)(scopes, scope) {
			return errorsx.WithStack(fosite.ErrInvalidScope.WithHintf(`The public key registered for issuer "%s" and subject "%s" is not allowed to request scope "%s".`, issuer, subject, scope))
		}
	}

	jti, _ := claims.JwtID()
	if jti != "" {
		expiry, _ := claims.Expiration()
		err = c.Storage.RFC7523KeyStorage().MarkJWTUsedForTime(ctx, jti, expiry)
		if err != nil {
			return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
		}
	}

	for _, scope := range request.GetRequestedScopes() {
		request.GrantScope(scope)
	}

	// The audience of the assertion JWT identifies this authorization server (RFC 7523
	// section 3), not the resource the access token is for, so it is omitted from the
	// access token unless the deployment opts into the legacy copy behavior. Config is an
	// optional interface here to avoid widening fosite.Configurator; at runtime it is always
	// implemented (the default provider omits by default).
	omitAudience := true
	if p, ok := c.Config.(fosite.GrantTypeJWTBearerOmitAssertionAudienceProvider); ok {
		omitAudience = p.GetGrantTypeJWTBearerOmitAssertionAudience(ctx)
	}
	if !omitAudience {
		audiences, _ := claims.Audience()
		for _, audience := range audiences {
			request.GrantAudience(audience)
		}
	}

	session, err := c.getSessionFromRequest(request)
	if err != nil {
		return err
	}

	atLifespan := fosite.GetEffectiveLifespan(request.GetClient(), fosite.GrantTypeJWTBearer, fosite.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	session.SetExpiresAt(fosite.AccessToken, oauth2.AccessTokenExpiresAt(atLifespan))
	session.SetSubject(subject)

	return nil
}

func (c *Handler) PopulateTokenEndpointResponse(ctx context.Context, request fosite.AccessRequester, response fosite.AccessResponder) error {
	if err := c.CheckRequest(ctx, request); err != nil {
		return err
	}

	atLifespan := fosite.GetEffectiveLifespan(request.GetClient(), fosite.GrantTypeJWTBearer, fosite.AccessToken, c.Config.GetAccessTokenLifespan(ctx))
	_, err := c.IssueAccessToken(ctx, atLifespan, request, response)
	return err
}

func (c *Handler) IssueAccessToken(ctx context.Context, atLifespan time.Duration, requester fosite.AccessRequester, responder fosite.AccessResponder) (signature string, err error) {
	token, signature, err := c.Strategy.AccessTokenStrategy().GenerateAccessToken(ctx, requester)
	if err != nil {
		return "", err
	} else if err := c.Storage.AccessTokenStorage().CreateAccessTokenSession(ctx, signature, requester.Sanitize([]string{})); err != nil {
		return "", err
	}

	if !requester.GetSession().GetExpiresAt(fosite.AccessToken).IsZero() {
		atLifespan = time.Duration(requester.GetSession().GetExpiresAt(fosite.AccessToken).UnixNano() - time.Now().UTC().UnixNano())
	}

	responder.SetAccessToken(token)
	responder.SetTokenType("bearer")
	responder.SetExpiresIn(atLifespan)
	responder.SetScopes(requester.GetGrantedScopes())

	return signature, nil
}

func (c *Handler) CanSkipClientAuth(ctx context.Context, requester fosite.AccessRequester) bool {
	return c.Config.GetGrantTypeJWTBearerCanSkipClientAuth(ctx)
}

func (c *Handler) CanHandleTokenEndpointRequest(ctx context.Context, requester fosite.AccessRequester) bool {
	// grant_type REQUIRED.
	// Value MUST be set to "urn:ietf:params:oauth:grant-type:jwt-bearer"
	return requester.GetGrantTypes().ExactOne(grantTypeJWTBearer)
}

func (c *Handler) CheckRequest(ctx context.Context, request fosite.AccessRequester) error {
	if !c.CanHandleTokenEndpointRequest(ctx, request) {
		return errorsx.WithStack(fosite.ErrUnknownRequest)
	}

	// Client Authentication is optional:
	//
	// Authentication of the client is optional, as described in
	//   Section 3.2.1 of OAuth 2.0 [RFC6749] and consequently, the
	//   "client_id" is only needed when a form of client authentication that
	//   relies on the parameter is used.

	// if client is authenticated, check grant types
	if !c.CanSkipClientAuth(ctx, request) && !request.GetClient().GetGrantTypes().Has(grantTypeJWTBearer) {
		return errorsx.WithStack(fosite.ErrUnauthorizedClient.WithHintf("The OAuth 2.0 Client is not allowed to use authorization grant \"%s\".", grantTypeJWTBearer))
	}

	return nil
}

func (c *Handler) validateTokenPreRequisites(token *assertion) error {
	unverifiedClaims, err := jwt.ParseInsecure(token.raw)
	if err != nil {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHint("Looks like there are no claims in JWT in \"assertion\" request parameter.").
			WithWrap(err).WithDebug(err.Error()),
		)
	}

	issuer, _ := unverifiedClaims.Issuer()
	if issuer == "" {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHint("The JWT in \"assertion\" request parameter MUST contain an \"iss\" (issuer) claim."),
		)
	}

	subject, _ := unverifiedClaims.Subject()
	if subject == "" {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHint("The JWT in \"assertion\" request parameter MUST contain a \"sub\" (subject) claim."),
		)
	}

	token.claims = unverifiedClaims
	return nil
}

func (c *Handler) findPublicKeyForToken(ctx context.Context, token *assertion) (jwk.Key, error) {
	issuer, _ := token.claims.Issuer()
	subject, _ := token.claims.Subject()

	keyNotFoundErr := fosite.ErrInvalidGrant.WithHintf(
		`No public JWK was registered for issuer "%s" and subject "%s", and public key is required to check signature of JWT in "assertion" request parameter.`,
		issuer,
		subject,
	)
	if token.kid != "" {
		key, err := c.Storage.RFC7523KeyStorage().GetPublicKey(ctx, issuer, subject, token.kid)
		if err != nil {
			return nil, errorsx.WithStack(keyNotFoundErr.WithWrap(err).WithDebug(err.Error()))
		}

		return key, nil
	}

	keys, err := c.Storage.RFC7523KeyStorage().GetPublicKeys(ctx, issuer, subject)
	if err != nil {
		return nil, errorsx.WithStack(keyNotFoundErr.WithWrap(err).WithDebug(err.Error()))
	}

	// Without a key ID the assertion is checked against each key registered for the issuer and subject, of any algorithm
	for _, key := range keys.All() {
		if token.verify(key) == nil {
			return key, nil
		}
	}

	return nil, errorsx.WithStack(keyNotFoundErr)
}

func (c *Handler) validateTokenClaims(ctx context.Context, claims jwt.Token) error {
	audiences, _ := claims.Audience()
	if len(audiences) == 0 {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHint("The JWT in \"assertion\" request parameter MUST contain an \"aud\" (audience) claim."),
		)
	}

	if !audienceMatchesTokenURLs(audiences, c.Config.GetTokenURLs(ctx)) {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHintf(
				`The JWT in "assertion" request parameter MUST contain an "aud" (audience) claim containing a value "%s" that identifies the authorization server as an intended audience.`,
				strings.Join(c.Config.GetTokenURLs(ctx), `" or "`)))
	}

	expiry, hasExpiry := claims.Expiration()
	if !hasExpiry {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHint("The JWT in \"assertion\" request parameter MUST contain an \"exp\" (expiration time) claim."),
		)
	}

	if expiry.Before(time.Now()) {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHint("The JWT in \"assertion\" request parameter expired."),
		)
	}

	notBefore, ok := claims.NotBefore()
	if ok && !notBefore.Before(time.Now()) {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHintf(
				`The JWT in "assertion" request parameter contains an "nbf" (not before) claim, that identifies the time "%s" before which the token MUST NOT be accepted.`,
				notBefore.Format(time.RFC3339),
			),
		)
	}

	issuedAt, hasIssuedAt := claims.IssuedAt()
	if !c.Config.GetGrantTypeJWTBearerIssuedDateOptional(ctx) && !hasIssuedAt {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHint("The JWT in \"assertion\" request parameter MUST contain an \"iat\" (issued at) claim."),
		)
	}

	issuedDate := time.Now()
	if hasIssuedAt {
		issuedDate = issuedAt
	}
	if expiry.Sub(issuedDate) > c.Config.GetJWTMaxDuration(ctx) {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHintf(
				`The JWT in "assertion" request parameter contains an "exp" (expiration time) claim with value "%s" that is unreasonably far in the future, considering token issued at "%s".`,
				expiry.Format(time.RFC3339),
				issuedDate.Format(time.RFC3339),
			),
		)
	}

	jti, _ := claims.JwtID()
	if !c.Config.GetGrantTypeJWTBearerIDOptional(ctx) && jti == "" {
		return errorsx.WithStack(fosite.ErrInvalidGrant.
			WithHint("The JWT in \"assertion\" request parameter MUST contain an \"jti\" (JWT ID) claim."),
		)
	}

	if jti != "" {
		used, err := c.Storage.RFC7523KeyStorage().IsJWTUsed(ctx, jti)
		if err != nil {
			return errorsx.WithStack(fosite.ErrServerError.WithWrap(err).WithDebug(err.Error()))
		}
		if used {
			return errorsx.WithStack(fosite.ErrJTIKnown)
		}
	}

	return nil
}

func audienceMatchesTokenURLs(audiences []string, tokenURLs []string) bool {
	for _, tokenURL := range tokenURLs {
		if slices.Contains(audiences, tokenURL) {
			return true
		}
	}
	return false
}

type extendedSession interface {
	Session
	fosite.Session
}

func (c *Handler) getSessionFromRequest(requester fosite.AccessRequester) (extendedSession, error) {
	session := requester.GetSession()
	if jwtSession, ok := session.(extendedSession); !ok {
		return nil, errorsx.WithStack(
			fosite.ErrServerError.WithHintf("Session must be of type *rfc7523.Session but got type: %T", session),
		)
	} else {
		return jwtSession, nil
	}
}
