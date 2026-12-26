// Copyright © 2025 Ory Corp
// Modified by contributors to the Pocket ID fork.
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"errors"
	"io"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/dgraph-io/ristretto/v2"
	"github.com/hashicorp/go-retryablehttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/ory/x/errorsx"
	"github.com/pocket-id/fosite/v2/internal/otelx"

	"github.com/lestrrat-go/jwx/v4/jwk"
)

const defaultJWKSFetcherStrategyCachePrefix = "github.com/pocket-id/fosite.DefaultJWKSFetcherStrategy:"

const (
	// clientURLFetchTimeout limits a request to a URL of a client, and leaves room for the retries of the default HTTP client
	clientURLFetchTimeout = 30 * time.Second

	// jwksRefreshInterval is how long a location is not fetched again after a refresh or a failure
	// It is short because a client that just rotated its keys may have to wait for it
	jwksRefreshInterval = 10 * time.Second
)

// JWKSFetcherStrategy is a strategy which pulls (optionally caches) JSON Web Key Sets from a location,
// typically a client's jwks_uri.
type JWKSFetcherStrategy interface {
	// Resolve returns the JSON Web Key Set, or an error if something went wrong.
	// If ignoreCache is true, the strategy fetches the keys again, but it may refuse to do so more often than it considers reasonable and return the keys it has.
	Resolve(ctx context.Context, location string, ignoreCache bool) (jwk.Set, error)
}

// DefaultJWKSFetcherStrategy is a default implementation of the JWKSFetcherStrategy interface.
type DefaultJWKSFetcherStrategy struct {
	client           *retryablehttp.Client
	cache            *ristretto.Cache[string, jwk.Set]
	ttl              time.Duration
	clientSourceFunc func(ctx context.Context) *retryablehttp.Client

	group     singleflight.Group
	refreshes recentAttempts
}

// NewDefaultJWKSFetcherStrategy returns a new instance of the DefaultJWKSFetcherStrategy.
func NewDefaultJWKSFetcherStrategy(opts ...func(*DefaultJWKSFetcherStrategy)) JWKSFetcherStrategy {
	dc, err := ristretto.NewCache(&ristretto.Config[string, jwk.Set]{
		NumCounters: 10000 * 10,
		MaxCost:     10000,
		BufferItems: 64,
		Metrics:     false,
		Cost: func(value jwk.Set) int64 {
			return 1
		},
	})
	if err != nil {
		panic(err)
	}

	s := &DefaultJWKSFetcherStrategy{
		cache:  dc,
		client: retryablehttp.NewClient(),
		ttl:    time.Hour,
	}

	for _, o := range opts {
		o(s)
	}

	return s
}

// JKWKSFetcherWithDefaultTTL sets the default TTL for the cache.
func JKWKSFetcherWithDefaultTTL(ttl time.Duration) func(*DefaultJWKSFetcherStrategy) {
	return func(s *DefaultJWKSFetcherStrategy) {
		s.ttl = ttl
	}
}

// JWKSFetcherWithCache sets the cache to use.
func JWKSFetcherWithCache(cache *ristretto.Cache[string, jwk.Set]) func(*DefaultJWKSFetcherStrategy) {
	return func(s *DefaultJWKSFetcherStrategy) {
		s.cache = cache
	}
}

// JWKSFetcherWithHTTPClient sets the HTTP client to use.
func JWKSFetcherWithHTTPClient(client *retryablehttp.Client) func(*DefaultJWKSFetcherStrategy) {
	return func(s *DefaultJWKSFetcherStrategy) {
		s.client = client
	}
}

// JWKSFetcherWithHTTPClientSource sets the HTTP client source function to use.
func JWKSFetcherWithHTTPClientSource(clientSourceFunc func(ctx context.Context) *retryablehttp.Client) func(*DefaultJWKSFetcherStrategy) {
	return func(s *DefaultJWKSFetcherStrategy) {
		s.clientSourceFunc = clientSourceFunc
	}
}

// Resolve returns the JSON Web Key Set, or an error if something went wrong.
// If ignoreCache is true, the keys are fetched again unless that already happened within the last seconds.
func (s *DefaultJWKSFetcherStrategy) Resolve(ctx context.Context, location string, ignoreCache bool) (_ jwk.Set, err error) {
	ctx, span := trace.SpanFromContext(ctx).TracerProvider().Tracer("github.com/pocket-id/fosite").Start(ctx, "DefaultJWKSFetcherStrategy.Resolve",
		trace.WithAttributes(
			attribute.String("location", location),
			attribute.Bool("cache.ignore", ignoreCache),
		))
	defer otelx.End(span, &err)

	cacheKey := defaultJWKSFetcherStrategyCachePrefix + location
	set, ok := s.cache.Get(cacheKey)

	span.SetAttributes(attribute.Bool("cache.hit", ok))

	if ok && !ignoreCache {
		return set, nil
	}

	// Every request for the location waits for this one fetch, so it must not end with the request that happened to start it
	shared := context.WithoutCancel(ctx)
	result := s.group.DoChan(location, func() (any, error) {
		// Anyone can name a key that does not exist and thereby ask for a refresh, so a location is not fetched again right away
		if refresh, found := s.refreshes.find(location, time.Now()); found {
			if set, ok := s.cache.Get(cacheKey); ok {
				return set, nil
			}
			if refresh.err != nil {
				return nil, refresh.err
			}
		}

		// The first fetch of a location does not count, so keys that were rotated since then are still found
		// Neither does one that was refused because of the limit for metadata clients, because it sent no request
		set, err := s.fetch(shared, location)
		if (ignoreCache || err != nil) && !errors.Is(err, ErrCIMDTemporarilyUnavailable) {
			s.refreshes.remember(location, recentAttempt{err: err, until: time.Now().Add(jwksRefreshInterval)})
		}
		if err != nil {
			return nil, err
		}

		_ = s.cache.SetWithTTL(cacheKey, set, 1, s.ttl)
		return set, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case fetched := <-result:
		if fetched.Err != nil {
			return nil, fetched.Err
		}
		return fetched.Val.(jwk.Set), nil
	}
}

func (s *DefaultJWKSFetcherStrategy) fetch(ctx context.Context, location string) (jwk.Set, error) {
	ctx, cancel := context.WithTimeout(ctx, clientURLFetchTimeout)
	defer cancel()

	req, err := retryablehttp.NewRequestWithContext(ctx, "GET", location, nil)
	if err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithHintf("Unable to create HTTP 'GET' request to fetch  JSON Web Keys from location '%s'.", location).WithWrap(err).WithDebug(err.Error()))
	}

	hc := s.client
	if s.clientSourceFunc != nil {
		hc = s.clientSourceFunc(ctx)
	}

	response, err := hc.Do(req)
	if err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithHintf("Unable to fetch JSON Web Keys from location '%s'. Check for typos or other network issues.", location).WithWrap(err).WithDebug(err.Error()))
	}
	defer func(Body io.Closer) { _ = Body.Close() }(response.Body)
	response.Body = io.NopCloser(io.LimitReader(response.Body, 10*1024*1024)) // limit to 10MiB

	if response.StatusCode < 200 || response.StatusCode >= 400 {
		return nil, errorsx.WithStack(ErrServerError.WithHintf("Expected successful status code in range of 200 - 399 from location '%s' but received code %d.", location, response.StatusCode))
	}

	set, err := jwk.ParseReader(response.Body)
	if err != nil {
		return nil, errorsx.WithStack(ErrServerError.WithHintf("Unable to decode JSON Web Keys from location '%s'. Please check for typos and if the URL returns valid JSON.", location).WithWrap(err).WithDebug(err.Error()))
	}
	return set, nil
}

func (s *DefaultJWKSFetcherStrategy) WaitForCache() {
	s.cache.Wait()
}
