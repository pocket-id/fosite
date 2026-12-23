// Copyright © 2026 Pocket ID
// SPDX-License-Identifier: Apache-2.0

package fosite

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// ClientLookupFunc resolves a client from its identifier.
type ClientLookupFunc func(context.Context, string) (Client, error)

// ClientResolver decorates the authorization server's registered-client lookup.
type ClientResolver interface {
	ResolveClient(context.Context, string, ClientLookupFunc) (Client, error)
}

// ClientResolverProvider optionally provides a client resolver without extending Configurator.
type ClientResolverProvider interface {
	GetClientResolver(context.Context) ClientResolver
}

// ClientResolverFunc implements ClientResolver for a function.
type ClientResolverFunc func(context.Context, string, ClientLookupFunc) (Client, error)

// ResolveClient implements ClientResolver for a function.
func (f ClientResolverFunc) ResolveClient(ctx context.Context, clientID string, next ClientLookupFunc) (Client, error) {
	return f(ctx, clientID, next)
}

// resolveClient applies the optional resolver around the configured client store.
func (f *Fosite) resolveClient(ctx context.Context, clientID string) (Client, error) {
	// The store is only consulted when the resolver delegates to it.
	next := ClientLookupFunc(func(ctx context.Context, clientID string) (Client, error) {
		return f.Store.FositeClientManager().GetClient(ctx, clientID)
	})
	if provider, ok := f.Config.(ClientResolverProvider); ok {
		if resolver := provider.GetClientResolver(ctx); resolver != nil {
			return resolver.ResolveClient(ctx, clientID, next)
		}
	}
	return next(ctx, clientID)
}

// clientLookupError maps a failed client lookup to the error the caller is answered with
// A metadata document that is temporarily unreachable says nothing about the client, so the caller is asked to retry instead of being told the client is invalid
func clientLookupError(err error) *RFC6749Error {
	rfcErr := ErrInvalidClient
	if errors.Is(err, ErrCIMDTemporarilyUnavailable) {
		rfcErr = ErrTemporarilyUnavailable.WithHint("The client metadata document could not be retrieved. Try again later.")
	}
	return rfcErr.WithWrap(err).WithDebug(err.Error())
}

// CIMDCachePolicy contains the response cache semantics needed by the resolver.
type CIMDCachePolicy struct {
	TTL   time.Duration
	Store bool
}

// CIMDCachedClient contains a materialized metadata client and its HTTP cache policy.
type CIMDCachedClient struct {
	Client    Client
	ExpiresAt time.Time
}

// CIMDClientCache persists materialized metadata clients while their metadata is fresh.
type CIMDClientCache interface {
	LoadCIMDClient(context.Context, string) (CIMDCachedClient, bool, error)
	StoreCIMDClient(context.Context, Client, *ClientMetadataDocument, time.Time) (Client, error)
}

// CIMDClientCacheEvictor removes a cached metadata client when a response forbids storage.
type CIMDClientCacheEvictor interface {
	EvictCIMDClient(context.Context, string) error
}

var errCIMDNoStoreUnsupported = errors.New("client metadata document uses Cache-Control: no-store, but this authorization server requires metadata caching")

// CIMDClientMaterializer projects a validated metadata document into a provider client.
type CIMDClientMaterializer interface {
	MaterializeCIMDClient(context.Context, *ClientMetadataDocument) (Client, error)
}

// CIMDClientMaterializerFunc implements CIMDClientMaterializer for a function.
type CIMDClientMaterializerFunc func(context.Context, *ClientMetadataDocument) (Client, error)

// MaterializeCIMDClient calls f.
func (f CIMDClientMaterializerFunc) MaterializeCIMDClient(ctx context.Context, document *ClientMetadataDocument) (Client, error) {
	return f(ctx, document)
}

// CIMDClientPolicy applies authorization-server policy before and after discovery.
type CIMDClientPolicy interface {
	AllowCIMDClient(context.Context, string) error
	ValidateCIMDClient(context.Context, *ClientMetadataDocument) error
}

// CIMDClientPolicyFuncs implements CIMDClientPolicy with optional functions.
type CIMDClientPolicyFuncs struct {
	Allow    func(context.Context, string) error
	Validate func(context.Context, *ClientMetadataDocument) error
}

// AllowCIMDClient applies the identifier policy when configured.
func (p CIMDClientPolicyFuncs) AllowCIMDClient(ctx context.Context, clientID string) error {
	if p.Allow == nil {
		return nil
	}
	return p.Allow(ctx, clientID)
}

// ValidateCIMDClient applies the document policy when configured.
func (p CIMDClientPolicyFuncs) ValidateCIMDClient(ctx context.Context, document *ClientMetadataDocument) error {
	if p.Validate == nil {
		return nil
	}
	return p.Validate(ctx, document)
}

// CIMDResolver resolves unregistered Client Identifier URLs while preserving pre-registered-client precedence.
type CIMDResolver struct {
	Fetcher      CIMDFetcher
	Cache        CIMDClientCache
	Materializer CIMDClientMaterializer
	Policy       CIMDClientPolicy
	Now          func() time.Time
	// MaxConcurrentDiscoveries is how many documents, and separately how many key sets and how many request_uris of metadata clients, are fetched at the same time, which is DefaultCIMDMaxConcurrentDiscoveries unless it is positive
	MaxConcurrentDiscoveries int
	// StaleIfUnavailable is how long expired metadata stays usable while its document is temporarily unavailable
	StaleIfUnavailable time.Duration
	// RetryAfterFailure is how long a client ID is not fetched again after its discovery failed, during which it is answered with the same error
	RetryAfterFailure time.Duration

	group    singleflight.Group
	initOnce sync.Once
	slots    chan struct{}

	failures recentAttempts

	jwksOnce    sync.Once
	jwksFetcher JWKSFetcherStrategy

	requestURIOnce  sync.Once
	requestURISlots chan struct{}
}

// cimdMaxClientIDLength is far above any real client ID and bounds the memory that each remembered failure can take
const cimdMaxClientIDLength = 2048

// maxRecentAttempts bounds the memory that fetches of made-up URLs can take
const maxRecentAttempts = 1024

// recentAttempts remembers the results of fetches that are not repeated for a while
type recentAttempts struct {
	mu       sync.Mutex
	attempts map[string]recentAttempt
}

type recentAttempt struct {
	err   error
	until time.Time
}

func (r *recentAttempts) find(key string, now time.Time) (attempt recentAttempt, found bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	attempt, found = r.attempts[key]
	if found && !now.Before(attempt.until) {
		delete(r.attempts, key)
		return recentAttempt{}, false
	}
	return attempt, found
}

func (r *recentAttempts) remember(key string, attempt recentAttempt) {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Forgetting everything when full is enough, because the memory only spares requests and decides nothing
	if len(r.attempts) >= maxRecentAttempts {
		clear(r.attempts)
	}
	if r.attempts == nil {
		r.attempts = map[string]recentAttempt{}
	}
	r.attempts[key] = attempt
}

func (r *recentAttempts) forget(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.attempts, key)
}

// newSlots returns a semaphore with the configured limit
// Anyone can start a discovery, so an unset limit must not mean that there is none
func (r *CIMDResolver) newSlots() chan struct{} {
	limit := r.MaxConcurrentDiscoveries
	if limit <= 0 {
		limit = DefaultCIMDMaxConcurrentDiscoveries
	}
	return make(chan struct{}, limit)
}

// acquire takes a discovery slot, and fails right away when all are taken
// Waiting instead would let a few slow documents hold up every other discovery, while failing lets a known client fall back to its expired metadata
func (r *CIMDResolver) acquire() (release func(), err error) {
	r.initOnce.Do(func() {
		r.slots = r.newSlots()
	})
	select {
	case r.slots <- struct{}{}:
		return func() { <-r.slots }, nil
	default:
		return nil, fmt.Errorf("%w: too many discoveries are in progress", ErrCIMDTemporarilyUnavailable)
	}
}

var _ ClientResolver = (*CIMDResolver)(nil)

// ResolveClient returns a fresh cached metadata client, a pre-registered client, or a newly discovered metadata client.
func (r *CIMDResolver) ResolveClient(ctx context.Context, clientID string, next ClientLookupFunc) (Client, error) {
	if next == nil {
		return nil, errors.New("registered client resolver is required")
	}

	client, err := next(ctx, clientID)
	if err == nil {
		return client, nil
	}
	if !errors.Is(err, ErrNotFound) || len(clientID) > cimdMaxClientIDLength || !LooksLikeCIMDURL(clientID) {
		return nil, err
	}

	cached, found, err := r.load(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if found {
		if err := r.allow(ctx, clientID); err != nil {
			return nil, err
		}
		if r.now().Before(cached.ExpiresAt) {
			return r.configureClient(cached.Client)
		}
		client, err := r.discover(ctx, clientID, next, true)
		// A document that cannot be retrieved says nothing about the client, so its expired metadata stays in use for a while
		if errors.Is(err, ErrCIMDTemporarilyUnavailable) && r.now().Before(cached.ExpiresAt.Add(r.StaleIfUnavailable)) {
			return r.configureClient(cached.Client)
		}
		return client, err
	}

	return r.discover(ctx, clientID, next, false)
}

// RefreshClient re-fetches a previously associated metadata client regardless of its freshness.
func (r *CIMDResolver) RefreshClient(ctx context.Context, clientID string) (Client, error) {
	_, found, err := r.load(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrNotFound
	}

	// A forced refresh is how a fixed document is picked up, so it must not be answered with a remembered failure
	r.failures.forget(clientID)
	return r.discover(ctx, clientID, nil, true)
}

func (r *CIMDResolver) discover(ctx context.Context, clientID string, next ClientLookupFunc, associated bool) (Client, error) {
	// Every request for the client waits for this one discovery, so it must not end with the request that happened to start it
	shared := context.WithoutCancel(ctx)
	result := r.group.DoChan(clientID, func() (any, error) {
		cached, found, err := r.load(shared, clientID)
		if err != nil {
			return nil, err
		}
		if found && !associated && r.now().Before(cached.ExpiresAt) {
			return r.configureClient(cached.Client)
		}
		if !found && next != nil {
			client, err := next(shared, clientID)
			if err == nil {
				return client, nil
			}
			if !errors.Is(err, ErrNotFound) {
				return nil, err
			}
		}
		return r.fetchAndMaterialize(shared, clientID)
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case resolved := <-result:
		if resolved.Err != nil {
			return nil, resolved.Err
		}
		client, ok := resolved.Val.(Client)
		if !ok {
			return nil, errors.New("CIMD resolver returned an invalid client")
		}
		return client, nil
	}
}

func (r *CIMDResolver) fetchAndMaterialize(ctx context.Context, clientID string) (client Client, err error) {
	if r.Fetcher == nil {
		return nil, errors.New("CIMD fetcher is required")
	}
	if _, err := ParseCIMDURL(clientID); err != nil {
		return nil, err
	}
	if err := r.allow(ctx, clientID); err != nil {
		return nil, err
	}

	// A client ID that failed a moment ago is not fetched again, so nobody can make the server request the same document over and over
	if failure, found := r.failures.find(clientID, r.now()); found {
		return nil, failure.err
	}

	release, err := r.acquire()
	if err != nil {
		return nil, err
	}
	defer release()

	defer func() {
		if err != nil && r.RetryAfterFailure > 0 {
			r.failures.remember(clientID, recentAttempt{err: err, until: r.now().Add(r.RetryAfterFailure)})
		}
	}()
	document, cachePolicy, err := r.Fetcher.Fetch(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("fetch client metadata: %w", err)
	}
	if r.Policy != nil {
		if err := r.Policy.ValidateCIMDClient(ctx, document); err != nil {
			return nil, fmt.Errorf("client metadata violates authorization server policy: %w", err)
		}
	}

	client, err = r.materialize(ctx, document)
	if err != nil {
		return nil, fmt.Errorf("materialize client metadata: %w", err)
	}
	if client == nil {
		return nil, errors.New("materialized CIMD client is nil")
	}
	if client.GetID() != clientID {
		return nil, fmt.Errorf("materialized CIMD client ID %q does not match requested client_id %q", client.GetID(), clientID)
	}
	client, err = r.configureClient(client)
	if err != nil {
		return nil, err
	}
	if !cachePolicy.Store {
		if r.Cache == nil {
			return client, nil
		}
		evictor, ok := r.Cache.(CIMDClientCacheEvictor)
		if !ok {
			return nil, errCIMDNoStoreUnsupported
		}
		if err := evictor.EvictCIMDClient(ctx, clientID); err != nil {
			return nil, fmt.Errorf("evict client metadata: %w", err)
		}
		return client, nil
	}
	if r.Cache == nil {
		return client, nil
	}

	stored, err := r.Cache.StoreCIMDClient(ctx, client, document, r.now().Add(cachePolicy.TTL))
	if err != nil {
		return nil, fmt.Errorf("store client metadata: %w", err)
	}
	if stored == nil {
		return nil, errors.New("stored CIMD client is nil")
	}
	return r.configureClient(stored)
}

func (r *CIMDResolver) load(ctx context.Context, clientID string) (CIMDCachedClient, bool, error) {
	if r.Cache == nil {
		return CIMDCachedClient{}, false, nil
	}
	cached, found, err := r.Cache.LoadCIMDClient(ctx, clientID)
	if err != nil {
		return CIMDCachedClient{}, false, fmt.Errorf("load client metadata: %w", err)
	}
	if found && cached.Client == nil {
		return CIMDCachedClient{}, false, errors.New("cached CIMD client is nil")
	}
	return cached, found, nil
}

func (r *CIMDResolver) materialize(ctx context.Context, document *ClientMetadataDocument) (Client, error) {
	if r.Materializer != nil {
		return r.Materializer.MaterializeCIMDClient(ctx, document)
	}
	return NewCIMDClient(document)
}

func (r *CIMDResolver) allow(ctx context.Context, clientID string) error {
	if r.Policy == nil {
		return nil
	}
	if err := r.Policy.AllowCIMDClient(ctx, clientID); err != nil {
		return fmt.Errorf("CIMD client is not allowed: %w", err)
	}
	return nil
}

// configureClient applies any provider-specific configuration to a materialized metadata client.
func (r *CIMDResolver) configureClient(client Client) (Client, error) {
	if metadataClient, ok := client.(*CIMDClient); ok {
		provider, _ := r.Fetcher.(CIMDSecureHTTPClientProvider)
		r.requestURIOnce.Do(func() {
			r.requestURISlots = r.newSlots()
		})
		if err := metadataClient.configureSecureHTTPClient(provider, r.sharedCIMDJWKSFetcher, r.requestURISlots); err != nil {
			return nil, fmt.Errorf("configure CIMD client: %w", err)
		}
		return metadataClient, nil
	}

	oidcClient, ok := client.(OpenIDConnectClient)
	if !ok {
		return client, nil
	}
	if len(oidcClient.GetRequestURIs()) > 0 {
		if _, ok := client.(CIMDSecureFetcher); !ok {
			return nil, errors.New("materialized CIMD client with request_uris must implement CIMDSecureFetcher")
		}
	}
	if oidcClient.GetJSONWebKeysURI() != "" {
		if _, ok := client.(CIMDJWKSResolver); !ok {
			return nil, errors.New("materialized CIMD client with jwks_uri must implement CIMDJWKSResolver")
		}
	}
	return client, nil
}

func (r *CIMDResolver) sharedCIMDJWKSFetcher(provider CIMDSecureHTTPClientProvider, httpClient *http.Client) JWKSFetcherStrategy {
	r.jwksOnce.Do(func() {
		r.jwksFetcher = newCIMDJWKSFetcherStrategy(limitCIMDHTTPClient(httpClient, provider.ValidateFetchURL, r.newSlots()))
	})
	return r.jwksFetcher
}

func (r *CIMDResolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}
