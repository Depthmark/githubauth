package ghkit

import "context"

// CacheResult says how a request for the App JWT was served.
type CacheResult string

const (
	// CacheHit is a request served from the cache, with no signature.
	CacheHit CacheResult = "hit"
	// CacheMiss is a request that started a signature.
	CacheMiss CacheResult = "miss"
	// CacheShared is a request that waited for a signature another request
	// had started.
	CacheShared CacheResult = "shared"
)

// Trace receives an App's events, so a service builds its own spans and
// metrics while this package imports no tracing library. Each field may be
// nil. No argument carries the App JWT, a token or key material, and an
// error passed to a hook is the one the caller gets. A hook runs on the
// request's goroutine or the signature's, so it must not block.
//
// A start hook returns the context its step then runs on. A signature runs
// on the context JWTStart returned to the request that started it, so a span
// opened in JWTStart is the parent of the one SignStart opens, even when that
// request gives up before the signature ends. A request that joins a
// signature in flight, or finds the JWT cached, gets no sign events.
type Trace struct {
	// JWTStart runs when a request needs the App JWT: a call through
	// Transport, a lookup, a token exchange, or Prime.
	JWTStart func(ctx context.Context) context.Context
	// JWTDone runs when that request has the JWT or gave up, with the
	// context JWTStart returned, how the JWT was served and the error.
	JWTDone func(ctx context.Context, result CacheResult, err error)
	// SignStart runs before the Signer signs a new App JWT. The Signer
	// receives the context it returns.
	SignStart func(ctx context.Context) context.Context
	// SignDone runs after the Signer, with the context SignStart returned and
	// the error, which wraps ErrSign.
	SignDone func(ctx context.Context, err error)
}

// WithTrace reports the App's events to t. New copies t, so changing it
// afterwards changes nothing.
func WithTrace(t *Trace) Option {
	return func(s *settings) { s.trace = t }
}
