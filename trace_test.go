package ghkit

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// traceRecorder records a Trace's events, and every argument a hook gets,
// formatted with %v and %+v.
type traceRecorder struct {
	mu         sync.Mutex
	results    []CacheResult // guarded by mu
	jwtErrs    []error       // guarded by mu
	signStarts int           // guarded by mu
	signErrs   []error       // guarded by mu
	printed    []string      // guarded by mu
}

func (r *traceRecorder) trace() *Trace {
	return &Trace{
		JWTStart: func(ctx context.Context) context.Context {
			r.print(ctx)
			return ctx
		},
		JWTDone: func(ctx context.Context, result CacheResult, err error) {
			r.mu.Lock()
			r.results = append(r.results, result)
			r.jwtErrs = append(r.jwtErrs, err)
			r.mu.Unlock()
			r.print(ctx, result, err)
		},
		SignStart: func(ctx context.Context) context.Context {
			r.mu.Lock()
			r.signStarts++
			r.mu.Unlock()
			r.print(ctx)
			return ctx
		},
		SignDone: func(ctx context.Context, err error) {
			r.mu.Lock()
			r.signErrs = append(r.signErrs, err)
			r.mu.Unlock()
			r.print(ctx, err)
		},
	}
}

func (r *traceRecorder) print(args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range args {
		r.printed = append(r.printed, fmt.Sprintf("%v", a), fmt.Sprintf("%+v", a))
	}
}

// count returns how many JWT requests ended with result, and how many
// signatures started and ended.
func (r *traceRecorder) count(result CacheResult) (requests, signStarts, signDones int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, got := range r.results {
		if got == result {
			requests++
		}
	}
	return requests, r.signStarts, len(r.signErrs)
}

func TestTrace_ConcurrentRequestsShareOneSignature(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rec := &traceRecorder{}
		signer := &countingSigner{inner: testSigner(t), release: make(chan struct{})}
		app, _ := newTestApp(t, DefaultBaseURL, signer, WithTrace(rec.trace()))

		const callers = 50
		errs := make([]error, callers)
		var wg sync.WaitGroup
		for i := range callers {
			wg.Go(func() { errs[i] = app.Prime(context.Background()) })
		}
		// Every request now waits on the one signature in flight.
		synctest.Wait()
		close(signer.release)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("request %d: %v", i, err)
			}
		}
		misses, signStarts, signDones := rec.count(CacheMiss)
		shared, _, _ := rec.count(CacheShared)
		if misses != 1 || shared != callers-1 || signStarts != 1 || signDones != 1 {
			t.Fatalf("miss = %d, shared = %d, sign events = %d and %d; want 1, %d, 1 and 1", misses, shared, signStarts, signDones, callers-1)
		}

		if err := app.Prime(context.Background()); err != nil {
			t.Fatalf("a later request: %v", err)
		}
		hits, signStarts, _ := rec.count(CacheHit)
		if hits != 1 || signStarts != 1 || signer.calls.Load() != 1 {
			t.Fatalf("hit = %d, sign starts = %d, signatures = %d; want 1, 1 and 1", hits, signStarts, signer.calls.Load())
		}
	})
}

type spanKey struct{}

// contextSigner records what the context it signs on carries.
type contextSigner struct {
	inner   Signer
	release chan struct{}

	mu   sync.Mutex
	span any   // guarded by mu
	err  error // guarded by mu
}

func (s *contextSigner) SignRS256(ctx context.Context, digest []byte) ([]byte, error) {
	<-s.release
	s.mu.Lock()
	s.span, s.err = ctx.Value(spanKey{}), ctx.Err()
	s.mu.Unlock()
	return s.inner.SignRS256(ctx, digest)
}

// TestTrace_TheSignatureRunsOnTheStartingRequestsContext gives up the
// request that started a signature while a second one waits on it, and
// checks that the signature still runs, under the first request's span.
func TestTrace_TheSignatureRunsOnTheStartingRequestsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var signStartSpan any
		var mu sync.Mutex
		var results []CacheResult
		trace := &Trace{
			JWTStart: func(ctx context.Context) context.Context {
				return context.WithValue(ctx, spanKey{}, ctx.Value(requestKey{}))
			},
			JWTDone: func(_ context.Context, result CacheResult, _ error) {
				mu.Lock()
				results = append(results, result)
				mu.Unlock()
			},
			SignStart: func(ctx context.Context) context.Context {
				signStartSpan = ctx.Value(spanKey{})
				return ctx
			},
		}
		signer := &contextSigner{inner: testSigner(t), release: make(chan struct{})}
		app, _ := newTestApp(t, DefaultBaseURL, signer, WithTrace(trace))

		first, cancel := context.WithCancel(context.WithValue(context.Background(), requestKey{}, "first"))
		var firstErr, secondErr error
		var wg sync.WaitGroup
		wg.Go(func() { firstErr = app.Prime(first) })
		synctest.Wait()
		wg.Go(func() { secondErr = app.Prime(context.WithValue(context.Background(), requestKey{}, "second")) })
		synctest.Wait()
		cancel()
		synctest.Wait()
		close(signer.release)
		wg.Wait()

		if !errors.Is(firstErr, context.Canceled) || secondErr != nil {
			t.Fatalf("errors = %v and %v, want context.Canceled and nil", firstErr, secondErr)
		}
		if signStartSpan != "first" || signer.span != "first" || signer.err != nil {
			t.Fatalf("SignStart saw %v, the signer saw %v and %v; want the first request's span and a live context", signStartSpan, signer.span, signer.err)
		}
		if len(results) != 2 || results[0] != CacheMiss || results[1] != CacheShared {
			t.Fatalf("results = %v, want [miss shared]", results)
		}
	})
}

func TestTrace_SignerErrorReachesTheHooks(t *testing.T) {
	cause := errors.New("vault unreachable")
	rec := &traceRecorder{}
	app, _ := newTestApp(t, DefaultBaseURL, &countingSigner{inner: testSigner(t), err: cause}, WithTrace(rec.trace()))

	err := app.Prime(context.Background())
	if !errors.Is(err, ErrSign) {
		t.Fatalf("Prime error = %v, want ErrSign", err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.signErrs) != 1 || !errors.Is(rec.signErrs[0], ErrSign) || !errors.Is(rec.signErrs[0], cause) {
		t.Fatalf("SignDone errors = %v, want one wrapping ErrSign and the cause", rec.signErrs)
	}
	if len(rec.jwtErrs) != 1 || !errors.Is(rec.jwtErrs[0], ErrSign) || rec.results[0] != CacheMiss {
		t.Fatalf("JWTDone got %v and %v, want miss and ErrSign", rec.results, rec.jwtErrs)
	}
}

// TestTrace_HookArgumentsHoldNoSecret runs a call through Transport, a
// token exchange and a failed signature, and searches every argument the
// hooks got for a JWT, a token or key material.
func TestTrace_HookArgumentsHoldNoSecret(t *testing.T) {
	rec := &traceRecorder{}
	fake := newFakeGitHub(t)
	app, _ := newTestApp(t, fake.URL, testSigner(t), WithTrace(rec.trace()))

	client := &http.Client{Transport: app.Transport(nil), Timeout: time.Minute}
	if _, err := get(t, client, fake.URL+"/orgs/depthmark/installation", nil); err != nil {
		t.Fatalf("GET through Transport: %v", err)
	}
	if _, err := app.InstallationToken(context.Background(), 42, readContents()); err != nil {
		t.Fatalf("InstallationToken: %v", err)
	}
	failing, _ := newTestApp(t, fake.URL, &countingSigner{inner: testSigner(t), err: errors.New("vault unreachable")}, WithTrace(rec.trace()))
	_ = failing.Prime(context.Background())

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.printed) == 0 {
		t.Fatal("the hooks recorded nothing")
	}
	for _, text := range rec.printed {
		for _, probe := range []string{"eyJ", "ghs_", "PRIVATE KEY", "-----BEGIN"} {
			if strings.Contains(text, probe) {
				t.Fatalf("a hook argument holds %q: %s", probe, text)
			}
		}
	}
}

func TestWithTrace_NewCopiesTheTrace(t *testing.T) {
	var calls int
	trace := &Trace{JWTDone: func(context.Context, CacheResult, error) { calls++ }}
	app, _ := newTestApp(t, DefaultBaseURL, testSigner(t), WithTrace(trace))
	trace.JWTDone = nil

	if err := app.Prime(context.Background()); err != nil {
		t.Fatalf("Prime: %v", err)
	}
	if calls != 1 {
		t.Fatalf("JWTDone calls = %d, want 1: the App must keep the Trace it was built with", calls)
	}
}

func TestWithTrace_NilTraceAndFieldsAreSkipped(t *testing.T) {
	for name, trace := range map[string]*Trace{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			app, _ := newTestApp(t, DefaultBaseURL, testSigner(t), WithTrace(trace))
			if err := app.Prime(context.Background()); err != nil {
				t.Fatalf("Prime: %v", err)
			}
		})
	}
}
