package ghkit

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// flight collapses concurrent calls for one key into one, as singleflight
// does, which lives outside the standard library. The first
// caller starts fn; every caller that arrives while it runs waits for the
// same result.
type flight[T any] struct {
	mu    sync.Mutex
	calls map[string]*call[T] // guarded by mu
}

type call[T any] struct {
	done chan struct{}
	val  T
	err  error
}

// do returns fn's result for key. fn runs detached from the callers'
// cancellation, so one caller that gives up does not fail the others
// waiting on it; timeout bounds it instead, and each caller still stops
// waiting when its own context ends, with an error that names op.
func (f *flight[T]) do(ctx context.Context, key, op string, timeout time.Duration, fn func(context.Context) (T, error)) (T, error) {
	val, _, err := f.run(ctx, key, op, timeout, fn)
	return val, err
}

// run is do, and also says whether this caller started fn or joined a call
// another caller had started. fn runs on ctx's values, so whatever the
// starting caller carries, such as its span, reaches fn.
func (f *flight[T]) run(ctx context.Context, key, op string, timeout time.Duration, fn func(context.Context) (T, error)) (val T, started bool, err error) {
	f.mu.Lock()
	c, ok := f.calls[key]
	if !ok {
		if f.calls == nil {
			f.calls = make(map[string]*call[T])
		}
		c = &call[T]{done: make(chan struct{})}
		f.calls[key] = c
		started = true
		runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		// The goroutine ends when fn does, which timeout bounds.
		go func() {
			defer cancel()
			c.val, c.err = fn(runCtx)
			f.mu.Lock()
			delete(f.calls, key)
			f.mu.Unlock()
			close(c.done)
		}()
	}
	f.mu.Unlock()

	select {
	case <-c.done:
		return c.val, started, c.err
	case <-ctx.Done():
		var zero T
		return zero, started, fmt.Errorf("%s: %w", op, ctx.Err())
	}
}
