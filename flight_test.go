package ghkit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestFlight_ConcurrentCallersShareOneCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var f flight[int]
		var calls atomic.Int32
		release := make(chan struct{})
		fn := func(context.Context) (int, error) {
			calls.Add(1)
			<-release
			return 7, nil
		}

		const callers = 50
		got := make([]int, callers)
		errs := make([]error, callers)
		var wg sync.WaitGroup
		for i := range callers {
			wg.Go(func() { got[i], errs[i] = f.do(context.Background(), "k", "op", time.Minute, fn) })
		}
		// Every caller now waits on the one call in flight.
		synctest.Wait()
		close(release)
		wg.Wait()

		if n := calls.Load(); n != 1 {
			t.Fatalf("calls = %d, want 1 for %d concurrent callers", n, callers)
		}
		for i := range callers {
			if errs[i] != nil || got[i] != 7 {
				t.Fatalf("caller %d got %d, %v, want 7, nil", i, got[i], errs[i])
			}
		}
	})
}

func TestFlight_DistinctKeysRunDistinctCalls(t *testing.T) {
	var f flight[string]
	ctx := context.Background()
	a, _ := f.do(ctx, "a", "op", time.Minute, func(context.Context) (string, error) { return "a", nil })
	b, _ := f.do(ctx, "b", "op", time.Minute, func(context.Context) (string, error) { return "b", nil })
	if a != "a" || b != "b" {
		t.Fatalf("got %q and %q, want \"a\" and \"b\"", a, b)
	}
}

func TestFlight_RunTellsWhoStartedTheCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var f flight[int]
		release := make(chan struct{})
		fn := func(context.Context) (int, error) {
			<-release
			return 7, nil
		}

		const callers = 5
		started := make([]bool, callers)
		var wg sync.WaitGroup
		wg.Go(func() { _, started[0], _ = f.run(context.Background(), "k", "op", time.Minute, fn) })
		synctest.Wait()
		for i := 1; i < callers; i++ {
			wg.Go(func() { _, started[i], _ = f.run(context.Background(), "k", "op", time.Minute, fn) })
		}
		synctest.Wait()
		close(release)
		wg.Wait()

		want := []bool{true, false, false, false, false}
		for i := range callers {
			if started[i] != want[i] {
				t.Fatalf("started = %v, want %v: only the first caller starts the call", started, want)
			}
		}
		if _, again, _ := f.run(context.Background(), "k", "op", time.Minute, fn); !again {
			t.Fatal("a call after the first ended was not reported as started")
		}
	})
}

func TestFlight_ACallerThatGivesUpDoesNotCancelTheCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var f flight[int]
		release := make(chan struct{})
		var callErr error
		fn := func(ctx context.Context) (int, error) {
			<-release
			callErr = ctx.Err()
			return 7, nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		var firstErr, secondErr error
		var second int
		var wg sync.WaitGroup
		wg.Go(func() { _, firstErr = f.do(ctx, "k", "waiting", time.Minute, fn) })
		synctest.Wait()
		wg.Go(func() { second, secondErr = f.do(context.Background(), "k", "waiting", time.Minute, fn) })
		synctest.Wait()

		cancel()
		synctest.Wait()
		close(release)
		wg.Wait()

		if !errors.Is(firstErr, context.Canceled) {
			t.Errorf("first caller error = %v, want context.Canceled", firstErr)
		}
		if secondErr != nil || second != 7 {
			t.Errorf("second caller got %d, %v, want 7, nil", second, secondErr)
		}
		if callErr != nil {
			t.Errorf("the call's context ended with the first caller: %v", callErr)
		}
	})
}

func TestFlight_TimeoutBoundsTheCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var f flight[int]
		fn := func(ctx context.Context) (int, error) {
			<-ctx.Done()
			return 0, ctx.Err()
		}
		_, err := f.do(context.Background(), "k", "op", 10*time.Second, fn)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v, want context.DeadlineExceeded", err)
		}
	})
}
