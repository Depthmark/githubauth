package ghkit

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// closeRecorder is a request body that records whether it was closed.
type closeRecorder struct {
	io.Reader
	closed atomic.Bool
}

func (b *closeRecorder) Close() error {
	b.closed.Store(true)
	return nil
}

// countingServer counts the requests it receives, and answers 200.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var received atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &received
}

func get(t *testing.T, client *http.Client, url string, header http.Header) (*http.Request, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	for name, values := range header {
		req.Header[name] = values
	}
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d, want 200", url, resp.StatusCode)
		}
	}
	return req, err
}

func TestTransport_AttachesTheAppJWTForTheBaseURL(t *testing.T) {
	fake := newFakeGitHub(t)
	app, _ := newTestApp(t, fake.URL, testSigner(t))
	client := &http.Client{Transport: app.Transport(nil), Timeout: time.Minute}

	// The fake checks the bearer credential is an App JWT from the test key.
	req, err := get(t, client, fake.URL+"/orgs/depthmark/installation", nil)
	if err != nil {
		t.Fatalf("GET through Transport: %v", err)
	}
	if fake.lookups.Load() != 1 {
		t.Fatalf("lookups = %d, want 1", fake.lookups.Load())
	}
	if got := req.Header.Get("Authorization"); got != "" {
		t.Fatalf("the caller's request now carries Authorization %q; want it unchanged", got)
	}
}

// TestTransport_RefusesWhatTheJWTMustNotReach sends requests the App JWT
// must not reach, and checks each fails with ErrInvalidRequest, reaches no
// server, and has its body closed.
func TestTransport_RefusesWhatTheJWTMustNotReach(t *testing.T) {
	other, otherReceived := countingServer(t)
	base, baseReceived := countingServer(t)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/app", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	tests := []struct {
		name    string
		baseURL string
		url     string
		header  http.Header
	}{
		{name: "another host", baseURL: base.URL, url: other.URL + "/app"},
		{name: "another scheme", baseURL: base.URL, url: strings.Replace(base.URL, "http://", "https://", 1) + "/app"},
		{name: "a redirect to another host", baseURL: redirector.URL, url: redirector.URL + "/app"},
		{name: "an Authorization header", baseURL: base.URL, url: base.URL + "/app", header: http.Header{"Authorization": {"Bearer ghs_caller"}}},
		{name: "an Authorization header written lower case", baseURL: base.URL, url: base.URL + "/app", header: http.Header{"authorization": {"token ghs_caller"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			otherBefore, baseBefore := otherReceived.Load(), baseReceived.Load()
			app, _ := newTestApp(t, tt.baseURL, testSigner(t))
			client := &http.Client{Transport: app.Transport(nil), Timeout: time.Minute}

			_, err := get(t, client, tt.url, tt.header)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v, want ErrInvalidRequest", err)
			}
			assertNoSecret(t, err, nil)
			if otherReceived.Load() != otherBefore || baseReceived.Load() != baseBefore {
				t.Fatal("a refused request reached a server")
			}
		})
	}

	t.Run("the body of a refused request is closed", func(t *testing.T) {
		app, _ := newTestApp(t, base.URL, testSigner(t))
		body := &closeRecorder{Reader: strings.NewReader("{}")}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, other.URL+"/app", body)
		if err != nil {
			t.Fatalf("building the request: %v", err)
		}
		if _, err := app.Transport(nil).RoundTrip(req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("error = %v, want ErrInvalidRequest", err)
		}
		if !body.closed.Load() {
			t.Fatal("RoundTrip left the body of a refused request open")
		}
	})
}

func TestTransport_SignerErrorSendsNothing(t *testing.T) {
	cause := errors.New("vault unreachable")
	app, _ := newTestApp(t, "https://api.github.com", &countingSigner{inner: testSigner(t), err: cause})
	var sent atomic.Int32
	base := roundTripperFunc(func(*http.Request) (*http.Response, error) {
		sent.Add(1)
		return nil, errors.New("unreachable")
	})
	body := &closeRecorder{Reader: strings.NewReader("{}")}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://api.github.com/app/installations/42/access_tokens", body)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}

	_, err = app.Transport(base).RoundTrip(req)
	if !errors.Is(err, ErrSign) || !errors.Is(err, cause) {
		t.Fatalf("error = %v, want ErrSign wrapping the signer's error", err)
	}
	assertNoSecret(t, err, testKeyPEM(t))
	if sent.Load() != 0 {
		t.Fatal("the request was sent without an App JWT")
	}
	if !body.closed.Load() {
		t.Fatal("RoundTrip left the body open")
	}
	if err := app.Prime(context.Background()); !errors.Is(err, ErrSign) {
		t.Fatalf("Prime error = %v, want ErrSign", err)
	}
}

type requestKey struct{}

type hookKey struct{}

// TestTransport_BaseGetsTheRequestsOwnContext checks that the context a
// Trace hook returns stays with the JWT's events: base sees the request's
// own, so an instrumenting base parents its span on the caller's span.
func TestTransport_BaseGetsTheRequestsOwnContext(t *testing.T) {
	trace := &Trace{
		JWTStart: func(ctx context.Context) context.Context { return context.WithValue(ctx, hookKey{}, "jwt span") },
	}
	app, _ := newTestApp(t, "https://api.github.com", testSigner(t), WithTrace(trace))
	var sawRequest, sawHook any
	base := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		sawRequest, sawHook = r.Context().Value(requestKey{}), r.Context().Value(hookKey{})
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	ctx := context.WithValue(context.Background(), requestKey{}, "caller span")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/app", nil)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	if _, err := app.Transport(base).RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if sawRequest != "caller span" || sawHook != nil {
		t.Fatalf("base saw request value %v and hook value %v; want the request's own context", sawRequest, sawHook)
	}
}

// TestTransport_SendsTheGitHubSTSGolden checks that, with a 10-minute
// lifetime and the fixed clock, the JWT a request carries is the one
// github-sts signed at ebfc6f0 (see TestAppJWT_EqualsTheGitHubSTSGolden).
func TestTransport_SendsTheGitHubSTSGolden(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "app-jwt-signing-input.golden"))
	if err != nil {
		t.Fatalf("reading the golden signing input: %v", err)
	}
	signer := testSigner(t)
	app, _ := newTestApp(t, "https://api.github.com", signer, WithJWTLifetime(10*time.Minute))
	var sent string
	base := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		sent, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: r}, nil
	})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://api.github.com/app", nil)
	if err != nil {
		t.Fatalf("building the request: %v", err)
	}
	if _, err := app.Transport(base).RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	input := sent[:max(strings.LastIndexByte(sent, '.'), 0)]
	if want := strings.TrimSpace(string(golden)); input != want {
		t.Fatalf("the JWT's header and claims differ from github-sts's\n got: %s\nwant: %s", input, want)
	}
	if _, err := verifyJWT(&signer.key.PublicKey, sent); err != nil {
		t.Fatalf("verifyJWT: %v", err)
	}
}
