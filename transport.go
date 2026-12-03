package ghkit

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Prime makes sure the App holds a valid App JWT, signing one unless it is
// cached, so a service learns at startup that its key cannot sign rather
// than at its first call to GitHub. It returns only the error, which wraps
// ErrSign when the Signer failed: the JWT stays in the App. Nothing is sent
// to GitHub.
func (a *App) Prime(ctx context.Context) error {
	_, err := a.appJWT(ctx)
	return err
}

// Transport returns an http.RoundTripper that sends each request through
// base with the App JWT as its bearer credential, so a service calls GitHub
// as its App without ever holding the JWT. Wrap it in a client with a
// Timeout. A nil base is http.DefaultTransport.
//
// It attaches the JWT only to a request for the scheme and host of the
// App's base URL. A request for any other, a redirect there included, and a
// request that already carries an Authorization header fail with
// ErrInvalidRequest, and one whose JWT cannot be signed fails with ErrSign,
// all before anything is sent. The caller's request is never changed, and
// base receives the request's own context, not one a Trace hook returned.
//
// The JWT carries the App's full authority: a request through Transport can
// do whatever the App can, such as create a token with every permission the
// installation holds, so hand the client only to code that needs it. Place
// Transport outside an instrumenting transport, such as OpenTelemetry's, so
// the JWT's events and the HTTP request share the caller's span as parent.
func (a *App) Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	// New checked the base URL, so it parses.
	u, _ := url.Parse(a.baseURL)
	return &appTransport{app: a, base: base, scheme: u.Scheme, host: u.Host}
}

type appTransport struct {
	app    *App
	base   http.RoundTripper
	scheme string // of the App's base URL
	host   string // of the App's base URL, with its port when it names one
}

func (t *appTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.check(req); err != nil {
		closeBody(req)
		return nil, err
	}
	token, err := t.app.appJWT(req.Context())
	if err != nil {
		closeBody(req)
		return nil, err
	}
	out := req.Clone(req.Context())
	out.Header.Set("Authorization", "Bearer "+token)
	return t.base.RoundTrip(out)
}

// check refuses a request the App JWT must not reach. The host is compared
// as written, port included, so https://api.github.com:443 is refused for
// https://api.github.com: the check fails closed rather than normalise.
func (t *appTransport) check(req *http.Request) error {
	if req.URL == nil {
		return fmt.Errorf("%w: the request has no URL", ErrInvalidRequest)
	}
	if req.URL.Scheme != t.scheme || !strings.EqualFold(req.URL.Host, t.host) {
		return fmt.Errorf("%w: the App JWT goes to %s://%s only, not to %s",
			ErrInvalidRequest, t.scheme, t.host, quote(req.URL.Scheme+"://"+req.URL.Host))
	}
	// Header keys are canonical unless a caller wrote the map directly, and
	// Go sends a key as written, so compare each one.
	for name := range req.Header {
		if strings.EqualFold(name, "Authorization") {
			return fmt.Errorf("%w: the request already carries an Authorization header", ErrInvalidRequest)
		}
	}
	return nil
}

// closeBody closes the body of a request RoundTrip does not send, as the
// http.RoundTripper contract requires.
func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}
