package ghkit

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

const (
	// defaultJWTLifetime keeps a minute between exp and GitHub's 10-minute
	// cap, so a JWT signed by a host whose clock runs ahead is still valid.
	defaultJWTLifetime = 9 * time.Minute

	// maxJWTLifetime is the longest exp GitHub accepts.
	maxJWTLifetime = 10 * time.Minute

	// jwtBackdate moves iat into the past to absorb clock drift between this
	// host and GitHub, as GitHub's documentation recommends.
	jwtBackdate = 60 * time.Second

	// jwtRefreshMargin is how long before exp a cached JWT is replaced, so a
	// request that carries it still reaches GitHub before it expires.
	jwtRefreshMargin = time.Minute

	// signTimeout bounds one signature, whoever waits for it. A vault answers
	// in tens of milliseconds; this matters only when it does not.
	signTimeout = 10 * time.Second
)

// jwtHeader is the header golang-jwt writes for RS256, its keys sorted as
// encoding/json writes a map.
var jwtHeader = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))

// jwtClaims lists its fields in sorted order, the order golang-jwt's
// MapClaims marshal to, so a token equals github-sts's byte for byte.
type jwtClaims struct {
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
	Iss string `json:"iss"`
}

type cachedJWT struct {
	token     string
	refreshAt time.Time
}

// flightJWT is what one call of the JWT flight returns: the JWT, and
// whether the call had it signed or found it cached after all.
type flightJWT struct {
	token  string
	signed bool
}

// appJWT returns a valid App JWT, from the cache or newly signed. One
// signature serves every caller that arrives while it is in flight, so a
// vault sees one request however many callers need the JWT. It reports
// each request to the Trace, whose JWTStart context the signature runs on
// when this request starts it.
func (a *App) appJWT(ctx context.Context) (token string, err error) {
	if a.trace.JWTStart != nil {
		ctx = a.trace.JWTStart(ctx)
	}
	result := CacheHit
	if a.trace.JWTDone != nil {
		defer func() { a.trace.JWTDone(ctx, result, err) }()
	}

	if token, ok := a.cachedJWT(); ok {
		return token, nil
	}
	got, started, err := a.jwtFlight.run(ctx, "", "waiting for the App JWT", signTimeout, func(ctx context.Context) (flightJWT, error) {
		if token, ok := a.cachedJWT(); ok {
			return flightJWT{token: token}, nil
		}
		token, err := a.signJWT(ctx)
		return flightJWT{token: token, signed: true}, err
	})
	switch {
	case err == nil && !got.signed:
		// The call found the JWT another call had just cached.
	case started:
		result = CacheMiss
	default:
		result = CacheShared
	}
	return got.token, err
}

func (a *App) cachedJWT() (string, bool) {
	a.jwtMu.Lock()
	defer a.jwtMu.Unlock()
	if a.jwt.token != "" && a.now().Before(a.jwt.refreshAt) {
		return a.jwt.token, true
	}
	return "", false
}

// signJWT builds the App JWT, has the signer sign it and caches it. It
// reports the signature to the Trace, whose SignStart context the signer
// receives.
func (a *App) signJWT(ctx context.Context) (string, error) {
	now := a.now()
	exp := now.Add(a.jwtLifetime)
	claims, err := json.Marshal(jwtClaims{
		Exp: exp.Unix(),
		Iat: now.Add(-jwtBackdate).Unix(),
		Iss: a.iss,
	})
	if err != nil {
		return "", fmt.Errorf("%w: encoding the claims: %w", ErrSign, err)
	}
	signingInput := jwtHeader + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	if a.trace.SignStart != nil {
		ctx = a.trace.SignStart(ctx)
	}
	sig, err := a.signer.SignRS256(ctx, digest[:])
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrSign, err)
	}
	if a.trace.SignDone != nil {
		a.trace.SignDone(ctx, err)
	}
	if err != nil {
		return "", err
	}

	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	a.jwtMu.Lock()
	a.jwt = cachedJWT{token: token, refreshAt: exp.Add(-jwtRefreshMargin)}
	a.jwtMu.Unlock()
	return token, nil
}
