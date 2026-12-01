package githubauth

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

// appJWT returns a valid App JWT, from the cache or newly signed. One
// signature serves every caller that arrives while it is in flight, so a
// vault sees one request however many callers need the JWT.
func (a *App) appJWT(ctx context.Context) (string, error) {
	if token, ok := a.cachedJWT(); ok {
		return token, nil
	}
	return a.jwtFlight.do(ctx, "", "waiting for the App JWT", signTimeout, func(ctx context.Context) (string, error) {
		if token, ok := a.cachedJWT(); ok {
			return token, nil
		}
		return a.signJWT(ctx)
	})
}

func (a *App) cachedJWT() (string, bool) {
	a.jwtMu.Lock()
	defer a.jwtMu.Unlock()
	if a.jwt.token != "" && a.now().Before(a.jwt.refreshAt) {
		return a.jwt.token, true
	}
	return "", false
}

// signJWT builds the App JWT, has the signer sign it and caches it.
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
	sig, err := a.signer.SignRS256(ctx, digest[:])
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSign, err)
	}

	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	a.jwtMu.Lock()
	a.jwt = cachedJWT{token: token, refreshAt: exp.Add(-jwtRefreshMargin)}
	a.jwtMu.Unlock()
	return token, nil
}
