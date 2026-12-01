package githubauth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppJWT_Claims(t *testing.T) {
	signer := testSigner(t)
	tests := []struct {
		name    string
		issuer  Issuer
		wantIss string
	}{
		{name: "App ID", issuer: AppID(12345), wantIss: "12345"},
		{name: "client ID", issuer: ClientID("Iv23liAbCdEf0123"), wantIss: "Iv23liAbCdEf0123"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app, err := New(tt.issuer, signer)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			app.now = func() time.Time { return testNow }

			token, err := app.appJWT(context.Background())
			if err != nil {
				t.Fatalf("appJWT: %v", err)
			}
			claims, err := verifyJWT(&signer.key.PublicKey, token)
			if err != nil {
				t.Fatalf("verifyJWT: %v", err)
			}
			if want := testNow.Add(-60 * time.Second).Unix(); claims.Iat != want {
				t.Errorf("iat = %d, want %d (60 seconds back)", claims.Iat, want)
			}
			if want := testNow.Add(9 * time.Minute).Unix(); claims.Exp != want {
				t.Errorf("exp = %d, want %d (9 minutes ahead)", claims.Exp, want)
			}
			if claims.Iss != tt.wantIss {
				t.Errorf("iss = %q, want %q", claims.Iss, tt.wantIss)
			}
		})
	}
}

// testdata/app-jwt-signing-input.golden is the header and claims of the App
// JWT that github-sts AppCredentialSource signed at ebfc6f0
// (internal/github/app_credential.go) for App ID 12345 with its clock at
// testNow: a test added to a copy of that commit called appJWT and wrote
// the token. The test key is made at each run, so the signature cannot be
// a golden. Only one PKCS #1 v1.5 signature verifies for a key and an
// input, so one that verifies is the one github-sts makes with that key.
func TestAppJWT_EqualsTheGitHubSTSGolden(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "app-jwt-signing-input.golden"))
	if err != nil {
		t.Fatalf("reading the golden signing input: %v", err)
	}
	signer := testSigner(t)
	app, err := New(AppID(12345), signer, WithJWTLifetime(10*time.Minute))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	app.now = func() time.Time { return testNow }

	got, err := app.appJWT(context.Background())
	if err != nil {
		t.Fatalf("appJWT: %v", err)
	}
	input := got[:max(strings.LastIndexByte(got, '.'), 0)]
	if want := strings.TrimSpace(string(golden)); input != want {
		t.Fatalf("App JWT header and claims differ from github-sts's\n got: %s\nwant: %s", input, want)
	}
	if _, err := verifyJWT(&signer.key.PublicKey, got); err != nil {
		t.Fatalf("verifyJWT: %v", err)
	}
}

func TestAppJWT_ReusedUntilAMinuteBeforeExp(t *testing.T) {
	signer := &countingSigner{inner: testSigner(t)}
	app, clock := newTestApp(t, DefaultBaseURL, signer)
	ctx := context.Background()

	first, err := app.appJWT(ctx)
	if err != nil {
		t.Fatalf("appJWT: %v", err)
	}
	// The default lifetime is 9 minutes, so the JWT is replaced at 8.
	clock.set(testNow.Add(8*time.Minute - time.Second))
	again, err := app.appJWT(ctx)
	if err != nil {
		t.Fatalf("appJWT: %v", err)
	}
	if again != first || signer.calls.Load() != 1 {
		t.Fatalf("signatures = %d, want 1 and the same JWT before the refresh", signer.calls.Load())
	}

	clock.set(testNow.Add(8 * time.Minute))
	fresh, err := app.appJWT(ctx)
	if err != nil {
		t.Fatalf("appJWT: %v", err)
	}
	if fresh == first || signer.calls.Load() != 2 {
		t.Fatalf("signatures = %d, want 2 and a new JWT at the refresh", signer.calls.Load())
	}
}

func TestAppJWT_SignerErrorIsNotCached(t *testing.T) {
	cause := errors.New("vault unreachable")
	signer := &countingSigner{inner: testSigner(t), err: cause}
	app, _ := newTestApp(t, DefaultBaseURL, signer)

	for i := range 2 {
		token, err := app.appJWT(context.Background())
		if !errors.Is(err, ErrSign) || !errors.Is(err, cause) {
			t.Fatalf("call %d: error = %v, want ErrSign wrapping the signer's error", i, err)
		}
		if token != "" {
			t.Fatalf("call %d: got a JWT with the error", i)
		}
	}
	if got := signer.calls.Load(); got != 2 {
		t.Fatalf("signatures = %d, want 2: a failure must not be cached", got)
	}
}
