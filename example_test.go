package githubauth_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/depthmark/githubauth"
)

// fakeGitHub returns a fresh App key, made here so no private key is kept
// in the repository, and the URL of a stand-in for api.github.com that
// answers the two calls the example makes. The server lives as long as the
// test binary.
func fakeGitHub() (pemBytes []byte, apiURL string) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatal(err)
	}
	pemBytes = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	answer := func(w http.ResponseWriter, status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orgs/depthmark/installation", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusOK, map[string]any{"id": 42, "account": map[string]string{"login": "depthmark"}})
	})
	mux.HandleFunc("POST /app/installations/42/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, http.StatusCreated, map[string]any{
			"token":                "ghs_example",
			"expires_at":           time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"permissions":          map[string]string{"contents": "read", "metadata": "read"},
			"repository_selection": "selected",
			"repositories":         []map[string]string{{"name": "githubauth"}},
		})
	})
	return pemBytes, httptest.NewServer(mux).URL
}

// The README shows the body of this example, from pemBytes to Println;
// TestREADME_ExampleIsExampleTest keeps the two identical.
func Example() {
	pemBytes, apiURL := fakeGitHub() // the App's private key, and the GitHub API
	ctx := context.Background()

	signer, err := githubauth.NewPEMSigner(pemBytes)
	if err != nil {
		log.Fatal(err)
	}
	// Build the App once and share it: it caches the App JWT and each token.
	app, err := githubauth.New(githubauth.AppID(12345), signer, githubauth.WithBaseURL(apiURL))
	if err != nil {
		log.Fatal(err)
	}

	inst, err := app.OrgInstallation(ctx, "depthmark")
	if err != nil {
		log.Fatal(err)
	}
	tok, err := app.InstallationToken(ctx, inst.ID, githubauth.TokenRequest{
		Permissions:  map[string]string{"contents": "read"},
		Repositories: []string{"githubauth"},
	})
	if err != nil {
		log.Fatal(err)
	}
	// Send tok.Value as "Authorization: Bearer <value>" until tok.ExpiresAt.
	fmt.Println(tok.Permissions, tok.Repositories)
	// Output: map[contents:read metadata:read] [githubauth]
}
