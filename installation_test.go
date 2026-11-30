package githubauth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

type lookupFunc func(app *App, ctx context.Context) (Installation, error)

func TestInstallation_Found(t *testing.T) {
	tests := []struct {
		name        string
		lookup      lookupFunc
		wantPath    string
		wantAccount string
	}{
		{name: "organization", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.OrgInstallation(ctx, "depthmark") },
			wantPath: "/orgs/depthmark/installation", wantAccount: "depthmark"},
		{name: "repository", lookup: func(a *App, ctx context.Context) (Installation, error) {
			return a.RepoInstallation(ctx, "depthmark", "githubauth")
		}, wantPath: "/repos/depthmark/githubauth/installation", wantAccount: "depthmark"},
		{name: "user", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.UserInstallation(ctx, "mona_octo") },
			wantPath: "/users/mona_octo/installation", wantAccount: "mona_octo"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			app, _ := newTestApp(t, gh.URL, testSigner(t))

			inst, err := tt.lookup(app, context.Background())
			if err != nil {
				t.Fatalf("lookup: %v", err)
			}
			if inst.ID != 42 || inst.Account != tt.wantAccount || inst.RepositorySelection != "all" {
				t.Errorf("got %+v, want ID 42, account %q, selection \"all\"", inst, tt.wantAccount)
			}
			if inst.Permissions["contents"] != "write" {
				t.Errorf("permissions = %v, want the installation's", inst.Permissions)
			}
			if paths := gh.requestedPaths(); len(paths) != 1 || paths[0] != tt.wantPath {
				t.Errorf("paths = %v, want [%s]", paths, tt.wantPath)
			}
		})
	}
}

func TestInstallation_GitHubRefusals(t *testing.T) {
	keyPEM := testKeyPEM(t)
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusInternalServerError} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.lookupStatus = status
			app, _ := newTestApp(t, gh.URL, testSigner(t))

			inst, err := app.OrgInstallation(context.Background(), "depthmark")
			apiErr := errorAs[*APIError](t, err)
			if apiErr.StatusCode != status {
				t.Errorf("status = %d, want %d", apiErr.StatusCode, status)
			}
			if !strings.Contains(apiErr.Message, "[redacted]") {
				t.Errorf("message = %q, want the echoed credential redacted", apiErr.Message)
			}
			if inst.ID != 0 {
				t.Errorf("got installation %d with the error", inst.ID)
			}
			assertNoSecret(t, err, keyPEM)
		})
	}
}

func TestInstallation_InvalidNamesAreRefusedBeforeGitHub(t *testing.T) {
	tests := []struct {
		name   string
		lookup lookupFunc
	}{
		{name: "empty organization", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.OrgInstallation(ctx, "") }},
		{name: "organization with a slash", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.OrgInstallation(ctx, "a/b") }},
		{name: "organization starting with a hyphen", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.OrgInstallation(ctx, "-acme") }},
		{name: "organization of 101 characters", lookup: func(a *App, ctx context.Context) (Installation, error) {
			return a.OrgInstallation(ctx, strings.Repeat("a", 101))
		}},
		{name: "user with a dot", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.UserInstallation(ctx, "..") }},
		{name: "owner with a query", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.RepoInstallation(ctx, "a?x=1", "r") }},
		{name: "repository \".\"", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.RepoInstallation(ctx, "acme", ".") }},
		{name: "repository \"..\"", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.RepoInstallation(ctx, "acme", "..") }},
		{name: "repository with a slash", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.RepoInstallation(ctx, "acme", "a/b") }},
		{name: "empty repository", lookup: func(a *App, ctx context.Context) (Installation, error) { return a.RepoInstallation(ctx, "acme", "") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			app, _ := newTestApp(t, gh.URL, testSigner(t))

			_, err := tt.lookup(app, context.Background())
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v, want ErrInvalidRequest", err)
			}
			if n := gh.lookups.Load(); n != 0 {
				t.Fatalf("GitHub received %d lookups, want 0", n)
			}
		})
	}
}

func TestInstallation_SignerErrorSendsNothing(t *testing.T) {
	gh := newFakeGitHub(t)
	app, _ := newTestApp(t, gh.URL, &countingSigner{err: errors.New("vault unreachable")})

	_, err := app.OrgInstallation(context.Background(), "depthmark")
	if !errors.Is(err, ErrSign) {
		t.Fatalf("error = %v, want ErrSign", err)
	}
	if n := gh.lookups.Load(); n != 0 {
		t.Fatalf("GitHub received %d lookups, want 0", n)
	}
}

func TestInstallation_AnswerWithoutAnIDIsRefused(t *testing.T) {
	srv := newJSONServer(t, http.StatusOK, `{"account":{"login":"depthmark"}}`)
	app, _ := newTestApp(t, srv, testSigner(t))

	inst, err := app.OrgInstallation(context.Background(), "depthmark")
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("error = %v, want ErrUnexpectedResponse", err)
	}
	if inst.ID != 0 {
		t.Fatalf("got installation %d with the error", inst.ID)
	}
}
