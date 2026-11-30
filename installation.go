package githubauth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
)

var (
	// loginPattern allows a GitHub login: letters, digits and hyphens, plus
	// the underscore of an Enterprise Managed User ("mona_octo").
	loginPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)

	// repoPattern allows the characters GitHub keeps in a repository name.
	repoPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// Installation is the App's installation on an organization or a user.
type Installation struct {
	// ID is what InstallationToken takes. It stays the same for as long as
	// the App stays installed, so a caller can look it up once.
	ID int64
	// Account is the login of the organization or the user.
	Account string
	// Permissions is what the installation holds, the ceiling of every
	// token it grants.
	Permissions map[string]string
	// RepositorySelection is "all" or "selected".
	RepositorySelection string
}

// OrgInstallation returns the App's installation on organization org.
func (a *App) OrgInstallation(ctx context.Context, org string) (Installation, error) {
	if !loginPattern.MatchString(org) {
		return Installation{}, fmt.Errorf("%w: organization %s must match %s", ErrInvalidRequest, quote(org), loginPattern)
	}
	return a.installation(ctx, "looking up the installation on organization "+quote(org),
		"/orgs/"+url.PathEscape(org)+"/installation")
}

// RepoInstallation returns the App's installation that reaches repository
// owner/repo.
func (a *App) RepoInstallation(ctx context.Context, owner, repo string) (Installation, error) {
	if !loginPattern.MatchString(owner) {
		return Installation{}, fmt.Errorf("%w: owner %s must match %s", ErrInvalidRequest, quote(owner), loginPattern)
	}
	if err := checkRepoName(repo); err != nil {
		return Installation{}, err
	}
	return a.installation(ctx, "looking up the installation on repository "+quote(owner+"/"+repo),
		"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+"/installation")
}

// UserInstallation returns the App's installation on the account of user.
func (a *App) UserInstallation(ctx context.Context, user string) (Installation, error) {
	if !loginPattern.MatchString(user) {
		return Installation{}, fmt.Errorf("%w: user %s must match %s", ErrInvalidRequest, quote(user), loginPattern)
	}
	return a.installation(ctx, "looking up the installation on user "+quote(user),
		"/users/"+url.PathEscape(user)+"/installation")
}

func (a *App) installation(ctx context.Context, op, path string) (Installation, error) {
	appJWT, err := a.appJWT(ctx)
	if err != nil {
		return Installation{}, fmt.Errorf("%s: %w", op, err)
	}
	var answer struct {
		ID      int64 `json:"id"`
		Account struct {
			Login string `json:"login"`
		} `json:"account"`
		Permissions         map[string]string `json:"permissions"`
		RepositorySelection string            `json:"repository_selection"`
	}
	if err := a.call(ctx, op, http.MethodGet, path, appJWT, nil, http.StatusOK, &answer); err != nil {
		return Installation{}, err
	}
	if answer.ID <= 0 {
		return Installation{}, fmt.Errorf("%w: %s: the answer has no installation ID", ErrUnexpectedResponse, op)
	}
	return Installation{
		ID:                  answer.ID,
		Account:             answer.Account.Login,
		Permissions:         answer.Permissions,
		RepositorySelection: answer.RepositorySelection,
	}, nil
}

func checkRepoName(name string) error {
	if !repoPattern.MatchString(name) || name == "." || name == ".." {
		return fmt.Errorf("%w: repository %s must match %s, and not be \".\" or \"..\"", ErrInvalidRequest, quote(name), repoPattern)
	}
	return nil
}
