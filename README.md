# go-ghkit

Authenticate a Go service as a GitHub App: sign the App JWT with a PEM or any `Signer`, and get a cached installation token narrowed to the permissions and repositories you ask for. The module imports the standard library only.

```sh
go get github.com/depthmark/go-ghkit
```

Formerly `github.com/depthmark/githubauth`, whose `v0.1.0` stays at that path. Versions before v1 may change the API in a minor release.

## Get a token

```go
pemBytes, apiURL := fakeGitHub() // the App's private key, and the GitHub API
ctx := context.Background()

signer, err := ghkit.NewPEMSigner(pemBytes)
if err != nil {
	log.Fatal(err)
}
// Build the App once and share it: it caches the App JWT and each token.
app, err := ghkit.New(ghkit.AppID(12345), signer, ghkit.WithBaseURL(apiURL))
if err != nil {
	log.Fatal(err)
}

inst, err := app.OrgInstallation(ctx, "depthmark")
if err != nil {
	log.Fatal(err)
}
tok, err := app.InstallationToken(ctx, inst.ID, ghkit.TokenRequest{
	Permissions:  map[string]string{"contents": "read"},
	Repositories: []string{"go-ghkit"},
})
if err != nil {
	log.Fatal(err)
}
// Send tok.Value as "Authorization: Bearer <value>" until tok.ExpiresAt.
fmt.Println(tok.Permissions, tok.Repositories)
```

This is `Example` in [`example_test.go`](example_test.go), run by `go test`. Leave `WithBaseURL` out for github.com; on GitHub Enterprise Server, pass `https://HOST/api/v3`. To keep the key in Azure Key Vault, use [`go-ghkit/azure`](azure/README.md); for another vault, implement `Signer`.

## What it guarantees

| You get | Or an error, and no token |
| --- | --- |
| An App JWT with `iat` 60 seconds back and `exp` 9 minutes ahead, signed once for every caller until a minute before `exp` | `ErrSign` when the signer fails; nothing reaches GitHub |
| A token for each installation, permissions and repositories, reused until 10 minutes before `ExpiresAt`, one request for concurrent callers | `*APIError` when GitHub answers 401, 403, 404 or 422 |
| `Token.Permissions` and `Token.Repositories` as GitHub granted them | `ErrWiderGrant` for a grant beyond the request, apart from `metadata: read`; the token is revoked |
| Errors, and printed or logged tokens, without a JWT, a token value or the key | `ErrInvalidKey`, `ErrInvalidConfig` or `ErrInvalidRequest` before anything is sent |

## Verify a webhook delivery

Use [`go-ghkit/webhook`](webhook/README.md) instead of go-github's `ValidatePayload`. It accepts `X-Hub-Signature-256` only, against the current and the next secret, over a body capped at a size you name, and it refuses to start without a secret.

## Check

Run `make ci`. It runs golangci-lint, `go test -race ./...`, `govulncheck ./...`, the tidy check of `go.mod` and the build, and prints no error.

## License

[MIT](LICENSE)
