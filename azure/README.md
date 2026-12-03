# go-ghkit/azure

Sign a GitHub App's JWT with a key in Azure Key Vault or Managed HSM, as one named workload identity, for [go-ghkit](../README.md). The private key never leaves the vault, and this is the only go-ghkit module that imports the Azure SDK.

```sh
go get github.com/depthmark/go-ghkit/azure
```

Formerly `github.com/depthmark/githubauth/azure`, whose `v0.1.0` stays at that path.

## Sign as a workload identity

```go
key, err := azure.NewKey(azure.Config{
	KeyID:     "https://example.vault.azure.net/keys/github-app",
	ClientID:  "11111111-1111-1111-1111-111111111111",
	TenantID:  "33333333-3333-3333-3333-333333333333",
	TokenFile: os.Getenv(azure.FederatedTokenFileEnv),
})
if err != nil {
	log.Fatal(err)
}
// The key is a ghkit.Signer: the App signs its JWT in the vault.
app, err := ghkit.New(ghkit.ClientID("Iv23liAbCdEf0123"), key)
if err != nil {
	log.Fatal(err)
}
_ = app // look up installations and ask for tokens as with a PEM
```

This is `Example` in [`example_test.go`](example_test.go), compiled by `go test`. The package never reads the environment itself: the service passes the token file's path.

## Sign with several keys

```go
provider, err := azure.NewProvider(os.Getenv(azure.FederatedTokenFileEnv))
if err != nil {
	log.Fatal(err)
}
// Both keys sign as one identity, so they share one credential and its
// Microsoft Entra token.
for _, keyID := range []string{
	"https://example.vault.azure.net/keys/github-app-checkout",
	"https://example.vault.azure.net/keys/github-app-deploy",
} {
	key, err := provider.Key(keyID, "11111111-1111-1111-1111-111111111111", "33333333-3333-3333-3333-333333333333")
	if err != nil {
		log.Fatal(err)
	}
	_ = key // pass each key to ghkit.New for its own App
}
```

This is `ExampleProvider`. A `Provider` builds one credential per identity and one client per vault and identity, and never shares a credential across identities.

## Set up Azure

1. Import the App's PEM as an RSA key that can only sign: `az keyvault key import --vault-name <vault> --name github-app --pem-file app.pem --ops sign`.
2. Grant a user-assigned managed identity `Microsoft.KeyVault/vaults/keys/sign/action` on that key, for example Key Vault Crypto User scoped to the key.
3. Add a federated credential to the identity that trusts the pod's Kubernetes service account, for audience `api://AzureADTokenExchange`.
4. Project that service account's token for the same audience and pass its path as `TokenFile`; the Azure workload identity webhook does this and sets `AZURE_FEDERATED_TOKEN_FILE`.
5. Keep the vault in the identity's tenant: a vault in another tenant is refused before any token is requested.

## What it guarantees

| You get | Or an error, and no signature |
| --- | --- |
| Nothing sent to Azure before the first signature | `ErrInvalidConfig` for a bad key ID, client ID or tenant ID, or an empty `TokenFile` |
| The configured identity, even where `AZURE_CLIENT_ID` and `AZURE_TENANT_ID` name another | An explanation when the vault is in another tenant |
| One sign call per App JWT, retried twice for throttling or a 5xx, 3 seconds per try | One line naming the key, the identity, Key Vault's status, code and message, and the usual cause |
| One credential per identity through a `Provider`, so its keys share one Entra token | An error naming the identity or the vault that failed to build, with nothing cached |

## Check

Run `make ci` from the repository root. It lints, race-tests and scans this module as well as the root one.
