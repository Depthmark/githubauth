package azure_test

import (
	"log"
	"os"

	"github.com/depthmark/go-ghkit"
	"github.com/depthmark/go-ghkit/azure"
)

// The README shows the bodies of these examples; TestREADME_ExamplesAreExampleTests
// keeps them identical. They have no Output line, so go test compiles them
// but does not run them: they need a real vault and a pod's projected token.
func Example() {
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
}

func ExampleProvider() {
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
}
