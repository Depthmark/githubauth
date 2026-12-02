package azure_test

import (
	"log"
	"os"

	"github.com/depthmark/githubauth"
	"github.com/depthmark/githubauth/azure"
)

// The README shows the body of this example; TestREADME_ExampleIsExampleTest
// keeps the two identical. It has no Output line, so go test compiles it but
// does not run it: it needs a real vault and a pod's projected token.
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
	// The key is a githubauth.Signer: the App signs its JWT in the vault.
	app, err := githubauth.New(githubauth.ClientID("Iv23liAbCdEf0123"), key)
	if err != nil {
		log.Fatal(err)
	}
	_ = app // look up installations and ask for tokens as with a PEM
}
