package azure

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"

	"github.com/depthmark/go-ghkit"
)

const (
	identityA   = "11111111-1111-1111-1111-111111111111"
	identityB   = "22222222-2222-2222-2222-222222222222"
	tenantT     = "33333333-3333-3333-3333-333333333333"
	otherTenant = "44444444-4444-4444-4444-444444444444"
	testKeyID   = "https://example.vault.azure.net/keys/github-app"
)

func TestParseKeyID_Accepted(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want KeyID
	}{
		{name: "current version", raw: "https://example.vault.azure.net/keys/github-app",
			want: KeyID{VaultURL: "https://example.vault.azure.net", Name: "github-app"}},
		{name: "pinned version", raw: "https://example.vault.azure.net/keys/github-app/0123456789abcdef0123456789abcdef",
			want: KeyID{VaultURL: "https://example.vault.azure.net", Name: "github-app", Version: "0123456789abcdef0123456789abcdef"}},
		{name: "trailing slash", raw: "https://example.vault.azure.net/keys/github-app/",
			want: KeyID{VaultURL: "https://example.vault.azure.net", Name: "github-app"}},
		{name: "managed HSM", raw: "https://example.managedhsm.azure.net/keys/github-app",
			want: KeyID{VaultURL: "https://example.managedhsm.azure.net", Name: "github-app"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseKeyID(tt.raw)
			if err != nil {
				t.Fatalf("ParseKeyID(%q): %v", tt.raw, err)
			}
			if got != tt.want {
				t.Fatalf("ParseKeyID(%q) = %+v, want %+v", tt.raw, got, tt.want)
			}
		})
	}
}

func TestParseKeyID_Rejected(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{name: "empty", raw: ""},
		{name: "plain http", raw: "http://example.vault.azure.net/keys/github-app"},
		{name: "no scheme", raw: "example.vault.azure.net/keys/github-app"},
		{name: "user information", raw: "https://user:pass@example.vault.azure.net/keys/github-app"},
		{name: "query", raw: "https://example.vault.azure.net/keys/github-app?api-version=7.4"},
		{name: "fragment", raw: "https://example.vault.azure.net/keys/github-app#v1"},
		{name: "a secret, not a key", raw: "https://example.vault.azure.net/secrets/github-app"},
		{name: "no key name", raw: "https://example.vault.azure.net/keys"},
		{name: "too many segments", raw: "https://example.vault.azure.net/keys/github-app/v1/extra"},
		{name: "invalid key name", raw: "https://example.vault.azure.net/keys/github_app"},
		{name: "invalid version", raw: "https://example.vault.azure.net/keys/github-app/v-1"},
		{name: "unparsable", raw: "https://example.vault.azure.net/keys/%zz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseKeyID(tt.raw)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("ParseKeyID(%q) = %+v, %v, want ErrInvalidConfig", tt.raw, got, err)
			}
		})
	}
}

func TestKeyID_StringRoundTrips(t *testing.T) {
	for _, raw := range []string{
		"https://example.vault.azure.net/keys/github-app",
		"https://example.vault.azure.net/keys/github-app/0123456789abcdef0123456789abcdef",
	} {
		id, err := ParseKeyID(raw)
		if err != nil {
			t.Fatalf("ParseKeyID(%q): %v", raw, err)
		}
		if got := id.String(); got != raw {
			t.Errorf("String() = %q, want %q", got, raw)
		}
	}
}

func TestParseIdentity_Accepted(t *testing.T) {
	tests := []struct {
		name               string
		clientID, tenantID string
		want               Identity
	}{
		{name: "lower case", clientID: identityA, tenantID: tenantT, want: Identity{ClientID: identityA, TenantID: tenantT}},
		{name: "upper case is lowered", clientID: "AAAAAAAA-0000-4000-8000-0000000000FF", tenantID: "BBBBBBBB-0000-4000-8000-0000000000FF",
			want: Identity{ClientID: "aaaaaaaa-0000-4000-8000-0000000000ff", TenantID: "bbbbbbbb-0000-4000-8000-0000000000ff"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseIdentity(tt.clientID, tt.tenantID)
			if err != nil || got != tt.want {
				t.Fatalf("ParseIdentity(%q, %q) = %+v, %v; want %+v", tt.clientID, tt.tenantID, got, err, tt.want)
			}
		})
	}
}

func TestParseIdentity_Rejected(t *testing.T) {
	tests := []struct {
		name                     string
		clientID, tenantID, want string
	}{
		{name: "an identity's name", clientID: "id-github-app-dev", tenantID: tenantT, want: "client ID"},
		{name: "a GUID without dashes", clientID: "11111111111111111111111111111111", tenantID: tenantT, want: "client ID"},
		{name: "a GUID in braces", clientID: "{11111111-1111-1111-1111-111111111111}", tenantID: tenantT, want: "client ID"},
		{name: "a leading space", clientID: " 11111111-1111-1111-1111-111111111111", tenantID: tenantT, want: "client ID"},
		{name: "no client ID", clientID: "", tenantID: tenantT, want: "client ID"},
		{name: "a tenant's domain", clientID: identityA, tenantID: "contoso.onmicrosoft.com", want: "tenant ID"},
		{name: "no tenant ID", clientID: identityA, tenantID: "", want: "tenant ID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseIdentity(tt.clientID, tt.tenantID)
			if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ParseIdentity(%q, %q) error = %v, want ErrInvalidConfig naming %q", tt.clientID, tt.tenantID, err, tt.want)
			}
		})
	}
}

func TestNewKey_NeedsTheTokenFile(t *testing.T) {
	tests := []struct {
		name      string
		tokenFile string
		wantErr   bool
	}{
		{name: "empty", tokenFile: "", wantErr: true},
		{name: "only spaces", tokenFile: "  ", wantErr: true},
		{name: "a path", tokenFile: "/var/run/secrets/azure/tokens/azure-identity-token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewKey(Config{KeyID: testKeyID, ClientID: identityA, TenantID: tenantT, TokenFile: tt.tokenFile})
			switch {
			case tt.wantErr && (!errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "TokenFile")):
				t.Fatalf("NewKey: error = %v, want ErrInvalidConfig naming TokenFile", err)
			case !tt.wantErr && err != nil:
				t.Fatalf("NewKey: %v", err)
			}
		})
	}
}

// TestNewKey_RefusesBeforeBuildingAnything checks that an invalid key ID or
// identity is refused before a credential or a client exists.
func TestNewKey_RefusesBeforeBuildingAnything(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{name: "a secret identifier", cfg: Config{KeyID: "https://example.vault.azure.net/secrets/github-app", ClientID: identityA, TenantID: tenantT}},
		{name: "an identity's name", cfg: Config{KeyID: testKeyID, ClientID: "id-github-app-dev", TenantID: tenantT}},
		{name: "no client ID", cfg: Config{KeyID: testKeyID, TenantID: tenantT}},
		{name: "no tenant ID", cfg: Config{KeyID: testKeyID, ClientID: identityA}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			built := 0
			newCredential := func(Identity) (azcore.TokenCredential, error) { built++; return staticCredential{}, nil }
			newClient := func(string, azcore.TokenCredential, *azkeys.ClientOptions) (signClient, error) {
				built++
				return &fakeSignClient{}, nil
			}
			k, err := newKey(tt.cfg, newCredential, newClient, azkeys.ClientOptions{})
			if !errors.Is(err, ErrInvalidConfig) || k != nil {
				t.Fatalf("newKey = %v, %v, want ErrInvalidConfig and no key", k, err)
			}
			if built != 0 {
				t.Fatalf("built %d credentials and clients, want none", built)
			}
		})
	}
}

func TestNewKey_NamesWhatFailedToBuild(t *testing.T) {
	cfg := Config{KeyID: testKeyID, ClientID: identityA, TenantID: tenantT}
	okClient := func(string, azcore.TokenCredential, *azkeys.ClientOptions) (signClient, error) {
		return &fakeSignClient{}, nil
	}

	_, err := newKey(cfg, func(Identity) (azcore.TokenCredential, error) { return nil, errors.New("no token file") }, okClient, azkeys.ClientOptions{})
	if err == nil || !strings.Contains(err.Error(), identityA+" in tenant "+tenantT) || !strings.Contains(err.Error(), "no token file") {
		t.Errorf("credential failure: error = %v, want it to name the identity and keep the cause", err)
	}

	_, err = newKey(cfg, fixedCredential(staticCredential{}), func(string, azcore.TokenCredential, *azkeys.ClientOptions) (signClient, error) {
		return nil, errors.New("no client for this vault")
	}, azkeys.ClientOptions{})
	if err == nil || !strings.Contains(err.Error(), "https://example.vault.azure.net") || !strings.Contains(err.Error(), "no client for this vault") {
		t.Errorf("client failure: error = %v, want it to name the vault and keep the cause", err)
	}
}

// TestNewKey_BoundsEachSignCall checks the retry policy the vault client gets:
// three tries of 3 seconds at most fit inside go-ghkit's 10-second bound on
// one signature.
func TestNewKey_BoundsEachSignCall(t *testing.T) {
	var got policy.RetryOptions
	newClient := func(_ string, _ azcore.TokenCredential, options *azkeys.ClientOptions) (signClient, error) {
		got = options.Retry
		return &fakeSignClient{}, nil
	}
	if _, err := newKey(Config{KeyID: testKeyID, ClientID: identityA, TenantID: tenantT},
		fixedCredential(staticCredential{}), newClient, azkeys.ClientOptions{}); err != nil {
		t.Fatalf("newKey: %v", err)
	}
	want := policy.RetryOptions{MaxRetries: 2, TryTimeout: 3 * time.Second, RetryDelay: 200 * time.Millisecond, MaxRetryDelay: time.Second}
	if got.MaxRetries != want.MaxRetries || got.TryTimeout != want.TryTimeout || got.RetryDelay != want.RetryDelay || got.MaxRetryDelay != want.MaxRetryDelay {
		t.Fatalf("retry options = %+v, want %+v", got, want)
	}
}

func TestNewProvider_NeedsTheTokenFile(t *testing.T) {
	tests := []struct {
		name      string
		tokenFile string
		wantErr   bool
	}{
		{name: "empty", tokenFile: "", wantErr: true},
		{name: "only spaces", tokenFile: "  ", wantErr: true},
		{name: "a path", tokenFile: "/var/run/secrets/azure/tokens/azure-identity-token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := NewProvider(tt.tokenFile)
			switch {
			case tt.wantErr && (!errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "TokenFile") || p != nil):
				t.Fatalf("NewProvider = %v, %v, want ErrInvalidConfig naming TokenFile and no provider", p, err)
			case !tt.wantErr && (err != nil || p == nil):
				t.Fatalf("NewProvider = %v, %v, want a provider", p, err)
			}
		})
	}
}

// TestProvider_OneClientPerVault checks that three keys of one identity in
// two vaults build one credential and two clients.
func TestProvider_OneClientPerVault(t *testing.T) {
	built := 0
	p := newProvider(func(Identity) (azcore.TokenCredential, error) {
		built++
		return staticCredential{}, nil
	}, fakeClient, azkeys.ClientOptions{})
	for _, keyID := range []string{
		"https://one.vault.azure.net/keys/dev",
		"https://one.vault.azure.net/keys/production",
		"https://two.vault.azure.net/keys/dev",
	} {
		if _, err := p.Key(keyID, identityA, tenantT); err != nil {
			t.Fatalf("Key(%q): %v", keyID, err)
		}
	}
	if built != 1 {
		t.Errorf("credentials built = %d, want 1 (one identity)", built)
	}
	if got := len(p.clients); got != 2 {
		t.Errorf("clients = %d, want 2 (one per vault)", got)
	}
}

// TestProvider_OneCredentialPerIdentity checks that the keys of one identity
// share its credential, whatever the vault and however its GUIDs are spelt,
// that the same client ID in another tenant is another identity, and that
// each vault and identity gets its own client: keys of two identities in one
// vault build two credentials and two clients.
func TestProvider_OneCredentialPerIdentity(t *testing.T) {
	built := map[Identity]int{}
	p := newProvider(func(id Identity) (azcore.TokenCredential, error) {
		built[id]++
		return staticCredential{}, nil
	}, fakeClient, azkeys.ClientOptions{})
	for _, k := range []struct{ keyID, clientID, tenantID string }{
		{"https://one.vault.azure.net/keys/a", identityA, tenantT},
		{"https://two.vault.azure.net/keys/b", identityA, tenantT},
		{"https://two.vault.azure.net/keys/c", strings.ToUpper(identityA), tenantT},
		{"https://two.vault.azure.net/keys/d", identityB, tenantT},
		{"https://three.vault.azure.net/keys/e", identityA, otherTenant},
		{"https://three.vault.azure.net/keys/f", identityA, strings.ToUpper(otherTenant)},
	} {
		if _, err := p.Key(k.keyID, k.clientID, k.tenantID); err != nil {
			t.Fatalf("Key(%q, %q, %q): %v", k.keyID, k.clientID, k.tenantID, err)
		}
	}
	want := []Identity{{ClientID: identityA, TenantID: tenantT}, {ClientID: identityB, TenantID: tenantT}, {ClientID: identityA, TenantID: otherTenant}}
	if len(built) != len(want) {
		t.Fatalf("credentials built = %v, want one each for %v", built, want)
	}
	for _, id := range want {
		if built[id] != 1 {
			t.Errorf("credentials built for %v = %d, want 1", id, built[id])
		}
	}
	if got := len(p.clients); got != 4 {
		t.Errorf("clients = %d, want 4 (one per vault and identity)", got)
	}
}

func TestProvider_NamesTheIdentityWhoseCredentialFailed(t *testing.T) {
	p := newProvider(func(Identity) (azcore.TokenCredential, error) {
		return nil, errors.New("no token file")
	}, fakeClient, azkeys.ClientOptions{})
	_, err := p.Key(testKeyID, identityA, tenantT)
	if err == nil || !strings.Contains(err.Error(), identityA+" in tenant "+tenantT) || !strings.Contains(err.Error(), "no token file") {
		t.Fatalf("error = %v, want it to name the identity and its tenant and keep the cause", err)
	}
	if len(p.creds) != 0 || len(p.clients) != 0 {
		t.Errorf("credentials = %d, clients = %d, want none after a failed key", len(p.creds), len(p.clients))
	}
}

// TestProvider_CachesNothingWhenTheClientFails checks that a key whose vault
// client cannot be built leaves neither its credential nor a client behind,
// so every cached credential has a client.
func TestProvider_CachesNothingWhenTheClientFails(t *testing.T) {
	p := newProvider(fixedCredential(staticCredential{}), func(string, azcore.TokenCredential, *azkeys.ClientOptions) (signClient, error) {
		return nil, errors.New("no client for this vault")
	}, azkeys.ClientOptions{})
	_, err := p.Key(testKeyID, identityA, tenantT)
	if err == nil || !strings.Contains(err.Error(), "https://example.vault.azure.net") || !strings.Contains(err.Error(), "no client for this vault") {
		t.Fatalf("error = %v, want it to name the vault and keep the client's failure", err)
	}
	if len(p.creds) != 0 || len(p.clients) != 0 {
		t.Errorf("credentials = %d, clients = %d, want none after a failed key", len(p.creds), len(p.clients))
	}
}

// TestProvider_RetriesWhatFailedToBuild opens one key four times: the
// credential fails, then the client, then both build. Nothing a failure left
// half built is reused, and the fourth key builds nothing.
func TestProvider_RetriesWhatFailedToBuild(t *testing.T) {
	credsBuilt, clientsBuilt := 0, 0
	p := newProvider(func(Identity) (azcore.TokenCredential, error) {
		credsBuilt++
		if credsBuilt == 1 {
			return nil, errors.New("token file not mounted yet")
		}
		return staticCredential{}, nil
	}, func(string, azcore.TokenCredential, *azkeys.ClientOptions) (signClient, error) {
		clientsBuilt++
		if clientsBuilt == 1 {
			return nil, errors.New("vault client refused")
		}
		return &fakeSignClient{}, nil
	}, azkeys.ClientOptions{})

	for i, wantErr := range []string{"token file not mounted yet", "vault client refused", "", ""} {
		k, err := p.Key(testKeyID, identityA, tenantT)
		switch {
		case wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)):
			t.Fatalf("key %d: error = %v, want %q", i+1, err, wantErr)
		case wantErr == "" && (err != nil || k == nil):
			t.Fatalf("key %d = %v, %v, want a key", i+1, k, err)
		}
	}
	if credsBuilt != 3 || clientsBuilt != 2 {
		t.Errorf("credentials built = %d, clients built = %d, want 3 and 2", credsBuilt, clientsBuilt)
	}
}

// TestProvider_ConcurrentKeysOfOneIdentityBuildOneCredential opens 50 keys of
// one identity in one vault at once; run with -race.
func TestProvider_ConcurrentKeysOfOneIdentityBuildOneCredential(t *testing.T) {
	const callers = 50
	var credsBuilt, clientsBuilt atomic.Int32
	p := newProvider(func(Identity) (azcore.TokenCredential, error) {
		credsBuilt.Add(1)
		return staticCredential{}, nil
	}, func(string, azcore.TokenCredential, *azkeys.ClientOptions) (signClient, error) {
		clientsBuilt.Add(1)
		return &fakeSignClient{}, nil
	}, azkeys.ClientOptions{})

	start := make(chan struct{})
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			<-start
			_, errs[i] = p.Key(fmt.Sprintf("https://example.vault.azure.net/keys/app-%d", i), identityA, tenantT)
		})
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
	}
	if got := credsBuilt.Load(); got != 1 {
		t.Errorf("credentials built = %d, want 1", got)
	}
	if got := clientsBuilt.Load(); got != 1 {
		t.Errorf("clients built = %d, want 1", got)
	}
}

// TestWorkloadIdentity_BuildsWithNoAzureVariable builds a credential with
// every Azure variable unset: the SDK cannot build one from the environment
// alone, so the package supplies everything it needs.
func TestWorkloadIdentity_BuildsWithNoAzureVariable(t *testing.T) {
	unsetEnv(t, "AZURE_CLIENT_ID")
	unsetEnv(t, "AZURE_TENANT_ID")
	unsetEnv(t, FederatedTokenFileEnv)
	build := workloadIdentity(azidentity.WorkloadIdentityCredentialOptions{TokenFilePath: "/var/run/secrets/azure/tokens/azure-identity-token"})
	if _, err := build(Identity{ClientID: identityA, TenantID: tenantT}); err != nil {
		t.Fatalf("workload identity %s in tenant %s: %v", identityA, tenantT, err)
	}
}

// TestWorkloadIdentity_ConfiguredIdentityWinsOverTheEnvironment sets the
// variables the Azure workload identity webhook injects to another identity,
// tenant and token file, and checks against a fake Microsoft Entra ID that
// the token exchange still names the configured client ID and tenant and
// presents the configured token: there is no default identity.
func TestWorkloadIdentity_ConfiguredIdentityWinsOverTheEnvironment(t *testing.T) {
	t.Setenv("AZURE_CLIENT_ID", identityB)
	t.Setenv("AZURE_TENANT_ID", otherTenant)
	t.Setenv(FederatedTokenFileEnv, filepath.Join(t.TempDir(), "webhook-token"))
	tokenFile := writeTokenFile(t)
	entra, entraSrv := newFakeEntra(t)

	build := workloadIdentity(azidentity.WorkloadIdentityCredentialOptions{
		ClientOptions: azcore.ClientOptions{
			Cloud:     cloud.Configuration{ActiveDirectoryAuthorityHost: entraSrv.URL + "/"},
			Transport: entraSrv.Client(),
		},
		DisableInstanceDiscovery: true,
		TokenFilePath:            tokenFile,
	})
	cred, err := build(Identity{ClientID: identityA, TenantID: tenantT})
	if err != nil {
		t.Fatalf("building the credential: %v", err)
	}
	if _, err := cred.GetToken(context.Background(), policy.TokenRequestOptions{Scopes: []string{"https://vault.azure.net/.default"}}); err != nil {
		t.Fatalf("GetToken: %v", err)
	}

	entra.mu.Lock()
	defer entra.mu.Unlock()
	if entra.exchanges != 1 {
		t.Fatalf("token exchanges = %d, want 1", entra.exchanges)
	}
	if entra.tenant != tenantT {
		t.Errorf("exchanged in tenant %q, want the configured %q, not AZURE_TENANT_ID", entra.tenant, tenantT)
	}
	if got := entra.form.Get("client_id"); got != identityA {
		t.Errorf("client_id = %q, want the configured %q, not AZURE_CLIENT_ID", got, identityA)
	}
	if got := entra.form.Get("client_assertion"); got != "projected-service-account-token" {
		t.Errorf("client_assertion = %q, want the configured token file's content", got)
	}
}

func TestKey_SignRS256_SendsTheDigestWithRS256(t *testing.T) {
	appKey := newRSAKey(t)
	fake := &fakeSignClient{key: appKey}
	k := &Key{id: KeyID{VaultURL: "https://example.vault.azure.net", Name: "github-app", Version: "v1"}, client: fake}
	digest := sha256.Sum256([]byte("header.claims"))

	sig, err := k.SignRS256(context.Background(), digest[:])
	if err != nil {
		t.Fatalf("SignRS256: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(&appKey.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	if fake.name != "github-app" || fake.version != "v1" {
		t.Errorf("signed with %s/%s, want github-app/v1", fake.name, fake.version)
	}
	if fake.alg != azkeys.SignatureAlgorithmRS256 {
		t.Errorf("algorithm = %q, want RS256", fake.alg)
	}
	if !bytes.Equal(fake.value, digest[:]) {
		t.Error("the vault did not receive the digest")
	}
}

func TestKey_SignRS256_Rejected(t *testing.T) {
	digest := sha256.Sum256([]byte("header.claims"))
	tests := []struct {
		name    string
		digest  []byte
		client  *fakeSignClient
		wantIs  error
		wantErr string
	}{
		{name: "digest of the wrong size", digest: digest[:20], client: &fakeSignClient{}, wantIs: ghkit.ErrDigestSize},
		{name: "no signature returned", digest: digest[:], client: &fakeSignClient{empty: true}, wantErr: "returned no signature"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := &Key{id: KeyID{VaultURL: "https://example.vault.azure.net", Name: "github-app"}, client: tt.client}
			sig, err := k.SignRS256(context.Background(), tt.digest)
			if err == nil || sig != nil {
				t.Fatalf("SignRS256 = %x, %v, want an error and no signature", sig, err)
			}
			if tt.wantIs != nil && !errors.Is(err, tt.wantIs) {
				t.Errorf("error = %v, want %v", err, tt.wantIs)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestKey_SignRS256_ExplainsAVaultRefusal(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		code     string
		message  string
		wantHint string
	}{
		{name: "no sign permission", status: http.StatusForbidden, code: "Forbidden",
			message:  "Caller is not authorized to perform action on resource.\r\nAction: 'Microsoft.KeyVault/vaults/keys/sign/action'",
			wantHint: "lacks the sign permission"},
		{name: "token not accepted", status: http.StatusUnauthorized, code: "Unauthorized", message: "AKV10032: Invalid issuer.",
			wantHint: "did not accept the identity's token"},
		{name: "unknown key", status: http.StatusNotFound, code: "KeyNotFound", message: "A key with (name/id) github-app was not found in this key vault.",
			wantHint: "does not exist"},
		{name: "not an RSA key", status: http.StatusBadRequest, code: "BadParameter", message: "Key and signing algorithm are incompatible.",
			wantHint: "cannot sign RS256"},
		{name: "throttled", status: http.StatusTooManyRequests, code: "Throttled", message: "Request was not processed because too many requests were received.",
			wantHint: "throttling"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := &Key{
				id:       KeyID{VaultURL: "https://example.vault.azure.net", Name: "github-app"},
				identity: Identity{ClientID: identityA, TenantID: tenantT},
				client:   &fakeSignClient{err: vaultError(tt.status, tt.code, tt.message)},
			}
			digest := sha256.Sum256([]byte("header.claims"))
			_, err := k.SignRS256(context.Background(), digest[:])
			if err == nil {
				t.Fatal("SignRS256 succeeded, want an error")
			}
			msg := err.Error()
			for _, want := range []string{testKeyID, "as identity " + identityA + " in tenant " + tenantT, tt.code, tt.wantHint} {
				if !strings.Contains(msg, want) {
					t.Errorf("error %q does not contain %q", msg, want)
				}
			}
			if strings.ContainsAny(msg, "\r\n") {
				t.Errorf("error %q spans several lines", msg)
			}
			var respErr *azcore.ResponseError
			if !errors.As(err, &respErr) || respErr.StatusCode != tt.status {
				t.Errorf("errors.As(*azcore.ResponseError) lost the status %d", tt.status)
			}
		})
	}
}

func TestKey_SignRS256_KeepsTheCauseOfAFailureWithoutResponse(t *testing.T) {
	k := &Key{
		id:     KeyID{VaultURL: "https://example.vault.azure.net", Name: "github-app"},
		client: &fakeSignClient{err: context.DeadlineExceeded},
	}
	digest := sha256.Sum256([]byte("header.claims"))
	_, err := k.SignRS256(context.Background(), digest[:])
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want it to wrap context.DeadlineExceeded", err)
	}
	if strings.Contains(err.Error(), "another tenant") {
		t.Errorf("error %q carries the tenant hint, want it only for a tenant refusal", err)
	}
}

// TestKey_SignRS256_ExplainsAVaultInAnotherTenant drives a real workload
// identity credential, pinned to its tenant, against a fake vault whose
// challenge names another tenant. azidentity refuses the token request
// before it reaches Entra ID, and the error must say why. The credential
// points at a fake Entra ID, so even an SDK that stopped refusing would reach
// no real endpoint; the test would then fail on the signature.
func TestKey_SignRS256_ExplainsAVaultInAnotherTenant(t *testing.T) {
	vault, vaultSrv := newFakeVault(t, newRSAKey(t), otherTenant)
	entra, entraSrv := newFakeEntra(t)

	k, err := newKey(Config{KeyID: vaultSrv.URL + "/keys/github-app/v1", ClientID: identityA, TenantID: tenantT},
		workloadIdentity(azidentity.WorkloadIdentityCredentialOptions{
			ClientOptions: azcore.ClientOptions{
				Cloud:     cloud.Configuration{ActiveDirectoryAuthorityHost: entraSrv.URL + "/"},
				Transport: entraSrv.Client(),
			},
			DisableInstanceDiscovery: true,
			TokenFilePath:            writeTokenFile(t),
		}),
		newKeyVaultClient,
		azkeys.ClientOptions{ClientOptions: azcore.ClientOptions{Transport: vaultSrv.Client()}, DisableChallengeResourceVerification: true})
	if err != nil {
		t.Fatalf("newKey: %v", err)
	}

	digest := sha256.Sum256([]byte("header.claims"))
	if _, err = k.SignRS256(context.Background(), digest[:]); err == nil {
		t.Fatal("SignRS256 succeeded with a vault in another tenant, want a refusal")
	}
	for _, want := range []string{tenantRefusal, otherTenant, "another tenant than the identity's tenant " + tenantT, "the vault must be in its identity's tenant"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not contain %q", err, want)
		}
	}
	if n := vault.signCount(); n != 0 {
		t.Errorf("sign requests = %d, want none without a token", n)
	}
	entra.mu.Lock()
	defer entra.mu.Unlock()
	if entra.exchanges != 0 {
		t.Errorf("token exchanges = %d, want the refusal before any", entra.exchanges)
	}
}

// TestKey_SignRS256_AgainstAFakeVault drives the real SDK client against a
// local server shaped like Key Vault: the authentication challenge, the
// request path and body, and the response the SDK decodes.
func TestKey_SignRS256_AgainstAFakeVault(t *testing.T) {
	appKey := newRSAKey(t)
	vault, srv := newFakeVault(t, appKey, "")
	cred := &recordingCredential{token: "test-access-token"}
	k := newFakeVaultKey(t, srv, cred)

	digest := sha256.Sum256([]byte("header.claims"))
	sig, err := k.SignRS256(context.Background(), digest[:])
	if err != nil {
		t.Fatalf("SignRS256: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(&appKey.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
	if n := vault.signCount(); n != 1 {
		t.Errorf("sign requests = %d, want 1", n)
	}
	if !vault.bearerSeen() {
		t.Error("the sign request did not carry the credential's token")
	}
	if scopes := cred.requested(); len(scopes) == 0 || scopes[0] != "https://vault.azure.net/.default" {
		t.Errorf("token scopes = %v, want the vault scope from the challenge", scopes)
	}
}

// TestApp_SignsItsJWTInTheVault builds a ghkit.App on a Key and checks,
// against a fake GitHub, that the App JWT it sends is signed by the vault's
// key: the private key never had to be in this process.
func TestApp_SignsItsJWTInTheVault(t *testing.T) {
	appKey := newRSAKey(t)
	vault, vaultSrv := newFakeVault(t, appKey, "")
	k := newFakeVaultKey(t, vaultSrv, &recordingCredential{token: "test-access-token"})

	var verified atomic.Bool
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		verified.Store(verifyRS256(&appKey.PublicKey, token) == nil)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":42,"account":{"login":"depthmark"}}`))
	}))
	t.Cleanup(github.Close)

	app, err := ghkit.New(ghkit.AppID(12345), k, ghkit.WithBaseURL(github.URL))
	if err != nil {
		t.Fatalf("ghkit.New: %v", err)
	}
	inst, err := app.OrgInstallation(context.Background(), "depthmark")
	if err != nil {
		t.Fatalf("OrgInstallation: %v", err)
	}
	if inst.ID != 42 || !verified.Load() {
		t.Fatalf("installation %d, JWT verified = %v, want 42 and a JWT the vault's key signed", inst.ID, verified.Load())
	}
	if n := vault.signCount(); n != 1 {
		t.Errorf("sign requests = %d, want 1", n)
	}
}

// verifyRS256 checks a JWT's RS256 signature against pub.
func verifyRS256(pub *rsa.PublicKey, token string) error {
	i := strings.LastIndexByte(token, '.')
	if i < 0 {
		return errors.New("not a JWT")
	}
	sig, err := base64.RawURLEncoding.DecodeString(token[i+1:])
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(token[:i]))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig)
}

// newFakeVaultKey returns a Key on the fake vault at srv, getting its tokens
// from cred.
func newFakeVaultKey(t *testing.T, srv *httptest.Server, cred azcore.TokenCredential) *Key {
	t.Helper()
	k, err := newKey(Config{KeyID: srv.URL + "/keys/github-app/v1", ClientID: identityA, TenantID: tenantT},
		fixedCredential(cred), newKeyVaultClient,
		azkeys.ClientOptions{ClientOptions: azcore.ClientOptions{Transport: srv.Client()}, DisableChallengeResourceVerification: true})
	if err != nil {
		t.Fatalf("newKey: %v", err)
	}
	return k
}

// fixedCredential builds the same credential for every identity.
func fixedCredential(cred azcore.TokenCredential) credentialFunc {
	return func(Identity) (azcore.TokenCredential, error) { return cred, nil }
}

// fakeClient builds a vault client that signs nothing, for tests that only
// count what a Provider builds.
func fakeClient(string, azcore.TokenCredential, *azkeys.ClientOptions) (signClient, error) {
	return &fakeSignClient{}, nil
}

func unsetEnv(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	if err := os.Unsetenv(name); err != nil {
		t.Fatalf("unsetting %s: %v", name, err)
	}
}

func writeTokenFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("projected-service-account-token"), 0o600); err != nil {
		t.Fatalf("writing the token file: %v", err)
	}
	return path
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	return key
}

// vaultError builds the error the SDK returns for a Key Vault error response.
func vaultError(status int, code, message string) error {
	body, _ := json.Marshal(map[string]any{"error": map[string]string{"code": code, "message": message}})
	u, _ := url.Parse("https://example.vault.azure.net/keys/github-app/sign")
	resp := &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    &http.Request{Method: http.MethodPost, URL: u},
	}
	return runtime.NewResponseError(resp)
}

type fakeSignClient struct {
	key   *rsa.PrivateKey
	err   error
	empty bool

	name, version string
	alg           azkeys.SignatureAlgorithm
	value         []byte
}

func (f *fakeSignClient) Sign(_ context.Context, name, version string, params azkeys.SignParameters, _ *azkeys.SignOptions) (azkeys.SignResponse, error) {
	f.name, f.version, f.value = name, version, params.Value
	if params.Algorithm != nil {
		f.alg = *params.Algorithm
	}
	if f.err != nil {
		return azkeys.SignResponse{}, f.err
	}
	if f.empty {
		return azkeys.SignResponse{}, nil
	}
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, params.Value)
	if err != nil {
		return azkeys.SignResponse{}, err
	}
	return azkeys.SignResponse{KeyOperationResult: azkeys.KeyOperationResult{Result: sig}}, nil
}

type staticCredential struct{}

func (staticCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "unused", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

type recordingCredential struct {
	token string

	mu     sync.Mutex
	scopes []string // guarded by mu
}

func (c *recordingCredential) GetToken(_ context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.scopes = append(c.scopes, opts.Scopes...)
	return azcore.AccessToken{Token: c.token, ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func (c *recordingCredential) requested() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.scopes...)
}

// fakeEntra answers like Microsoft Entra ID for one client credentials
// exchange: the tenant's OpenID configuration, then the token endpoint, whose
// tenant and form it records.
type fakeEntra struct {
	t    *testing.T
	base string // the server's URL, set once it listens

	mu        sync.Mutex
	exchanges int        // guarded by mu
	tenant    string     // guarded by mu
	form      url.Values // guarded by mu
}

func newFakeEntra(t *testing.T) (*fakeEntra, *httptest.Server) {
	t.Helper()
	e := &fakeEntra{t: t}
	srv := httptest.NewTLSServer(e)
	t.Cleanup(srv.Close)
	e.base = srv.URL
	return e, srv
}

func (e *fakeEntra) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(parts) == 4 && parts[1] == "v2.0" && parts[3] == "openid-configuration":
		tenantURL := e.base + "/" + parts[0]
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"authorization_endpoint": tenantURL + "/oauth2/v2.0/authorize",
			"token_endpoint":         tenantURL + "/oauth2/v2.0/token",
			"issuer":                 tenantURL + "/v2.0",
		})
	case len(parts) == 4 && parts[1] == "oauth2" && parts[3] == "token" && r.Method == http.MethodPost:
		if err := r.ParseForm(); err != nil {
			e.t.Errorf("fake Entra ID: parsing the token request: %v", err)
		}
		e.mu.Lock()
		e.exchanges++
		e.tenant = parts[0]
		e.form = r.PostForm
		e.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "expires_in": 3600, "access_token": "test-access-token"})
	default:
		e.t.Errorf("fake Entra ID: unexpected %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

// fakeVault answers like Key Vault: an unauthenticated request gets the
// bearer challenge, and an authenticated sign request gets a signature.
type fakeVault struct {
	t   *testing.T
	key *rsa.PrivateKey
	// tenant is the tenant the challenge names, the vault's own. Empty names
	// the all-zero tenant.
	tenant string

	mu        sync.Mutex
	signs     int  // guarded by mu
	sawBearer bool // guarded by mu
}

func newFakeVault(t *testing.T, key *rsa.PrivateKey, tenant string) (*fakeVault, *httptest.Server) {
	t.Helper()
	v := &fakeVault{t: t, key: key, tenant: tenant}
	srv := httptest.NewTLSServer(v)
	t.Cleanup(srv.Close)
	return v, srv
}

func (v *fakeVault) signCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.signs
}

func (v *fakeVault) bearerSeen() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.sawBearer
}

func (v *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if r.Header.Get("Authorization") == "" {
		tenant := v.tenant
		if tenant == "" {
			tenant = "00000000-0000-0000-0000-000000000000"
		}
		w.Header().Set("WWW-Authenticate",
			`Bearer authorization="https://login.microsoftonline.com/`+tenant+`", resource="https://vault.azure.net"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/keys/github-app/v1/sign" {
		v.t.Errorf("request = %s %s, want POST /keys/github-app/v1/sign", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.URL.Query().Get("api-version") == "" {
		v.t.Error("sign request has no api-version")
	}
	v.sawBearer = r.Header.Get("Authorization") == "Bearer test-access-token"

	var body struct {
		Alg   string `json:"alg"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		v.t.Errorf("decoding sign request: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if body.Alg != "RS256" {
		v.t.Errorf("alg = %q, want RS256", body.Alg)
	}
	digest, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(body.Value, "="))
	if err != nil {
		v.t.Errorf("decoding digest: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	sig, err := rsa.SignPKCS1v15(rand.Reader, v.key, crypto.SHA256, digest)
	if err != nil {
		v.t.Errorf("signing: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	v.signs++
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"kid":   "https://" + r.Host + "/keys/github-app/v1",
		"value": base64.RawURLEncoding.EncodeToString(sig),
	})
}
