// Package azure signs a GitHub App's JWT with a key held in Azure Key Vault
// or Managed HSM, for github.com/depthmark/go-ghkit. The private key never
// leaves the vault: the service sends a SHA-256 digest and receives a
// signature, and its identity needs the sign permission on that one key and
// nothing else.
//
// A Key signs as one named workload identity and nothing else: a client ID
// and the tenant that identity lives in. There is no default identity, no
// managed identity endpoint and no client secret. Microsoft Entra ID
// exchanges the pod's projected Kubernetes service account token, whose path
// the caller passes as Config.TokenFile, for that identity, provided the
// identity's federated credential trusts the pod's service account.
//
// A service that signs with several keys opens them through one Provider, so
// the keys of one identity share one credential and its Microsoft Entra
// token; NewKey opens a single key.
//
// This module is the only one in go-ghkit that imports the Azure SDK.
package azure

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"

	"github.com/depthmark/go-ghkit"
)

// FederatedTokenFileEnv is the variable the Azure workload identity webhook
// sets to the path of the projected service account token. This package never
// reads it: the service passes its value as Config.TokenFile, so the service
// alone decides where its configuration comes from.
const FederatedTokenFileEnv = "AZURE_FEDERATED_TOKEN_FILE"

const (
	// signTryTimeout bounds one HTTP attempt. A Key Vault sign normally
	// answers in tens of milliseconds; a stalled connection must not hold
	// the App JWT hostage for the whole retry budget.
	signTryTimeout = 3 * time.Second

	// signMaxRetries and the delays below keep the worst case of one call
	// (three tries) inside go-ghkit's 10-second sign timeout, so throttling
	// or a 5xx is retried a little rather than not at all.
	signMaxRetries    = 2
	signRetryDelay    = 200 * time.Millisecond
	signMaxRetryDelay = time.Second

	// maxServiceMessageLen caps how much of Key Vault's error message is
	// kept. The message names the caller and the action denied, which is what
	// an operator needs to fix a role assignment; the rest is noise in a log.
	maxServiceMessageLen = 300
)

var (
	keyNamePattern    = regexp.MustCompile(`^[0-9A-Za-z-]{1,127}$`)
	keyVersionPattern = regexp.MustCompile(`^[0-9A-Za-z]{1,64}$`)
	guidPattern       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ErrInvalidConfig marks a Config that NewKey refuses. Nothing was sent to
// Azure.
var ErrInvalidConfig = errors.New("invalid Azure Key Vault signer configuration")

// Config names the key, the identity it signs as and the token that proves
// the identity.
type Config struct {
	// KeyID names the key as the Azure portal and CLI print it:
	// https://<vault>.vault.azure.net/keys/<name>[/<version>]. Without a
	// version, the key's current version signs, so a version imported later
	// is picked up with no change here.
	KeyID string
	// ClientID is the client ID of the user-assigned managed identity the
	// key signs as, a GUID.
	ClientID string
	// TenantID is the Microsoft Entra tenant that identity lives in, a GUID.
	// The vault must be in the same tenant.
	TenantID string
	// TokenFile is the path of a Kubernetes service account token projected
	// for audience api://AzureADTokenExchange, usually the value of
	// FederatedTokenFileEnv.
	TokenFile string
}

// Identity is the Microsoft Entra identity a key signs as.
type Identity struct {
	// ClientID is the identity's client ID.
	ClientID string
	// TenantID is the tenant the identity lives in.
	TenantID string
}

// String names the identity for logs and errors.
func (id Identity) String() string {
	return id.ClientID + " in tenant " + id.TenantID
}

// ParseIdentity checks the identity a key signs as. Both values are required
// GUIDs, compared without regard to case, so the result is lower case.
func ParseIdentity(clientID, tenantID string) (Identity, error) {
	id := Identity{ClientID: strings.ToLower(clientID), TenantID: strings.ToLower(tenantID)}
	if !guidPattern.MatchString(id.ClientID) {
		return Identity{}, fmt.Errorf("%w: client ID %q must be the client ID of a user-assigned managed identity, a GUID", ErrInvalidConfig, clientID)
	}
	if !guidPattern.MatchString(id.TenantID) {
		return Identity{}, fmt.Errorf("%w: tenant ID %q must be a Microsoft Entra tenant ID, a GUID", ErrInvalidConfig, tenantID)
	}
	return id, nil
}

// KeyID identifies one key in a vault.
type KeyID struct {
	// VaultURL is the vault's scheme and host, for example
	// https://example.vault.azure.net.
	VaultURL string
	// Name is the key's name in the vault.
	Name string
	// Version pins one version of the key; empty signs with the current one.
	Version string
}

// String returns the identifier in the form ParseKeyID accepts.
func (k KeyID) String() string {
	s := k.VaultURL + "/keys/" + k.Name
	if k.Version != "" {
		s += "/" + k.Version
	}
	return s
}

// ParseKeyID parses a Key Vault key identifier: an https URL with no user
// information, query or fragment, whose path is /keys/<name> or
// /keys/<name>/<version>. It does not restrict the host to Azure's domains:
// the SDK's challenge verification already refuses to send a token to a host
// that does not belong to the resource it was issued for.
func ParseKeyID(raw string) (KeyID, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return KeyID{}, fmt.Errorf("%w: key ID %q is not a URL: %w", ErrInvalidConfig, raw, err)
	}
	if u.Scheme != "https" {
		return KeyID{}, fmt.Errorf("%w: key ID %q must be an https Key Vault key URL", ErrInvalidConfig, raw)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return KeyID{}, fmt.Errorf("%w: key ID %q must be a Key Vault key URL with a host and no credentials, query or fragment", ErrInvalidConfig, raw)
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if (len(parts) != 2 && len(parts) != 3) || parts[0] != "keys" {
		return KeyID{}, fmt.Errorf("%w: key ID %q must have the path /keys/<name> or /keys/<name>/<version>", ErrInvalidConfig, raw)
	}
	id := KeyID{VaultURL: "https://" + u.Host, Name: parts[1]}
	if !keyNamePattern.MatchString(id.Name) {
		return KeyID{}, fmt.Errorf("%w: key ID %q has an invalid key name", ErrInvalidConfig, raw)
	}
	if len(parts) == 3 {
		id.Version = parts[2]
		if !keyVersionPattern.MatchString(id.Version) {
			return KeyID{}, fmt.Errorf("%w: key ID %q has an invalid key version", ErrInvalidConfig, raw)
		}
	}
	return id, nil
}

// signClient is the one Key Vault operation this package uses, so tests can
// replace the vault.
type signClient interface {
	Sign(ctx context.Context, name, version string, parameters azkeys.SignParameters, options *azkeys.SignOptions) (azkeys.SignResponse, error)
}

// credentialFunc builds the credential of one identity.
type credentialFunc func(id Identity) (azcore.TokenCredential, error)

// clientFunc builds the Key Vault client of one vault, authenticated by cred.
type clientFunc func(vaultURL string, cred azcore.TokenCredential, options *azkeys.ClientOptions) (signClient, error)

func newKeyVaultClient(vaultURL string, cred azcore.TokenCredential, options *azkeys.ClientOptions) (signClient, error) {
	c, err := azkeys.NewClient(vaultURL, cred, options)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// workloadIdentity builds, for each identity, a workload identity credential
// from base that exchanges the token in base.TokenFilePath for that identity
// in its tenant. The client ID, the tenant and the token file are all set, so
// no AZURE_CLIENT_ID, AZURE_TENANT_ID or AZURE_FEDERATED_TOKEN_FILE a webhook
// injects can stand in for the identity the key names. base carries nothing
// else in a running service; tests point it at a fake Entra ID.
func workloadIdentity(base azidentity.WorkloadIdentityCredentialOptions) credentialFunc {
	return func(id Identity) (azcore.TokenCredential, error) {
		options := base
		options.ClientID = id.ClientID
		options.TenantID = id.TenantID
		return azidentity.NewWorkloadIdentityCredential(&options)
	}
}

// Provider opens the keys a service signs with. It builds one credential per
// identity, so the keys of one identity share one Microsoft Entra token, and
// one Key Vault client per vault and identity. No credential is shared across
// identities, whatever vault their keys are in. It is safe for concurrent use.
//
// Its maps are not capped: each entry comes from a key the service opens from
// its own configuration, never from request input, so they hold as many
// identities and vaults as that configuration names.
type Provider struct {
	newCredential credentialFunc
	newClient     clientFunc
	options       azkeys.ClientOptions

	mu      sync.Mutex
	creds   map[Identity]azcore.TokenCredential // guarded by mu
	clients map[clientKey]signClient            // guarded by mu
}

type clientKey struct {
	vaultURL string
	identity Identity
}

// NewProvider returns a Provider that exchanges the token in tokenFile, the
// value Config.TokenFile holds for NewKey, for each identity a key names. It
// builds no credential yet and contacts nothing: each credential is built
// when the first key of its identity is opened.
func NewProvider(tokenFile string) (*Provider, error) {
	tokenFile = strings.TrimSpace(tokenFile)
	if tokenFile == "" {
		return nil, fmt.Errorf("%w: TokenFile must be the path of a service account token projected for audience api://AzureADTokenExchange, which %s holds where the workload identity webhook runs",
			ErrInvalidConfig, FederatedTokenFileEnv)
	}
	return newProvider(workloadIdentity(azidentity.WorkloadIdentityCredentialOptions{TokenFilePath: tokenFile}),
		newKeyVaultClient, azkeys.ClientOptions{}), nil
}

func newProvider(newCredential credentialFunc, newClient clientFunc, options azkeys.ClientOptions) *Provider {
	options.Retry = policy.RetryOptions{
		MaxRetries:    signMaxRetries,
		TryTimeout:    signTryTimeout,
		RetryDelay:    signRetryDelay,
		MaxRetryDelay: signMaxRetryDelay,
	}
	return &Provider{
		newCredential: newCredential,
		newClient:     newClient,
		options:       options,
		creds:         make(map[Identity]azcore.TokenCredential),
		clients:       make(map[clientKey]signClient),
	}
}

// Key returns the Key that keyID names, signing as the identity that clientID
// and tenantID name. It checks all three before it builds anything, reuses
// the identity's credential and the vault's client when an earlier key built
// them, and contacts neither Microsoft Entra ID nor the vault: an unreadable
// token file, an identity that does not trust the pod, or a missing
// permission surfaces at the first signature, which a service can force at
// startup.
func (p *Provider) Key(keyID, clientID, tenantID string) (*Key, error) {
	id, err := ParseKeyID(keyID)
	if err != nil {
		return nil, err
	}
	identity, err := ParseIdentity(clientID, tenantID)
	if err != nil {
		return nil, err
	}
	client, err := p.client(id.VaultURL, identity)
	if err != nil {
		return nil, err
	}
	return &Key{id: id, identity: identity, client: client}, nil
}

// client returns the vault's client for identity, building the identity's
// credential first when no key has yet. Building either does no I/O, so the
// lock is held throughout: concurrent keys of one identity build one
// credential.
func (p *Provider) client(vaultURL string, identity Identity) (signClient, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := clientKey{vaultURL: vaultURL, identity: identity}
	if c, ok := p.clients[key]; ok {
		return c, nil
	}
	cred, cached := p.creds[identity]
	if !cached {
		var err error
		cred, err = p.newCredential(identity)
		if err != nil {
			return nil, fmt.Errorf("building the Azure credential for identity %s: %w", identity, err)
		}
	}
	options := p.options
	c, err := p.newClient(vaultURL, cred, &options)
	if err != nil {
		return nil, fmt.Errorf("building the Key Vault client for %s: %w", vaultURL, err)
	}
	// Both are kept only once both exist, so every cached credential has a
	// client and a failed key leaves nothing behind for the next one to trip on.
	if !cached {
		p.creds[identity] = cred
	}
	p.clients[key] = c
	return c, nil
}

// Key signs with one key in a vault, as one identity. It is a
// ghkit.Signer, and safe for concurrent use.
type Key struct {
	id       KeyID
	identity Identity
	client   signClient
}

var _ ghkit.Signer = (*Key)(nil)

// NewKey returns the Key that cfg names, from a Provider of its own: a
// service with several keys of one identity uses one Provider instead, so
// they share a credential. It checks cfg and builds the credential and the
// vault client, but contacts neither Microsoft Entra ID nor the vault: an
// unreadable token file, an identity that does not trust the pod, or a
// missing permission surfaces at the first signature, which a service can
// force at startup by looking up its installation.
func NewKey(cfg Config) (*Key, error) {
	p, err := NewProvider(cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	return p.Key(cfg.KeyID, cfg.ClientID, cfg.TenantID)
}

func newKey(cfg Config, newCredential credentialFunc, newClient clientFunc, options azkeys.ClientOptions) (*Key, error) {
	return newProvider(newCredential, newClient, options).Key(cfg.KeyID, cfg.ClientID, cfg.TenantID)
}

// ID returns the key's identifier, for logs. It is not a secret.
func (k *Key) ID() KeyID {
	return k.id
}

// SignRS256 implements ghkit.Signer with the vault's sign operation.
func (k *Key) SignRS256(ctx context.Context, digest []byte) ([]byte, error) {
	if len(digest) != sha256.Size {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", ghkit.ErrDigestSize, len(digest), sha256.Size)
	}
	alg := azkeys.SignatureAlgorithmRS256
	resp, err := k.client.Sign(ctx, k.id.Name, k.id.Version, azkeys.SignParameters{
		Algorithm: &alg,
		Value:     digest,
	}, nil)
	if err != nil {
		return nil, newSignError(k.subject(), k.identity.TenantID, err)
	}
	if len(resp.Result) == 0 {
		return nil, fmt.Errorf("azure key vault: signing with %s returned no signature", k.subject())
	}
	return resp.Result, nil
}

// subject names the key and the identity it signs as, for error messages.
func (k *Key) subject() string {
	return fmt.Sprintf("%s as identity %s", k.id, k.identity)
}

// tenantRefusal is how azidentity words its refusal of a token in a tenant the
// credential is not configured for. Key Vault's challenge asks for a token in
// the vault's own tenant, and each credential is pinned to its identity's
// tenant, so a vault in another tenant fails this way before any request
// reaches Microsoft Entra ID. azidentity exports no error type for it;
// TestKey_SignRS256_ExplainsAVaultInAnotherTenant drives a real credential
// into this refusal and fails if the wording changes.
const tenantRefusal = "isn't configured to acquire tokens for tenant"

// signError is a signature Key Vault refused or could not produce. Its
// message is one line naming the key, the HTTP status, Key Vault's error code
// and message, and what usually causes it. It never carries a token or the
// digest. Unwrap keeps the SDK's error for errors.As.
type signError struct {
	subject string
	status  int
	code    string
	message string
	err     error
}

func newSignError(subject, tenantID string, err error) error {
	var respErr *azcore.ResponseError
	if !errors.As(err, &respErr) {
		// No response: a network failure, a timeout, or a credential that
		// could not get a token. The SDK's message says which.
		if strings.Contains(err.Error(), tenantRefusal) {
			return fmt.Errorf("azure key vault: signing with %s: %w (Key Vault asked for a token in another tenant than the identity's tenant %s: the vault must be in its identity's tenant)",
				subject, err, tenantID)
		}
		return fmt.Errorf("azure key vault: signing with %s: %w", subject, err)
	}
	return &signError{
		subject: subject,
		status:  respErr.StatusCode,
		code:    respErr.ErrorCode,
		message: serviceMessage(respErr),
		err:     err,
	}
}

func (e *signError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "azure key vault: signing with %s: HTTP %d", e.subject, e.status)
	if e.code != "" {
		fmt.Fprintf(&b, " %s", e.code)
	}
	if e.message != "" {
		fmt.Fprintf(&b, ": %s", e.message)
	}
	if hint := statusHint(e.status); hint != "" {
		fmt.Fprintf(&b, " (%s)", hint)
	}
	return b.String()
}

func (e *signError) Unwrap() error { return e.err }

func statusHint(status int) string {
	switch status {
	case 400:
		return "the key cannot sign RS256: it is not an RSA key, it is disabled, or sign is not among its operations"
	case 401:
		return "Key Vault did not accept the identity's token"
	case 403:
		return "the identity lacks the sign permission on this key, or the vault firewall refuses the service's address"
	case 404:
		return "the key or the key version does not exist"
	case 429:
		return "Key Vault is throttling this vault"
	}
	return ""
}

// serviceMessage extracts Key Vault's own error message, on one line and
// capped at maxServiceMessageLen. The SDK keeps the response body readable
// after building the error.
func serviceMessage(respErr *azcore.ResponseError) string {
	if respErr.RawResponse == nil {
		return ""
	}
	body, err := runtime.Payload(respErr.RawResponse)
	if err != nil || len(body) == 0 {
		return ""
	}
	var payload struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return ""
	}
	msg := strings.Join(strings.Fields(payload.Error.Message), " ")
	if len(msg) > maxServiceMessageLen {
		msg = strings.ToValidUTF8(msg[:maxServiceMessageLen], "") + "..."
	}
	return msg
}
