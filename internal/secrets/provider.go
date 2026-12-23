// Truster <https://truster.dev>
// Copyright The Truster Authors
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"context"
	"encoding/json"
	"fmt"

	adapters "github.com/podplane/adapters/secrets"
	"github.com/podplane/adapters/secrets/awsparameterstore"
	"github.com/podplane/adapters/secrets/awssecretsmanager"
	"github.com/podplane/adapters/secrets/azurekeyvault"
	"github.com/podplane/adapters/secrets/googlesecretmanager"

	"github.com/truster-dev/truster/v3/internal/config"
)

// Provider is the interface for retrieving secrets from a secret management service.
type Provider interface {
	GetSecret(ctx context.Context, name string) (string, error)
}

// OAuthCredentials represents OAuth client credentials stored as JSON in secrets.
type OAuthCredentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// NewProvider returns a provider and a cleanup function to call after startup reads.
func NewProvider(ctx context.Context, cfg config.SecretsConfig) (Provider, func(), error) {
	cleanup := func() {}
	var p cloudProvider
	var err error
	switch cfg.Provider {
	case "aws-secrets-manager":
		p.store, err = awssecretsmanager.New(ctx, awssecretsmanager.Config{Region: cfg.AWSRegion})
	case "aws-parameter-store":
		p.store, err = awsparameterstore.New(ctx, awsparameterstore.Config{Region: cfg.AWSRegion})
		p.split = awsparameterstore.SplitReference
	case "google-secret-manager":
		store, err := googlesecretmanager.New(ctx, googlesecretmanager.Config{})
		if err != nil {
			return nil, nil, err
		}
		p.store = store
		p.split = googlesecretmanager.SplitReference
		cleanup = func() { _ = store.Close() }
	case "azure":
		p.store, err = azurekeyvault.New(ctx, azurekeyvault.Config{VaultURL: cfg.AzureKeyVaultURL})
		p.split = azurekeyvault.SplitReference
	case "env":
		return NewEnvProvider(cfg), cleanup, nil
	case "file":
		file, err := NewFileProvider(cfg.FileDirectory)
		if err != nil {
			return nil, nil, err
		}
		return file, func() { _ = file.root.Close() }, nil
	default:
		return nil, nil, fmt.Errorf("unsupported secrets provider: %s", cfg.Provider)
	}
	if err != nil {
		return nil, nil, err
	}
	return p, cleanup, nil
}

// cloudProvider reads the version selected by a configured secret reference.
type cloudProvider struct {
	store adapters.Store
	split func(ref string) (name, version string, err error)
}

// GetSecret preserves the provider's value, including whitespace in PEM files.
func (p cloudProvider) GetSecret(ctx context.Context, name string) (string, error) {
	var version string
	var err error
	if p.split != nil {
		name, version, err = p.split(name)
		if err != nil {
			return "", fmt.Errorf("parse secret reference: %w", err)
		}
	}
	var secret adapters.Secret
	if version == "" {
		secret, err = p.store.Get(ctx, name)
	} else {
		secret, err = p.store.GetVersion(ctx, name, version)
	}
	if err != nil {
		return "", fmt.Errorf("read secret %q: %w", name, err)
	}
	return string(secret.Value), nil
}

// ParseOAuthCredentials parses a JSON secret value into OAuth credentials.
// It validates that both client_id and client_secret are present.
func ParseOAuthCredentials(secretValue string) (*OAuthCredentials, error) {
	var creds OAuthCredentials
	if err := json.Unmarshal([]byte(secretValue), &creds); err != nil {
		return nil, fmt.Errorf("failed to parse OAuth credentials JSON: %w", err)
	}

	if creds.ClientID == "" {
		return nil, fmt.Errorf("client_id is required in OAuth credentials")
	}
	if creds.ClientSecret == "" {
		return nil, fmt.Errorf("client_secret is required in OAuth credentials")
	}

	return &creds, nil
}
