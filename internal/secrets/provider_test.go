// Truster <https://truster.dev>
// Copyright The Truster Authors
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	adapters "github.com/podplane/adapters/secrets"
	"github.com/truster-dev/truster/v3/internal/config"
)

// TestAWSReferences checks the actual requests without contacting AWS.
func TestAWSReferences(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_REGION", "us-east-1")
	for _, tc := range []struct{ provider, ref string }{
		{"aws-secrets-manager", "truster-signing-key"},
		{"aws-secrets-manager", "arn:aws:secretsmanager:us-west-2:123456789012:secret:truster/key-Ab1234"},
		{"aws-parameter-store", "/truster/key"},
		{"aws-parameter-store", "/truster/key:7"},
		{"aws-parameter-store", "arn:aws:ssm:us-west-2:123456789012:parameter/truster/key:stable"},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					SecretID, Name string
					WithDecryption bool
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Error(err)
				}
				if !strings.Contains(r.Header.Get("Authorization"), "/us-west-2/") {
					t.Error("request did not use the configured region")
				}
				if tc.provider == "aws-parameter-store" {
					if req.Name != tc.ref || !req.WithDecryption {
						t.Errorf("unexpected parameter request: %+v", req)
					}
					_, _ = io.WriteString(w, `{"Parameter":{"Value":"value\n","Version":7}}`)
				} else {
					if req.SecretID != tc.ref {
						t.Errorf("unexpected secret ID: %q", req.SecretID)
					}
					_, _ = io.WriteString(w, `{"SecretString":"value\n"}`)
				}
			}))
			defer server.Close()
			t.Setenv("AWS_ENDPOINT_URL", server.URL)
			p, cleanup, err := NewProvider(t.Context(), config.SecretsConfig{Provider: tc.provider, AWSRegion: "us-west-2"})
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			if got, err := p.GetSecret(t.Context(), tc.ref); err != nil || got != "value\n" {
				t.Fatalf("GetSecret = %q, %v", got, err)
			}
		})
	}
}

// referenceStore echoes the adapter call so a dropped version or project is visible.
type referenceStore struct{ adapters.Store }

// Get identifies a read without a selector.
func (referenceStore) Get(_ context.Context, name string, _ ...adapters.ReadOption) (adapters.Secret, error) {
	return adapters.Secret{Value: []byte(name)}, nil
}

// GetVersion identifies a read of a specific version or alias.
func (referenceStore) GetVersion(_ context.Context, name, version string, _ ...adapters.ReadOption) (adapters.Secret, error) {
	return adapters.Secret{Value: []byte(name + "@" + version)}, nil
}

// TestCloudReferences exercises Truster's configured parsers with offline reads.
func TestCloudReferences(t *testing.T) {
	adc := filepath.Join(t.TempDir(), "adc.json")
	if err := os.WriteFile(adc, []byte(`{"type":"authorized_user","client_id":"test","client_secret":"test","refresh_token":"test"}`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adc)
	for _, tc := range []struct{ provider, ref, want string }{
		{"google-secret-manager", "projects/one/secrets/key/versions/7", "projects/one/secrets/key@7"},
		{"google-secret-manager", "projects/two/secrets/key/versions/latest", "projects/two/secrets/key@latest"},
		{"google-secret-manager", "projects/one/secrets/key/versions/stable", "projects/one/secrets/key@stable"},
		{"google-secret-manager", "projects/one/secrets/key/versions/", ""},
		{"azure", "truster-signing-key", "truster-signing-key"},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			provider, cleanup, err := NewProvider(t.Context(), config.SecretsConfig{Provider: tc.provider, AzureKeyVaultURL: "https://my-vault.vault.azure.net/"})
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			p := provider.(cloudProvider)
			p.store = referenceStore{}
			got, err := p.GetSecret(t.Context(), tc.ref)
			if tc.want == "" {
				if !errors.Is(err, adapters.ErrInvalidName) {
					t.Fatalf("expected invalid reference, got %v", err)
				}
			} else if err != nil || got != tc.want {
				t.Fatalf("GetSecret = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}
