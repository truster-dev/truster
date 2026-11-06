// Truster <https://truster.dev>
// Copyright The Truster Authors
// SPDX-License-Identifier: Apache-2.0

package email

import (
	"testing"

	"github.com/truster-dev/truster/v3/internal/config"
)

// TestVerified verifies each mode's acceptance of verification evidence.
func TestVerified(t *testing.T) {
	tests := []struct {
		name             string
		email            *config.EmailConfig
		providerVerified bool
		localVerified    bool
		want             bool
	}{
		{"omitted config rejects unverified assertion", nil, false, false, false},
		{"omitted config trusts current assertion", nil, true, false, true},
		{"unset mode rejects unverified assertion", &config.EmailConfig{}, false, false, false},
		{"disabled accepts unverified assertion", &config.EmailConfig{VerificationMode: "disabled"}, false, false, true},
		{"provider trusts current assertion", &config.EmailConfig{VerificationMode: "provider"}, true, false, true},
		{"provider rejects unverified assertion", &config.EmailConfig{VerificationMode: "provider"}, false, false, false},
		{"provider accepts prior local verification", &config.EmailConfig{VerificationMode: "provider"}, false, true, true},
		{"strict ignores provider assertion", &config.EmailConfig{VerificationMode: "strict"}, true, false, false},
		{"strict accepts prior local verification", &config.EmailConfig{VerificationMode: "strict"}, false, true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Verified(tt.email, tt.providerVerified, tt.localVerified); got != tt.want {
				t.Fatalf("Verified() = %v, want %v", got, tt.want)
			}
		})
	}
}
