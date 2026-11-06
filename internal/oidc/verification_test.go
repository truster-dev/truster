// Truster <https://truster.dev>
// Copyright The Truster Authors
// SPDX-License-Identifier: Apache-2.0

package oidc

import "testing"

// TestNormalizeEmail verifies normalization and rejection of non-bare addresses.
func TestNormalizeEmail(t *testing.T) {
	got, err := normalizeEmail(" User@Example.COM ")
	if err != nil || got != "user@example.com" {
		t.Fatalf("normalizeEmail() = %q, %v", got, err)
	}
	for _, invalid := range []string{"", "   ", "Display <user@example.com>", "not-an-email"} {
		if _, err := normalizeEmail(invalid); err == nil {
			t.Errorf("normalizeEmail(%q) succeeded", invalid)
		}
	}
}
