// Truster <https://truster.dev>
// Copyright The Truster Authors
// SPDX-License-Identifier: Apache-2.0

package email

import "github.com/truster-dev/truster/v3/internal/config"

// Verified reports whether an upstream email is verified enough for the
// configured verification mode. providerVerified is the provider's
// email_verified assertion; localVerified reports whether the same connector
// account previously verified the email with a one-time code. When it returns
// false, sign-in must send a one-time code or deny the user, and refresh
// revokes the grant. A nil cfg, from an omitted email block, uses the default mode.
func Verified(cfg *config.EmailConfig, providerVerified, localVerified bool) bool {
	var mode config.VerificationMode
	if cfg != nil {
		mode = cfg.VerificationMode
	}
	switch mode.Resolved() {
	case config.VerificationDisabled:
		return true
	case config.VerificationProvider:
		return providerVerified || localVerified
	default:
		return localVerified
	}
}
