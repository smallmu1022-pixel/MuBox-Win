package agent

import "regexp"

// Masking rules for anything the advisor may quote (log lines,
// error samples). Node names and fingerprint IDs are display data
// and stay; credentials never survive MaskText.
var (
	uuidRe     = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	urlUserRe  = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s:]+(?::[^/@\s]*)?@`)
	kvSecretRe = regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|secret|uuid|username|user|auth|key)\s*[:=]\s*[^\s,;]+`)
	// Long base64-ish blobs (keys/certs) — 40+ chars with mixed case.
	blobRe = regexp.MustCompile(`\b[A-Za-z0-9+/]{40,}={0,2}\b`)
)

// MaskText redacts credential-shaped substrings from a line of text
// before it can reach advice evidence, audit logs or serialization.
func MaskText(s string) string {
	s = urlUserRe.ReplaceAllString(s, "${1}***@")
	s = uuidRe.ReplaceAllString(s, "***")
	s = kvSecretRe.ReplaceAllString(s, "${1}=***")
	s = blobRe.ReplaceAllString(s, "***")
	return s
}
