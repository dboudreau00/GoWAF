package logstore

import (
	"net/url"
	"slices"
	"strings"
)

var (
	sensitiveNames = []string{"auth", "code", "key", "sid", "sig"}
	sensitiveParts = []string{"pass", "pwd", "token", "secret", "apikey", "api_key", "api-key",
		"session", "jwt", "credential", "signature", "authorization"}
)

// RedactQuery replaces the values of sensitive parameters in a raw query
// string. extra names further parameters, matched exactly and without case.
func RedactQuery(raw string, extra []string) string {
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		name, _, hasValue := strings.Cut(part, "=")
		if hasValue && isSensitive(name, extra) {
			parts[i] = name + "=REDACTED"
		}
	}
	return strings.Join(parts, "&")
}

func isSensitive(name string, extra []string) bool {
	if dec, err := url.QueryUnescape(name); err == nil {
		name = dec
	}
	name = strings.ToLower(name)
	return slices.Contains(sensitiveNames, name) ||
		slices.ContainsFunc(sensitiveParts, func(p string) bool { return strings.Contains(name, p) }) ||
		slices.ContainsFunc(extra, func(e string) bool { return strings.EqualFold(e, name) })
}
