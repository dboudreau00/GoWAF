package waf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/dboudreau00/GoWAF/internal/config"
)

// inline appends the SecLang file at path, if one is configured.
func inline(b *strings.Builder, what, path string) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("waf: read %s: %w", what, err)
	}
	fmt.Fprintf(b, "\n%s\n", data)
	return nil
}

// Fingerprint summarizes every setting that affects the compiled engine, so the
// caller can skip an expensive rebuild when nothing relevant changed. The mode
// is left out on purpose: it does not alter the rules. Rule files are hashed by
// content, so editing one in place and reloading picks up the change.
func Fingerprint(c config.WAFConfig) string {
	h := sha256.New()
	fmt.Fprintf(h, "%v %d %d %d %s\n", c.InspectBody, c.MaxBodyBytes, c.MaxTextBytes, c.MaxBufferBytes, c.BodyLimitAction)
	fmt.Fprintf(h, "%v %d\n", c.InspectResponseBody, c.MaxResponseBodyBytes)
	fmt.Fprintf(h, "%d %d %d %q %q\n", c.ParanoiaLevel, c.AnomalyThreshold, c.OutboundAnomalyThreshold, c.AllowedMethods, c.AllowedContentTypes)
	for _, path := range []string{c.ExclusionsPath, c.CustomRulesPath} {
		data, err := os.ReadFile(path)
		fmt.Fprintf(h, "%q %d %v\n", path, len(data), err)
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil))
}
