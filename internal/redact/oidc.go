package redact

import (
	"encoding/json"
	"strings"

	"github.com/Josperdo/ssotrace/internal/diagnose"
	"github.com/Josperdo/ssotrace/internal/har"
	"github.com/Josperdo/ssotrace/internal/oidc"
)

// tokenResponseKeys mark a JSON body as an OAuth token endpoint response.
// Error-only bodies are recognized by a standard "error" value instead.
var tokenResponseKeys = []string{"access_token", "id_token", "refresh_token", "token_type"}

// tokenResponse redacts a token endpoint's JSON answer instead of dropping
// it, because the ID token in it is what OIDC004, OIDC005, OIDC006, and
// OIDC009 check. The result is built from an allowlist:
//
//   - id_token and access_token go through the JWT redactor (diagnostic
//     claims kept, identifying claims masked, signature removed; an opaque
//     access token becomes [redacted]),
//   - refresh_token becomes [redacted], so its presence is still visible,
//   - error keeps only a standard OAuth value, and error_description only
//     its codes,
//   - token_type, scope, and the lifetimes are kept,
//   - everything else is dropped.
//
// It reports false for any other body, which then gets the usual stub.
func (r *redactor) tokenResponse(c *har.Content) (string, bool) {
	if !strings.Contains(strings.ToLower(c.MimeType), "json") {
		return "", false
	}
	raw, err := c.Bytes()
	if err != nil {
		return "", false
	}
	var in map[string]any
	if json.Unmarshal(raw, &in) != nil {
		return "", false
	}
	return r.tokenFields(in)
}

// tokenCallBody redacts the answer to a token request. stub is what the
// general body rules made of it. Two things differ from other bodies:
//
//   - A readable answer is kept even when its content type is not JSON,
//     because diagnosis reads it whatever the type says.
//   - An unreadable answer leaves a fixed marker, not an empty body. Empty
//     means "the browser did not save it", a different diagnosis (OIDC012)
//     from "it was damaged" (OIDC010).
func (r *redactor) tokenCallBody(c *har.Content, stub string) string {
	if c.Text == "" {
		return stub
	}
	raw, err := c.Bytes()
	if err == nil {
		// The same parser diagnosis uses decides what counts as readable.
		_, err = oidc.ParseTokenResponse(raw)
	}
	if err != nil {
		marker := "[ssotrace: unreadable token response removed by redaction"
		if codes := diagnose.ErrorCodesInBody(c); len(codes) > 0 {
			marker += "; IdP error codes: " + diagnose.FormatBodyCodes(codes)
		}
		return marker + "]"
	}
	var in map[string]any
	if json.Unmarshal(raw, &in) == nil {
		if text, ok := r.tokenFields(in); ok {
			return text
		}
	}
	if stub == "" {
		return "[ssotrace: token response without tokens removed by redaction]"
	}
	return stub
}

// tokenFields rebuilds a token response from the allowlist described at
// tokenResponse. It reports false if in is not a token response.
func (r *redactor) tokenFields(in map[string]any) (string, bool) {
	if !isTokenResponse(in) {
		return "", false
	}

	out := map[string]any{}
	for k, v := range in {
		s, isString := v.(string)
		if isString && s == "" {
			// A marker here would claim a value that was never there.
			continue
		}
		switch k {
		case "id_token", "access_token":
			if isString {
				out[k] = r.jwt(s)
			}
		case "refresh_token":
			out[k] = Redacted
		case "error":
			if isString && diagnose.IsOAuthError(s) {
				out[k] = s
			}
		case "error_description":
			if isString {
				out[k] = keepCodesOnly(s, codesInBodyText(s))
			}
		case "token_type", "scope":
			if isString {
				out[k] = r.scrub(s)
			}
		case "expires_in", "refresh_expires_in":
			if _, isNumber := v.(float64); isNumber {
				out[k] = v
			}
		}
	}
	// encoding/json sorts map keys, so the output is deterministic.
	b, err := json.Marshal(out)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func isTokenResponse(m map[string]any) bool {
	for _, k := range tokenResponseKeys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	e, ok := m["error"].(string)
	return ok && diagnose.IsOAuthError(e)
}
