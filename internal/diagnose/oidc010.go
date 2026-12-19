package diagnose

import (
	"fmt"
	"net/http"

	"github.com/Josperdo/ssotrace/internal/flow"
	"github.com/Josperdo/ssotrace/internal/oidc"
)

// unreadableToken is OIDC010: an ID token or token response is in the
// capture but cannot be decoded. The other token rules only see tokens that
// decoded, so without this one a damaged token would go unmentioned.
//
// An encrypted ID token is also unreadable, but on purpose: only the client
// has the key. That is a note, not a failure.
type unreadableToken struct{}

func (unreadableToken) ID() string { return "OIDC010" }

func (unreadableToken) Check(ctx Context) []Finding {
	flows := oidcFlows(ctx)
	var out []Finding
	seen := 0
	check := func(i int, label string, s flow.Sent, reason string) {
		seen++
		if reason != "" {
			out = append(out, unreadableTokenFinding(i, label, s, reason))
		}
	}
	for i := range flows {
		if cb := flows[i].Callback; cb != nil && (cb.Params.IDToken != nil || cb.Params.IDTokenError != "") {
			check(i, "ID token (callback)", cb.Sent, cb.Params.IDTokenError)
		}
		// A refused or blocked token call has no tokens to read, and OIDC007
		// already explains it. A body the HAR does not have is OIDC012's.
		t := flows[i].Token
		if t == nil || t.HTTPStatus != http.StatusOK || t.CORSBlocked() || bodyNotSaved(t) {
			continue
		}
		switch r := t.Response; {
		case r == nil:
			check(i, "Token response", t.Sent, t.ResponseError)
		case r.IDToken == nil && r.IDTokenError == "" && !r.HasAccessToken:
			check(i, "Token response", t.Sent, "it contains no access_token or id_token")
		default:
			check(i, "ID token (token response)", t.Sent, r.IDTokenError)
		}
	}
	if len(out) == 0 && seen > 0 {
		return []Finding{passFinding("OIDC010", "Tokens readable",
			fmt.Sprintf("Read tokens from %s.", plural(seen, "message")))}
	}
	return out
}

func unreadableTokenFinding(i int, label string, s flow.Sent, reason string) Finding {
	ev := []Evidence{{Label: label, Value: sentWhere(s)}, {Label: "Reason", Value: reason}}
	if reason == oidc.ErrEncrypted.Error() {
		return Finding{
			RuleID: "OIDC010", OIDCFlow: flowRef(i), Severity: Info,
			Title:  "ID token is encrypted",
			Detail: "The IdP encrypted the ID token for the application, so ssotrace cannot check its audience, times, nonce, or signature.",
			Fix: "Nothing is wrong with the capture. If the application rejects the token, check its logs, and that the IdP encrypts with " +
				"the application's current key.",
			Evidence: ev,
		}
	}
	return Finding{
		RuleID: "OIDC010", OIDCFlow: flowRef(i), Severity: Fail,
		Title: "Token could not be read",
		Detail: "The capture has a token or token response that could not be decoded, so ssotrace could not check it. " +
			"Usually the file was edited or passed through another redaction tool. " +
			"If the HAR is an untouched browser export, the application received the same damaged data, and that alone breaks the login.",
		Fix: "Export the HAR again directly from the browser's developer tools and run ssotrace on that original file. " +
			"If the token is still unreadable, check the IdP, and any proxy or gateway in front of it.",
		Evidence: ev,
	}
}

// bodyNotSaved reports whether the token call was answered but the HAR has
// no response body for it.
func bodyNotSaved(t *flow.OIDCToken) bool {
	return t.Response == nil && t.ResponseError == ""
}
