package diagnose

import (
	"fmt"
	"net/http"
)

// missingIDToken is OIDC013: the sign-in asked for OpenID Connect (the
// openid scope), the token request succeeded, but no ID token came back.
// OIDC Core §3.1.3.3 requires one in that answer, and OIDC client libraries
// stop with an error like "id_token not present" when it is missing.
type missingIDToken struct{}

func (missingIDToken) ID() string { return "OIDC013" }

func (missingIDToken) Check(ctx Context) []Finding {
	flows := oidcFlows(ctx)
	var out []Finding
	checked := 0
	for i := range flows {
		a, t := flows[i].Authorization, flows[i].Token
		// Only a readable, successful answer with an access token can be
		// judged here. A refused or blocked call is OIDC007's, an
		// unreadable one or one with no tokens at all is OIDC010's.
		if a == nil || !a.Params.OpenID() || t == nil || t.HTTPStatus != http.StatusOK || t.CORSBlocked() ||
			t.Response == nil || !t.Response.HasAccessToken {
			continue
		}
		checked++
		if t.Response.IDToken != nil || t.Response.IDTokenError != "" {
			continue
		}
		ev := []Evidence{
			{Label: "Token response", Value: sentWhere(t.Sent)},
			{Label: "Requested scope", Value: truncate(a.Params.Scope, 200)},
		}
		if s := t.Response.Scope; s != "" {
			ev = append(ev, Evidence{Label: "Granted scope", Value: truncate(s, 200)})
		}
		out = append(out, Finding{
			RuleID: "OIDC013", OIDCFlow: flowRef(i), Severity: Fail,
			Title: "No ID token in the token response",
			Detail: "The sign-in asked for OpenID Connect (the openid scope), and the token request succeeded, but the answer has no id_token. " +
				"An OpenID Connect application needs it to know who signed in, so it rejects the sign-in.",
			Fix: "In the IdP, make sure this client may use OpenID Connect and the openid scope (if \"Granted scope\" is shown and lacks openid, " +
				"the IdP dropped it). If the client is set up for plain OAuth 2.0, either configure it for OpenID Connect or stop the application asking for the openid scope.",
			Evidence: ev,
		})
	}
	if len(out) == 0 && checked > 0 {
		return []Finding{passFinding("OIDC013", "ID token issued",
			fmt.Sprintf("Every OpenID Connect token response (%d) contains an ID token.", checked))}
	}
	return out
}
