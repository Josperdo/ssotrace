package diagnose

import (
	"fmt"

	"github.com/Josperdo/ssotrace/internal/flow"
	"github.com/Josperdo/ssotrace/internal/oidc"
)

// unansweredAuthorization is OIDC011: an authorization request with no
// callback. It is the OIDC counterpart of SAML005's "never answered".
type unansweredAuthorization struct{}

func (unansweredAuthorization) ID() string { return "OIDC011" }

func (unansweredAuthorization) Check(ctx Context) []Finding {
	flows := oidcFlows(ctx)
	var out []Finding
	answered := 0
	for i := range flows {
		a := flows[i].Authorization
		switch {
		case a == nil:
		case flows[i].Callback != nil:
			answered++
		case a.HTTPStatus >= 400:
			// The IdP rejected the request outright; that is OIDC001's.
		case resent(flows, i):
			// The later copy of this request decides the outcome.
		default:
			out = append(out, unansweredFinding(i, a))
		}
	}
	if len(out) == 0 && answered > 0 {
		return []Finding{passFinding("OIDC011", "Every sign-in request was answered",
			fmt.Sprintf("Found the callback for %s.", plural(answered, "authorization request")))}
	}
	return out
}

// resent reports whether the request in flows[i] was sent again later with
// the same state. Some IdPs pass the browser through the authorization
// endpoint more than once in a single sign-in, and only the last trip gets
// the callback; warning about the others would flag a working login.
func resent(flows []flow.OIDCFlow, i int) bool {
	state := flows[i].Authorization.Params.State
	if state == "" {
		return false
	}
	for j := i + 1; j < len(flows); j++ {
		if a := flows[j].Authorization; a != nil && a.Params.State == state {
			return true
		}
	}
	return false
}

func unansweredFinding(i int, a *flow.OIDCAuthorization) Finding {
	f := Finding{
		RuleID: "OIDC011", OIDCFlow: flowRef(i), Severity: Warn,
		Title: "Sign-in request was never answered",
		Detail: "The browser went to the IdP to sign in, but no callback to the application appears in this capture. " +
			"Either the user stopped at the IdP's sign-in page, the IdP showed an error page, or recording stopped too early.",
		Fix: "Look at the IdP pages that follow this request in the capture for an error message. If the user did sign in, capture again " +
			"and keep recording until the application shows its error.",
		Evidence: []Evidence{
			{Label: "Authorization request", Value: sentWhere(a.Sent)},
			{Label: "IdP HTTP status", Value: statusText(a.HTTPStatus)},
		},
	}
	if answerCanBeInvisible(a.Params) {
		f.Severity = Info
		f.Title = "Answer to the sign-in request is not visible"
		f.Detail = "This request asks the IdP to answer inside the browser page (in the URL fragment or a script message). " +
			"A HAR does not always record that, so ssotrace cannot tell whether the sign-in was answered."
		f.Fix = "If the sign-in failed, look for an error on the IdP pages that follow this request, or in the browser's console."
	}
	return f
}

// answerCanBeInvisible reports whether the response mode delivers the
// answer without an HTTP request that carries it. Without an explicit
// response_mode, any response_type that returns a token uses the fragment
// (OAuth 2.0 Multiple Response Type Encoding Practices §5).
func answerCanBeInvisible(p *oidc.AuthorizationRequest) bool {
	switch p.ResponseMode {
	case "fragment", "web_message":
		return true
	case "":
		return hasWord(p.ResponseType, "token") || hasWord(p.ResponseType, "id_token")
	}
	return false
}
