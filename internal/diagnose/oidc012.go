package diagnose

import (
	"fmt"
	"net/http"
)

// tokenStepNotVisible is OIDC012: the application got an authorization
// code, but the capture does not show what happened when it was redeemed.
// That is normal for server-side applications, so it is a note. It exists
// so the reader knows the last step of the login was not checked.
type tokenStepNotVisible struct{}

func (tokenStepNotVisible) ID() string { return "OIDC012" }

func (tokenStepNotVisible) Check(ctx Context) []Finding {
	flows := oidcFlows(ctx)
	var out []Finding
	visible := 0
	for i := range flows {
		f := &flows[i]
		switch t := f.Token; {
		case t != nil && t.HTTPStatus == http.StatusOK && !t.CORSBlocked() && bodyNotSaved(t):
			out = append(out, Finding{
				RuleID: "OIDC012", OIDCFlow: flowRef(i), Severity: Info,
				Title:  "Token response was not saved in this capture",
				Detail: "The token request succeeded, but the HAR has no body for the answer, so ssotrace could not check the tokens.",
				Fix: "To check the tokens, capture the sign-in again and export it with response content " +
					"(some browsers leave out bodies that are large or no longer in memory).",
				Evidence: []Evidence{{Label: "Token request", Value: sentWhere(t.Sent)}},
			})
		case t != nil:
			visible++
		case f.Callback == nil || f.Callback.Params.Code == "" || f.Callback.Params.Error != "":
			// No code was issued, so there is no token step to look for.
		case f.StateMismatch || f.Repeats != nil:
			// The application should refuse this callback, so a missing
			// token step is expected. OIDC002 covers a state mismatch.
		default:
			out = append(out, Finding{
				RuleID: "OIDC012", OIDCFlow: flowRef(i), Severity: Info,
				Title: "Token step is not visible in this capture",
				Detail: "The application received an authorization code, but no token request for it appears in the capture. " +
					"That is normal when the application's server redeems the code: the call never passes through the browser. " +
					"ssotrace checked the sign-in up to this point and nothing after it.",
				Fix: "If the sign-in still fails, check the application's own server logs for the token request. " +
					"If this is a browser app, it stopped before redeeming the code: check the browser's console.",
				Evidence: []Evidence{{Label: "Callback", Value: sentWhere(f.Callback.Sent)}},
			})
		}
	}
	if len(out) == 0 && visible > 0 {
		return []Finding{passFinding("OIDC012", "Token step visible",
			fmt.Sprintf("The capture shows %s.", plural(visible, "token request")))}
	}
	return out
}
