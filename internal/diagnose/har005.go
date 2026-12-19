package diagnose

import (
	"fmt"
	"strings"

	"github.com/Josperdo/ssotrace/internal/flow"
)

// noLoginToCheck is HAR005: the capture has SSO traffic, so HAR001 passes,
// but none of it is a login ssotrace can check. Without this rule such a
// file would produce no findings, and "nothing was checked" would look
// exactly like "nothing is wrong".
type noLoginToCheck struct{}

func (noLoginToCheck) ID() string { return "HAR005" }

func (noLoginToCheck) Check(ctx Context) []Finding {
	if ctx.HAR == nil || ctx.SAML == nil || ctx.OIDC == nil {
		return nil
	}
	if n := len(ctx.SAML.Flows) + len(ctx.OIDC.Flows); n > 0 {
		return []Finding{passFinding("HAR005", "Login found to check",
			fmt.Sprintf("The capture contains %s.", plural(n, "login attempt")))}
	}
	// No SSO traffic at all is HAR001's finding, and unreadable SAML
	// messages are SAML015's. Both explain the cause better than this can.
	if !hasSSOTraffic(ctx) || len(unreadableSAML(ctx)) > 0 {
		return nil
	}

	var artifacts, otherSAML int
	for _, m := range ctx.SAML.Other {
		if m.Binding == flow.BindingArtifact {
			artifacts++
		} else {
			otherSAML++
		}
	}
	var found []string
	if artifacts > 0 {
		found = append(found, plural(artifacts, "SAML artifact"))
	}
	if otherSAML > 0 {
		found = append(found, plural(otherSAML, "SAML logout or other non-login message"))
	}
	if n := len(ctx.OIDC.Other); n > 0 {
		found = append(found, plural(n, "token request")+" outside a login")
	}

	f := Finding{
		RuleID:   "HAR005",
		Severity: Fail,
		Title:    "No login could be checked",
		Detail: "The capture contains SSO traffic, but no login request or response that ssotrace can check. " +
			"This does not mean the login is healthy: nothing about it was tested.",
		Fix: `Capture the sign-in again. Sign out first or use a private window, turn on "Preserve log" (Firefox: "Persist Logs"), ` +
			"start from the application's sign-in page, and keep recording until you see the error.",
	}
	if len(found) > 0 {
		f.Evidence = []Evidence{{Label: "Found instead", Value: strings.Join(found, ", ")}}
	}
	if artifacts > 0 {
		f.Detail += " A SAML artifact is only a reference: the application fetches the real message from the IdP directly, so it never passes through the browser."
		f.Fix = "Check the application's own SAML logs, which have the message the artifact stood for. " +
			"To diagnose the login from a HAR, switch the application to the HTTP-POST binding and capture it again."
	}
	return []Finding{f}
}

func hasSSOTraffic(ctx Context) bool {
	for i := range ctx.HAR.Log.Entries {
		if flow.Detect(&ctx.HAR.Log.Entries[i]) != flow.None {
			return true
		}
	}
	return false
}
