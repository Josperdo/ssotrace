package diagnose

import (
	"fmt"

	"github.com/Josperdo/ssotrace/internal/flow"
)

// unreadableMessage is SAML015: a SAMLRequest or SAMLResponse is in the
// capture but cannot be decoded. The other SAML rules only see messages
// that decoded, so without this one a damaged message would go unmentioned.
type unreadableMessage struct{}

func (unreadableMessage) ID() string { return "SAML015" }

func (unreadableMessage) Check(ctx Context) []Finding {
	if ctx.SAML == nil {
		return nil
	}
	bad := unreadableSAML(ctx)
	if len(bad) == 0 {
		// Every message in a flow was decoded; no flows, nothing to vouch for.
		if len(ctx.SAML.Flows) == 0 {
			return nil
		}
		return []Finding{passFinding("SAML015", "SAML messages readable", "Every SAML request and response in the capture could be decoded.")}
	}

	f := Finding{
		RuleID:   "SAML015",
		Severity: Fail,
		Title:    "SAML message could not be read",
		Detail: fmt.Sprintf("%s in the capture could not be decoded, so ssotrace could not check what the message says. "+
			"Usually the file was edited or passed through another redaction tool, or the message was cut off. "+
			"If the HAR is an untouched browser export, the application or IdP really sent a damaged message, and that alone breaks the login.",
			plural(len(bad), "SAML message")),
		Fix: "Export the HAR again directly from the browser's developer tools and run ssotrace on that original file. " +
			"If the message is still unreadable, look for an error at the sender: the IdP for a SAMLResponse, the application for a SAMLRequest.",
	}
	for i, m := range bad {
		if i == maxExamplesShown {
			f.Evidence = append(f.Evidence, Evidence{Label: "Not shown", Value: fmt.Sprintf("%d more", len(bad)-i)})
			break
		}
		f.Evidence = append(f.Evidence,
			Evidence{Label: m.Param, Value: where(m)},
			Evidence{Label: "Reason", Value: m.Error})
	}
	return []Finding{f}
}

// unreadableSAML returns the messages that could not be decoded. Artifacts
// never appear: they are references, so there is nothing to decode.
func unreadableSAML(ctx Context) []*flow.SAMLMessage {
	if ctx.SAML == nil {
		return nil
	}
	var out []*flow.SAMLMessage
	for i := range ctx.SAML.Other {
		if m := &ctx.SAML.Other[i]; m.Error != "" {
			out = append(out, m)
		}
	}
	return out
}
