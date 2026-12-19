package diagnose

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Josperdo/ssotrace/internal/flow"
	"github.com/Josperdo/ssotrace/internal/har"
	"github.com/Josperdo/ssotrace/internal/testutil"
)

// These tests share one promise: a capture ssotrace could not check must
// never look like a capture with no problems.

// traced builds a Context from raw entries the way the CLI does.
func traced(entries ...har.Entry) Context {
	h := testutil.NewHAR(entries...)
	return Context{HAR: h, SAML: flow.TraceSAML(h), OIDC: flow.TraceOIDC(h), ClockSkew: DefaultClockSkew}
}

func formPost(param, value string) har.Entry {
	return testutil.PostFormEntry("https://app.example.com/endpoint", url.Values{param: {value}}, testutil.RefTime.Add(time.Second), 200)
}

func authnRequest(t *testing.T, status int) har.Entry {
	t.Helper()
	o := testutil.DefaultAuthnRequestOptions()
	return testutil.GetEntry(t, testutil.RedirectURL(t, o.Destination, testutil.AuthnRequest(t, o), "", nil), testutil.RefTime, status)
}

func logoutRequest() har.Entry {
	return formPost("SAMLRequest", base64.StdEncoding.EncodeToString([]byte(
		`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_1" Version="2.0"/>`)))
}

const unreadable = "not-a-saml-message"

func TestUncheckedCaptures(t *testing.T) {
	refresh := formPost("grant_type", "refresh_token")
	artifact := formPost("SAMLart", "AAQAAMFbLinlXaCM")

	tests := []struct {
		name     string
		ctx      Context
		want     string // the failing rule; "" = no FAIL expected
		wantText string
	}{
		{"unreadable response", traced(formPost("SAMLResponse", unreadable)), "SAML015", "SAMLResponse"},
		{"empty response", traced(formPost("SAMLResponse", "")), "SAML015", "value is empty"},
		{"good request, unreadable response", traced(authnRequest(t, 200), formPost("SAMLResponse", unreadable)), "SAML015", "1 SAML message"},
		{"artifact only", traced(artifact), "HAR005", "1 SAML artifact"},
		{"logout only", traced(logoutRequest()), "HAR005", "logout"},
		{"token refresh only", traced(refresh), "HAR005", "1 token request outside a login"},
		{"no sso traffic", traced(testutil.GetEntry(t, "https://app.example.com/", testutil.RefTime, 200)), "HAR001", ""},
		{"healthy login", samlCtx(t, normal), "", ""},
	}
	reg, err := DefaultRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fails []Finding
			for _, f := range Run(tt.ctx, reg) {
				if f.Severity == Fail {
					fails = append(fails, f)
				}
			}
			if tt.want == "" {
				if len(fails) != 0 {
					t.Errorf("unexpected failures: %+v", fails)
				}
				return
			}
			// Exactly one: the rules must not pile on for a single cause.
			if len(fails) != 1 || fails[0].RuleID != tt.want {
				t.Fatalf("failures = %+v, want exactly one from %s", fails, tt.want)
			}
			if fails[0].Fix == "" {
				t.Error("FAIL finding has no fix text")
			}
			if !findingMentions(fails[0], tt.wantText) && evidence(fails[0], tt.wantText) == "" {
				t.Errorf("finding does not mention %q: %+v", tt.wantText, fails[0])
			}
		})
	}
}

func TestHAR005Pass(t *testing.T) {
	login := testutil.NewSAMLLogin(t, testutil.DefaultAuthnRequestOptions(), testutil.DefaultResponseOptions())
	if f := only(t, noLoginToCheck{}, traced(login.HAR.Log.Entries...)); f.Severity != Pass {
		t.Errorf("severity = %v, want Pass", f.Severity)
	}
}

func TestSAML015(t *testing.T) {
	if f := only(t, unreadableMessage{}, samlCtx(t, normal)); f.Severity != Pass {
		t.Errorf("readable login: severity = %v, want Pass", f.Severity)
	}

	var many []har.Entry
	for range maxExamplesShown + 2 {
		many = append(many, formPost("SAMLResponse", unreadable))
	}
	f := only(t, unreadableMessage{}, traced(many...))
	if got := countLabel(f, "Reason"); got != maxExamplesShown {
		t.Errorf("listed %d messages, want %d", got, maxExamplesShown)
	}
	if got := evidence(f, "Not shown"); got != "2 more" {
		t.Errorf("Not shown = %q, want %q", got, "2 more")
	}
	// The message may be a damaged but real credential.
	for _, e := range f.Evidence {
		if strings.Contains(e.Value, unreadable) {
			t.Errorf("evidence leaks message content: %+v", e)
		}
	}
}

// TestSAML005UncheckableAnswer: an answer ssotrace cannot read is still an
// answer, so the rule must not claim the request was never answered.
func TestSAML005UncheckableAnswer(t *testing.T) {
	tests := []struct {
		name     string
		entries  []har.Entry
		wantSev  Severity
		wantText string
	}{
		{"unreadable response", []har.Entry{authnRequest(t, 200), formPost("SAMLResponse", unreadable)}, Warn, "could not be checked"},
		{"artifact", []har.Entry{authnRequest(t, 200), formPost("SAMLart", "AAQAAMFbLinlXaCM")}, Warn, "only a reference"},
		{"unreadable response came first", []har.Entry{formPost("SAMLResponse", unreadable), authnRequest(t, 200)}, Warn, "never answered"},
		{"logout is not an answer", []har.Entry{authnRequest(t, 200), logoutRequest()}, Warn, "never answered"},
		{"idp rejected the request", []har.Entry{authnRequest(t, 400), formPost("SAMLResponse", unreadable)}, Fail, "rejected"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := only(t, correlation{}, traced(tt.entries...))
			if f.Severity != tt.wantSev || !findingMentions(f, tt.wantText) {
				t.Errorf("got %v %+v, want %v mentioning %q", f.Severity, f, tt.wantSev, tt.wantText)
			}
		})
	}
}
