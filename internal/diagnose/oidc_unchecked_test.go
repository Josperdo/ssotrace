package diagnose

import (
	"strings"
	"testing"

	"github.com/Josperdo/ssotrace/internal/har"
	"github.com/Josperdo/ssotrace/internal/testutil"
)

// keep cuts the capture to its first n entries: 1 is the authorization
// request, 2 adds the callback, 3 adds the token call.
func keep(n int) func(*har.HAR) {
	return func(h *har.HAR) { h.Log.Entries = h.Log.Entries[:n] }
}

func tokenAnswer(body string) func(*testutil.OIDCLoginOptions) {
	return func(o *testutil.OIDCLoginOptions) { o.TokenBody = body }
}

func noTokenBody(h *har.HAR) {
	h.Log.Entries[len(h.Log.Entries)-1].Response.Content = har.Content{}
}

func TestOIDC010UnreadableToken(t *testing.T) {
	runOIDCCases(t, unreadableToken{}, []oidcCase{
		{name: "readable", want: []string{"pass Tokens readable"}},
		{name: "garbage id token", edit: tokenAnswer(tokenBody("not-a-jwt")), want: []string{"fail Token could not be read"}},
		{name: "garbage response", edit: tokenAnswer("[scrubbed]"), want: []string{"fail Token could not be read"}},
		{name: "response without tokens", edit: tokenAnswer(`{"hello":"world"}`), want: []string{"fail Token could not be read"}},
		{name: "encrypted id token", edit: tokenAnswer(tokenBody("a.b.c.d.e")), want: []string{"info ID token is encrypted"}},
		{
			name: "garbage id token in the callback",
			edit: func(o *testutil.OIDCLoginOptions) { o.Delivery = "form_post" },
			har: func(h *har.HAR) {
				keep(2)(h)
				p := h.Log.Entries[1].Request.PostData
				p.Text += "&id_token=not-a-jwt"
				p.Params = nil
			},
			want: []string{"fail Token could not be read"},
		},
		{
			name: "plain oauth has no id token",
			edit: tokenAnswer(`{"access_token":"opaque-at-0123456789","token_type":"Bearer"}`),
			want: []string{"pass Tokens readable"},
		},
		{name: "refused token call is OIDC007's", edit: func(o *testutil.OIDCLoginOptions) { o.TokenStatus, o.TokenBody = 502, "<html>" }},
		{name: "missing body is OIDC012's", har: noTokenBody},
	})
}

func TestOIDC010NeverShowsTheToken(t *testing.T) {
	const planted = "planted-live-credential"
	for _, body := range []string{planted, tokenBody(planted)} {
		f := only(t, unreadableToken{}, oidcCtx(t, oidcCase{edit: tokenAnswer(body)}))
		if findingMentions(f, planted) {
			t.Errorf("finding leaks the token: %+v", f)
		}
	}
}

func TestOIDC011Unanswered(t *testing.T) {
	runOIDCCases(t, unansweredAuthorization{}, []oidcCase{
		{name: "answered", want: []string{"pass Every sign-in request was answered"}},
		{name: "never answered", har: keep(1), want: []string{"warn Sign-in request was never answered"}},
		{
			name: "error page with a normal status",
			har:  onlyAuthorization(200, "<p>Something went wrong</p>"),
			want: []string{"warn Sign-in request was never answered"},
		},
		{name: "rejected request is OIDC001's", har: onlyAuthorization(400, "")},
		{
			name: "request passed through twice, then answered",
			har: func(h *har.HAR) {
				h.Log.Entries = append([]har.Entry{h.Log.Entries[0]}, h.Log.Entries...)
			},
			want:   []string{"pass Every sign-in request was answered"},
			reason: "IdPs revisit the authorization endpoint within one sign-in",
		},
		{
			name: "request passed through twice, never answered",
			har: func(h *har.HAR) {
				h.Log.Entries = []har.Entry{h.Log.Entries[0], h.Log.Entries[0]}
			},
			want: []string{"warn Sign-in request was never answered"},
		},
		{
			name: "fragment response mode",
			edit: func(o *testutil.OIDCLoginOptions) { o.Delivery = "fragment" },
			har:  keep(1),
			want: []string{"info Answer to the sign-in request is not visible"},
		},
		{
			name: "implicit flow defaults to the fragment",
			edit: func(o *testutil.OIDCLoginOptions) { o.ResponseType = "id_token token" },
			har:  keep(1),
			want: []string{"info Answer to the sign-in request is not visible"},
		},
		{
			name: "implicit flow with form_post is visible",
			edit: func(o *testutil.OIDCLoginOptions) { o.ResponseType, o.Delivery = "id_token", "form_post" },
			har:  keep(1),
			want: []string{"warn Sign-in request was never answered"},
		},
	})
}

func TestOIDC012TokenStep(t *testing.T) {
	runOIDCCases(t, tokenStepNotVisible{}, []oidcCase{
		{name: "visible", want: []string{"pass Token step visible"}},
		{name: "server-side app", har: keep(2), want: []string{"info Token step is not visible"}},
		{name: "body not saved", har: noTokenBody, want: []string{"info Token response was not saved"}},
		{name: "sign-in refused", edit: func(o *testutil.OIDCLoginOptions) { o.Error = "access_denied" }},
		{name: "never answered", har: keep(1)},
		{
			name: "state mismatch",
			edit: func(o *testutil.OIDCLoginOptions) { o.CallbackState = testutil.Ptr("st-another-tab-0001") },
			har:  keep(2),
		},
	})
}

// TestHealthyOIDCLoginStaysClean guards against the new rules adding noise
// to a login where everything is visible and correct.
func TestHealthyOIDCLoginStaysClean(t *testing.T) {
	reg, err := DefaultRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range Run(oidcCtx(t, oidcCase{keys: true}), reg) {
		if f.Severity != Pass && strings.HasPrefix(f.RuleID, "OIDC") {
			t.Errorf("unexpected %v %s: %s", f.Severity, f.RuleID, f.Title)
		}
	}
}

func TestOIDC013MissingIDToken(t *testing.T) {
	noIDToken := tokenAnswer(`{"access_token":"opaque-at-0123456789","token_type":"Bearer","scope":"profile"}`)
	plainOAuth := func(h *har.HAR) {
		// The fixture asks for "openid profile"; drop openid.
		r := &h.Log.Entries[0].Request
		r.URL = strings.Replace(r.URL, "scope=openid+profile", "scope=profile", 1)
		r.QueryString = nil
	}
	runOIDCCases(t, missingIDToken{}, []oidcCase{
		{name: "id token issued", want: []string{"pass ID token issued"}},
		{name: "openid asked, no id token", edit: noIDToken, want: []string{"fail No ID token in the token response"}},
		{name: "plain oauth needs none", edit: noIDToken, har: plainOAuth},
		{name: "unreadable id token is OIDC010's", edit: tokenAnswer(tokenBody("not-a-jwt")), want: []string{"pass ID token issued"}},
		{name: "refused call is OIDC007's", edit: func(o *testutil.OIDCLoginOptions) { o.TokenStatus, o.TokenBody = 400, `{"error":"invalid_grant"}` }},
		{name: "no token step", har: keep(2)},
	})

	f := only(t, missingIDToken{}, oidcCtx(t, oidcCase{edit: noIDToken}))
	if evidence(f, "Granted scope") != "profile" || evidence(f, "Requested scope") != "openid profile" {
		t.Errorf("scope evidence = %+v", f.Evidence)
	}
}
