package proxy

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/B-A-M-N/ocliv/internal/access"
	"github.com/B-A-M-N/ocliv/internal/protocol"
)

func TestHeaderFieldsMultiValueAndReservedStripping(t *testing.T) {
	in := http.Header{}
	in.Add("X-Multi", "alpha")
	in.Add("X-Multi", "beta, gamma")
	in.Add("Link", `<https://a.test>; rel="next"`)
	in.Add("Link", `<https://b.test>; rel="last"`)
	in.Add("Connection", "X-Custom-Hop")
	in.Add("X-Custom-Hop", "drop-me")
	in.Add("X-Forwarded-For", "1.2.3.4")
	in.Add("X-Ocliv-Verified-Scopes", "ocliv:write")
	in.Add(access.HeaderName, "secret-token")
	in.Add("Cookie", "a=1; "+access.CookieName+"=secret")

	fields := SanitizeVisitorHeaderFields(in)
	gotMulti := []string{}
	gotLink := []string{}
	for _, f := range fields {
		switch f.Name {
		case "X-Multi":
			gotMulti = append(gotMulti, f.Value)
		case "Link":
			gotLink = append(gotLink, f.Value)
		default:
			t.Fatalf("unexpected visitor header survived sanitization: %+v", f)
		}
	}
	if !reflect.DeepEqual(gotMulti, []string{"alpha", "beta, gamma"}) {
		t.Fatalf("X-Multi values = %#v, want [alpha, beta, gamma]", gotMulti)
	}
	if !reflect.DeepEqual(gotLink, []string{`<https://a.test>; rel="next"`, `<https://b.test>; rel="last"`}) {
		t.Fatalf("Link values = %#v", gotLink)
	}

	resp := http.Header{}
	resp.Add("Set-Cookie", "session=abc; Path=/; HttpOnly")
	resp.Add("Set-Cookie", access.CookieName+"=forged; Path=/")
	resp.Add("Set-Cookie", "prefs=dark; Path=/")
	resp.Add("X-Multi", "v1")
	resp.Add("X-Multi", "v2")
	resp.Add("Connection", "X-Drop-Resp")
	resp.Add("X-Drop-Resp", "nope")

	respFields := SanitizeResponseHeaderFields(resp)
	pub := http.Header{}
	ResponseHeaderFieldsToPublic(pub, respFields, nil)
	if !reflect.DeepEqual(pub.Values("Set-Cookie"), []string{
		"session=abc; Path=/; HttpOnly",
		"prefs=dark; Path=/",
	}) {
		t.Fatalf("public Set-Cookie = %#v", pub.Values("Set-Cookie"))
	}
	if !reflect.DeepEqual(pub.Values("X-Multi"), []string{"v1", "v2"}) {
		t.Fatalf("public X-Multi = %#v", pub.Values("X-Multi"))
	}
	if pub.Get("X-Drop-Resp") != "" {
		t.Fatalf("Connection-nominated response header leaked: %q", pub.Get("X-Drop-Resp"))
	}

	// Backward-compatible fallback when HeaderFields is empty (older publisher).
	pubFallback := http.Header{}
	ResponseHeaderFieldsToPublic(pubFallback, nil, map[string]string{
		"X-Legacy":   "ok",
		"Set-Cookie": "a=1\n" + access.CookieName + "=forged\nb=2",
	})
	if pubFallback.Get("X-Legacy") != "ok" {
		t.Fatalf("fallback X-Legacy = %q", pubFallback.Get("X-Legacy"))
	}
	if !reflect.DeepEqual(pubFallback.Values("Set-Cookie"), []string{"a=1", "b=2"}) {
		t.Fatalf("fallback Set-Cookie = %#v", pubFallback.Values("Set-Cookie"))
	}

	// Ensure ResponseHeaderFieldsToPublic also drops Connection-nominated fields
	// even if an older or buggy peer sent them inside HeaderFields directly.
	pubDirect := http.Header{}
	ResponseHeaderFieldsToPublic(pubDirect, []protocol.HeaderField{
		{Name: "Connection", Value: "X-Sneaky"},
		{Name: "X-Sneaky", Value: "bad"},
		{Name: "X-Ok", Value: "good"},
	}, nil)
	if pubDirect.Get("X-Sneaky") != "" || pubDirect.Get("X-Ok") != "good" {
		t.Fatalf("direct HeaderFields sanitization failed: %#v", pubDirect)
	}
}
