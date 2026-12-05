package access

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuditSEC012_ClearSessionCookiePreservesHostPrefixAttributes(t *testing.T) {
	rec := httptest.NewRecorder()
	ClearSessionCookie(rec)
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 Set-Cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if c.Name != CookieName {
		t.Fatalf("cookie name = %q, want %q", c.Name, CookieName)
	}
	if !c.Secure || !c.HttpOnly || c.Path != "/" || c.SameSite != http.SameSiteLaxMode || c.MaxAge >= 0 {
		t.Fatalf("ClearSessionCookie missing required __Host- attributes: %+v", c)
	}
}
