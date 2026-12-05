package cli

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func randomToken256() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
func (cc *controlCenterServer) audit(action, target, outcome string) error {
	if cc.auditPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(cc.auditPath), 0o700); err != nil {
		return fmt.Errorf("audit dir: %w", err)
	}
	f, err := os.OpenFile(cc.auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("audit open: %w", err)
	}
	defer f.Close()
	line, _ := json.Marshal(map[string]any{
		"ts":      time.Now().UTC().Format(time.RFC3339),
		"action":  action,
		"target":  target,
		"outcome": outcome,
	})
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("audit write: %w", err)
	}
	return nil
}
func (cc *controlCenterServer) setSecurityHeaders(w http.ResponseWriter) {
	// Strict CSP: zero 'unsafe-inline' in script-src (OCL-014.8).
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
}
func (cc *controlCenterServer) validHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	_, port, _ := net.SplitHostPort(cc.addr)
	return h == "127.0.0.1:"+port || h == "localhost:"+port
}
func (cc *controlCenterServer) validOrigin(r *http.Request) bool {
	_, port, _ := net.SplitHostPort(cc.addr)
	allowed1 := "http://127.0.0.1:" + port
	allowed2 := "http://localhost:" + port
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		return origin == allowed1 || origin == allowed2
	}
	ref := strings.TrimSpace(r.Header.Get("Referer"))
	if ref != "" {
		return strings.HasPrefix(ref, allowed1+"/") || strings.HasPrefix(ref, allowed2+"/") || ref == allowed1 || ref == allowed2
	}
	return false
}
func (cc *controlCenterServer) hasValidSession(r *http.Request) bool {
	c, err := r.Cookie(controlCenterSessionCookie)
	if err != nil || c.Value == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(c.Value), []byte(cc.sessionToken)) != 1 {
		return false
	}
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.sessionRevoked || cc.sessionCreatedAt.IsZero() {
		return false
	}
	now := time.Now()
	if now.Sub(cc.sessionCreatedAt) > controlCenterMaxSessionLife || now.Sub(cc.sessionLastSeen) > controlCenterIdleTimeout {
		cc.sessionRevoked = true
		return false
	}
	cc.sessionLastSeen = now
	return true
}
func (cc *controlCenterServer) hasValidCSRF(r *http.Request) bool {
	got := strings.TrimSpace(r.Header.Get("X-Ocliv-CSRF"))
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(cc.csrfToken)) == 1
}
func writeCCJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
